//go:build e2e_ebpf

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestEBPFGoClientFirstWrite verifies that a Go client that sends a single
// request as soon as it starts, and exits (a Job, an init container, a
// CLI), has that request rewritten. The TLS of a Go binary is linked into
// it: with NRI the controller attaches the container's command, and pushes
// its offsets, before the runtime starts it. It used to be attached on the
// command's exec event, after the process started, with its offsets pushed
// after its uprobe: the first writes of such a client went out as written.
//
// demo-go's image runs `./demo-app` in its working directory (the init
// container), and the Job runs it by its absolute path. Without NRI the
// command is attached after it starts, which a one-shot client may beat:
// the test is skipped.
func TestEBPFGoClientFirstWrite(t *testing.T) {
	const (
		secretValue = "REAL-GO-FIRST-WRITE-123456"
		secretName  = "go-first-write-secret"
	)
	if !controllerUsesNRI(t, controllerPod(t)) {
		t.Skip("the controller does not use NRI: a container's command is attached after it starts")
	}

	echoHost := deployTLSEchoServer(t)
	createEnabledSecret(t, secretName, map[string][]byte{"api-key": []byte(secretValue)}, nil,
		map[string]string{"getkloak.io/hosts": echoHost})
	assertShadowSecret(t, secretName, map[string][]byte{"api-key": []byte(secretValue)})

	client := func(name string, command []string) corev1.Container {
		return corev1.Container{
			Name:            name,
			Image:           e2eImage("kloak-demo-go", "latest"),
			ImagePullPolicy: e2ePullPolicy(),
			Command:         command,
			Env: []corev1.EnvVar{
				{Name: "SECRET_ALLOWED", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secretName + "-kloak"}, Key: "api-key",
				}}},
				{Name: "TARGET_URL", Value: "https://" + echoHost + ":8443/echo"},
				{Name: "INSECURE_SKIP_VERIFY", Value: "true"},
				{Name: "REQUEST_COUNT", Value: "1"},
			},
		}
	}
	check := func(t *testing.T, logs string) {
		t.Helper()
		if !strings.Contains(logs, secretValue) {
			t.Fatalf("the Go client's only request was not rewritten; its log:\n%s\n=== Controller logs ===\n%s",
				logs, controllerLogs())
		}
	}

	t.Run("init-container", func(t *testing.T) {
		const podName = "go-first-write-init"
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      podName,
				Namespace: testNamespace,
				Labels:    map[string]string{"getkloak.io/enabled": "true"},
			},
			Spec: corev1.PodSpec{
				RestartPolicy: corev1.RestartPolicyNever,
				// The image's command, ./demo-app in its WORKDIR.
				InitContainers: []corev1.Container{client("send", nil)},
				Containers: []corev1.Container{{
					Name:            "app",
					Image:           e2eImage("kloak-demo-go", "latest"),
					ImagePullPolicy: e2ePullPolicy(),
					Command:         []string{"true"},
				}},
			},
		}
		if _, err := clientset.CoreV1().Pods(testNamespace).Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
			t.Fatalf("creating pod %s: %v", podName, err)
		}
		t.Cleanup(func() {
			_ = clientset.CoreV1().Pods(testNamespace).Delete(context.Background(), podName, metav1.DeleteOptions{})
		})
		check(t, waitForInitContainer(t, podName, "send", 3*time.Minute))
	})

	t.Run("job", func(t *testing.T) {
		const jobName = "go-first-write-job"
		backoff := int32(0)
		job := &batchv1.Job{
			ObjectMeta: metav1.ObjectMeta{Name: jobName, Namespace: testNamespace},
			Spec: batchv1.JobSpec{
				BackoffLimit: &backoff,
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"getkloak.io/enabled": "true"}},
					Spec: corev1.PodSpec{
						RestartPolicy: corev1.RestartPolicyNever,
						Containers:    []corev1.Container{client("send", []string{"/app/demo-app"})},
					},
				},
			},
		}
		if _, err := clientset.BatchV1().Jobs(testNamespace).Create(context.Background(), job, metav1.CreateOptions{}); err != nil {
			t.Fatalf("creating job %s: %v", jobName, err)
		}
		t.Cleanup(func() {
			bg := metav1.DeletePropagationBackground
			_ = clientset.BatchV1().Jobs(testNamespace).Delete(context.Background(), jobName,
				metav1.DeleteOptions{PropagationPolicy: &bg})
		})
		check(t, waitForJobPodLogs(t, jobName, 3*time.Minute))
	})
}

// waitForJobPodLogs waits for the pod of job jobName to finish and returns
// its log.
func waitForJobPodLogs(t *testing.T, jobName string, timeout time.Duration) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for {
		pods, err := clientset.CoreV1().Pods(testNamespace).List(ctx, metav1.ListOptions{LabelSelector: "job-name=" + jobName})
		if err == nil {
			for _, p := range pods.Items {
				if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
					logs, err := kubectl("logs", "-n", testNamespace, p.Name)
					if err != nil {
						t.Fatalf("logs of job pod %s: %v", p.Name, err)
					}
					return logs
				}
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the pod of job %s did not finish within %v", jobName, timeout)
		case <-time.After(pollInterval):
		}
	}
}
