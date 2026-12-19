//go:build e2e_ebpf

package e2e

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// restartMarker starts every line of the suite's output about a kloak
// container restart, to grep the CI log for.
const restartMarker = "KLOAK CONTAINER RESTART"

// controllerRestartPoll is how often the suite checks the kloak pods'
// containers for a restart.
const controllerRestartPoll = 5 * time.Second

// restartWatcher records every restart of a kloak container (controller or
// webhook) during the suite. Tests replace the controller's pods (a rollout,
// a deleted pod, an uninstall), which start at 0 restarts; a container that
// restarts in its pod crashed, was OOM-killed or failed its liveness probe,
// none of which the suite expects. Each one is reported as it is seen, while
// the container's previous logs are still there (a later restart or pod
// replacement loses them), between restartMarker lines, and counted again at
// the end of the suite. It is a report, not a failure: the tests a restart
// breaks fail on their own.
type restartWatcher struct {
	mu       sync.Mutex
	seen     map[string]int32 // pod UID/container → restart count
	restarts []string
}

// watchKloakRestarts polls the kloak pods until ctx is done.
func watchKloakRestarts(ctx context.Context) *restartWatcher {
	w := &restartWatcher{seen: make(map[string]int32)}
	go func() {
		t := time.NewTicker(controllerRestartPoll)
		defer t.Stop()
		for {
			w.check()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return w
}

// check records the restarts since the last check.
func (w *restartWatcher) check() {
	pods, err := clientset.CoreV1().Pods(kloakNamespace).List(context.Background(), metav1.ListOptions{
		LabelSelector: "app.kubernetes.io/component in (controller,webhook)",
	})
	if err != nil {
		return
	}
	for _, p := range pods.Items {
		for _, cs := range p.Status.ContainerStatuses {
			key := string(p.UID) + "/" + cs.Name
			w.mu.Lock()
			prev := w.seen[key]
			w.seen[key] = cs.RestartCount
			w.mu.Unlock()
			// A pod first seen with restarts restarted before this check:
			// reported as well (prev is 0).
			if cs.RestartCount <= prev {
				continue
			}
			report := describeRestart(&p, &cs)
			fmt.Printf("%s: pod %s, container %s\n%s%s END\n", restartMarker, p.Name, cs.Name, report, restartMarker)
			w.mu.Lock()
			w.restarts = append(w.restarts, report)
			w.mu.Unlock()
		}
	}
}

// describeRestart describes container cs of pod p's last termination, with
// the logs of the container that went.
func describeRestart(p *corev1.Pod, cs *corev1.ContainerStatus) string {
	var b strings.Builder
	fmt.Fprintf(&b, "pod %s, container %s: %d restarts, now %s\n", p.Name, cs.Name, cs.RestartCount, cs.ContainerID)
	if term := cs.LastTerminationState.Terminated; term != nil {
		fmt.Fprintf(&b, "last termination: %s, exit code %d, signal %d, started %s, finished %s\n",
			term.Reason, term.ExitCode, term.Signal,
			term.StartedAt.UTC().Format(time.RFC3339), term.FinishedAt.UTC().Format(time.RFC3339))
		if term.Message != "" {
			fmt.Fprintf(&b, "termination message:\n%s\n", term.Message)
		}
	}
	out, err := kubectl("logs", "-n", kloakNamespace, p.Name, "-c", cs.Name, "--previous", "--tail=500")
	if err != nil {
		fmt.Fprintf(&b, "previous logs: %v\n", err)
	} else {
		fmt.Fprintf(&b, "=== previous logs (last 500 lines) ===\n%s", out)
	}
	return b.String()
}

// report returns the restarts seen, after a last check.
func (w *restartWatcher) report() []string {
	w.check()
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.restarts...)
}
