//go:build e2e_ebpf

package e2e

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"
)

// waitForFakeIPScript is a Python program that exits once one of the hosts
// it is given (argv[2:]) resolves to an address in the virtual IP range
// argv[1], printing each lookup ("lookup <host> <ip>"), or fails after 90 s.
// A pod's DNS answers for a host carry its fake IP only once the controller
// has attached the pod's DNS rewrite and bound the pod (vip_pod_host holds
// the pod's address and the host): run as an init container, it holds the
// pod's other containers until then.
const waitForFakeIPScript = `import ipaddress, socket, sys, time
net, hosts = ipaddress.ip_network(sys.argv[1]), sys.argv[2:]
deadline = time.monotonic() + 90
while True:
    for host in hosts:
        try:
            ip = socket.gethostbyname(host)
        except OSError as e:
            ip = "error-%d" % e.errno
        print("lookup", host, ip, flush=True)
        try:
            if ipaddress.ip_address(ip) in net:
                sys.exit(0)
        except ValueError:
            pass
    if time.monotonic() > deadline:
        sys.exit(1)
    time.sleep(0.2)
`

// waitForFakeIPImage runs waitForFakeIPScript: one of the suite's images
// with a Python.
const waitForFakeIPImage = "kloak-demo-python-raw-tls:latest"

// bindingGateName is the init container gateOnPodBinding adds.
const bindingGateName = "kloak-e2e-wait-for-binding"

// nriByController caches controllerUsesNRI per controller pod: it reads the
// pod's whole log, and every demo deploy asks.
var nriByController sync.Map // pod name -> bool

func controllerUsesNRICached(t *testing.T) bool {
	t.Helper()
	pod := controllerPod(t)
	if v, ok := nriByController.Load(pod); ok {
		return v.(bool)
	}
	nri := controllerUsesNRI(t, pod)
	nriByController.Store(pod, nri)
	return nri
}

var manifestDocSep = regexp.MustCompile(`(?m)^---[ \t]*$`)

// gateOnPodBinding makes each kloak pod a manifest deploys wait, without NRI,
// until the controller has bound it, before its containers start.
//
// Without NRI the controller attaches a pod's DNS rewrite and binds the pod
// (vip_pod_host) once it finds the pod's sandbox running, which leaves a
// window at pod start (README, Prerequisites): a lookup of a secret's host
// made in it gets the real addresses, and a connection made with them gets
// no host-restricted secret. A client that caches its lookups and keeps its
// connection (Bun's fetch) stays on that connection for the whole test, which
// then sees only placeholders. The tests check rewriting, not that window:
// here each pod template of the manifest that kloak enables and that
// references a secret restricted to a hostname gets a first init container
// that waits until one of those hosts resolves to its fake IP (the pod is
// bound, and its DNS rewrite attached), so the app's first lookup gets it.
// With NRI the container runtime already waits for both before it starts
// the pod's containers, and the manifest is left as it is: those legs check
// that a pod's first lookup gets the fake IP.
func gateOnPodBinding(t *testing.T, manifest string) (string, error) {
	t.Helper()
	if controllerUsesNRICached(t) {
		return manifest, nil
	}
	vipRange := controllerVirtualIPRange(t)
	ns, err := clientset.CoreV1().Namespaces().Get(context.Background(), testNamespace, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("getting namespace %s: %w", testNamespace, err)
	}
	nsEnabled := ns.Labels["getkloak.io/enabled"] == "true"
	out, gated, err := addBindingGate(manifest, nsEnabled, vipRange, podSecretHostnames)
	for _, g := range gated {
		t.Logf("no NRI: %s waits until one of these hosts resolves to its fake IP before it starts", g)
	}
	return out, err
}

// addBindingGate adds the init container of gateOnPodBinding to each pod
// template of manifest that kloak enables (the template's label, else
// nsEnabled, as the webhook decides) and for which hostsOf returns a host,
// and returns the manifest and the gated objects ("Kind/name").
func addBindingGate(manifest string, nsEnabled bool, vipRange netip.Prefix,
	hostsOf func(*corev1.PodSpec) ([]string, error)) (string, []string, error) {
	docs := manifestDocSep.Split(manifest, -1)
	var gated []string
	for i, doc := range docs {
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(doc), &obj); err != nil {
			return "", nil, fmt.Errorf("parsing manifest document %d: %w", i, err)
		}
		tmpl := podTemplateOf(obj)
		if tmpl == nil {
			continue
		}
		var pt corev1.PodTemplateSpec
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(tmpl, &pt); err != nil {
			return "", nil, fmt.Errorf("reading the pod template of manifest document %d: %w", i, err)
		}
		if v, ok := pt.Labels["getkloak.io/enabled"]; ok && v != "true" || !ok && !nsEnabled {
			continue
		}
		hosts, err := hostsOf(&pt.Spec)
		if err != nil {
			return "", nil, err
		}
		if len(hosts) == 0 {
			continue
		}
		gate, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&corev1.Container{
			Name:            bindingGateName,
			Image:           waitForFakeIPImage,
			ImagePullPolicy: corev1.PullNever,
			Command:         append([]string{"python", "-c", waitForFakeIPScript, vipRange.String()}, hosts...),
		})
		if err != nil {
			return "", nil, err
		}
		spec, _ := tmpl["spec"].(map[string]any)
		inits, _ := spec["initContainers"].([]any)
		spec["initContainers"] = append([]any{gate}, inits...)
		out, err := yaml.Marshal(obj)
		if err != nil {
			return "", nil, err
		}
		docs[i] = "\n" + string(out)
		gated = append(gated, fmt.Sprintf("%s/%s %v", obj["kind"], podTemplateOwner(obj), hosts))
	}
	if len(gated) == 0 {
		return manifest, nil, nil
	}
	return strings.Join(docs, "---"), gated, nil
}

// podTemplateOf returns a manifest object's pod template (metadata and
// spec): a Pod's own, or a workload's spec.template; nil for anything else.
func podTemplateOf(obj map[string]any) map[string]any {
	spec, _ := obj["spec"].(map[string]any)
	if spec == nil {
		return nil
	}
	switch obj["kind"] {
	case "Pod":
		return obj
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		tmpl, _ := spec["template"].(map[string]any)
		return tmpl
	}
	return nil
}

func podTemplateOwner(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	return name
}

// podSecretHostnames returns the hostnames (not "*", nor an IP: those need no
// DNS) that the kloak secrets a pod spec references are restricted to,
// sorted. A Secret that does not exist yet is skipped: the webhook would
// refuse the pod anyway.
func podSecretHostnames(spec *corev1.PodSpec) ([]string, error) {
	var names []string
	for _, v := range spec.Volumes {
		if v.Secret != nil {
			names = append(names, v.Secret.SecretName)
		}
		if v.Projected != nil {
			for _, s := range v.Projected.Sources {
				if s.Secret != nil {
					names = append(names, s.Secret.Name)
				}
			}
		}
	}
	for _, c := range slices.Concat(spec.InitContainers, spec.Containers) {
		for _, e := range c.Env {
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
				names = append(names, e.ValueFrom.SecretKeyRef.Name)
			}
		}
		for _, e := range c.EnvFrom {
			if e.SecretRef != nil {
				names = append(names, e.SecretRef.Name)
			}
		}
	}
	slices.Sort(names)
	var hosts []string
	for _, name := range slices.Compact(names) {
		s, err := clientset.CoreV1().Secrets(testNamespace).Get(context.Background(), name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("getting secret %s: %w", name, err)
		}
		host := strings.TrimSpace(s.Annotations["getkloak.io/hosts"])
		if s.Labels["getkloak.io/enabled"] != "true" || host == "" || host == "*" {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	return slices.Compact(hosts), nil
}
