//go:build e2e_ebpf

package e2e

import (
	"bufio"
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// dataplaneEvents returns the controllers' kloak_dataplane_events_total of
// class (every class: "", the events then named "class/event"), by event,
// summed over the nodes: read from each controller pod's
// metrics port through the API server's pod proxy. nil when a controller's
// metrics can't be read (the chart's controller.metrics.port is 0), so that
// callers skip what they would check with them.
func dataplaneEvents(t *testing.T, class string) map[string]uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pods, err := clientset.CoreV1().Pods(kloakNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: "app.kubernetes.io/component=controller",
	})
	if err != nil || len(pods.Items) == 0 {
		t.Logf("controller pods: %v (%d): data-plane events not read", err, len(pods.Items))
		return nil
	}
	sum := map[string]uint64{}
	for _, pod := range pods.Items {
		port := int32(0)
		for _, c := range pod.Spec.Containers {
			for _, p := range c.Ports {
				if p.Name == "metrics" {
					port = p.ContainerPort
				}
			}
		}
		if port == 0 {
			t.Logf("controller %s has no metrics port: data-plane events not read", pod.Name)
			return nil
		}
		raw, err := clientset.CoreV1().RESTClient().Get().Namespace(kloakNamespace).Resource("pods").
			Name(fmt.Sprintf("%s:%d", pod.Name, port)).SubResource("proxy").Suffix("metrics").DoRaw(ctx)
		if err != nil {
			t.Logf("controller %s metrics: %v: data-plane events not read", pod.Name, err)
			return nil
		}
		for event, v := range parseDataplaneEvents(string(raw), class) {
			sum[event] += v
		}
	}
	return sum
}

// parseDataplaneEvents reads the kloak_dataplane_events_total samples of
// class from a Prometheus text exposition, by event.
func parseDataplaneEvents(text, class string) map[string]uint64 {
	const metric = "kloak_dataplane_events_total{"
	out := map[string]uint64{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line, ok := strings.CutPrefix(sc.Text(), metric)
		if !ok {
			continue
		}
		labels, value, ok := strings.Cut(line, "} ")
		if !ok {
			continue
		}
		var event, cls string
		for _, kv := range strings.Split(labels, ",") {
			k, v, _ := strings.Cut(kv, "=")
			v = strings.Trim(v, `"`)
			switch k {
			case "event":
				event = v
			case "class":
				cls = v
			}
		}
		if class == "" {
			event = cls + "/" + event
		} else if cls != class {
			continue
		}
		// Counters are exposed as floats (1e+06 past a million).
		if f, err := strconv.ParseFloat(strings.Fields(value)[0], 64); err == nil {
			out[event] += uint64(f)
		}
	}
	return out
}

func eventsTotal(m map[string]uint64) uint64 {
	var n uint64
	for _, v := range m {
		n += v
	}
	return n
}

// eventsDelta is what grew from before to after, by event.
func eventsDelta(before, after map[string]uint64) map[string]uint64 {
	d := map[string]uint64{}
	for k, v := range after {
		if v > before[k] {
			d[k] = v - before[k]
		}
	}
	return d
}

// logEventsDuring logs, when t ends, what the data plane counted while it
// ran, every class: why a placeholder was or was not rewritten.
func logEventsDuring(t *testing.T) {
	t.Helper()
	before := dataplaneEvents(t, "")
	if before == nil {
		return
	}
	t.Cleanup(func() {
		t.Logf("data-plane events during %s: %v", t.Name(), eventsDelta(before, dataplaneEvents(t, "")))
	})
}
