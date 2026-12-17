//go:build e2e_ebpf

package e2e

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// TestEBPFQueuedWrites sends a long placeholder the way Go's net/http
// HTTP/1.1 client sends a long header: in 4 KiB TLS writes (its bufio.Writer),
// on a new connection each time, over a path with a round trip of 1, 20 and
// 80 ms (netem on the echo's veth). A new connection's congestion window
// holds back most of those writes: the tcp_sendmsg kprobe publishes each one
// for the tc ledger long before tc sees its first segment (kloak#383), so
// the ledger must keep every write a connection has queued, however many,
// or the placeholder leaves part rewritten. Every request must come back
// rewritten. Needs E2E_NETEM=1, like TestEBPFLossyNetwork; lengths past
// E2E_MAX_SECRET_LEN are skipped.
func TestEBPFQueuedWrites(t *testing.T) {
	if os.Getenv("E2E_NETEM") != "1" {
		t.Skip("E2E_NETEM=1 runs the delayed network scenarios (privileged helper pod, netem)")
	}
	echo, node := deployLossyEcho(t)
	shell := newNodeShell(t, node)
	if out, err := shell.run("command -v ip && command -v tc && modprobe sch_netem"); err != nil {
		t.Skipf("the node lacks ip, tc or sch_netem: %v\n%s", err, out)
	}

	maxLen := e2eMaxSecretLen(t)
	reals := map[string]string{"lossy-blocked": secretOfLen("BLOCKE", 100)}
	createEnabledSecret(t, "lossy-blocked", map[string][]byte{"api-key": []byte(reals["lossy-blocked"])}, nil,
		map[string]string{"getkloak.io/hosts": "example.com"})
	lengths := []int{16 << 10, 32 << 10, 64 << 10, 128 << 10, 256 << 10, 512 << 10, 1 << 20}
	for _, n := range lengths {
		if n > maxLen {
			continue
		}
		name := fmt.Sprintf("queued-%dk", n>>10)
		reals[name] = secretOfLen("QUEUED", n)
		data := map[string][]byte{"api-key": []byte(reals[name])}
		createEnabledSecret(t, name, data, nil, map[string]string{"getkloak.io/hosts": echo.fqdn})
		assertShadowSecret(t, name, data)
	}

	var scenarios []lossyScenario
	for _, rtt := range []string{"1ms", "20ms", "80ms"} {
		for _, conns := range []int{1, 8} {
			for _, n := range lengths {
				if conns > 1 && n > 256<<10 {
					continue
				}
				scenarios = append(scenarios, lossyScenario{
					name:     fmt.Sprintf("%d KiB in 4 KiB writes, %d new connections at once, %s round trip", n>>10, conns, rtt),
					secret:   fmt.Sprintf("queued-%dk", n>>10),
					delay:    rtt,
					chunk:    4096,
					fresh:    true,
					conns:    conns,
					requests: 10 * conns,
					// 1 MiB over 80 ms takes ~30 s: each segment tc holds
					// back (ledger_busy_drop, ledger_hdr_wait_drop) costs
					// a retransmission timeout.
					timeout: 2 * time.Minute,
				})
			}
		}
	}
	var results []lossyResult
	for i, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			if n := len(reals[sc.secret]); n == 0 {
				t.Skipf("past E2E_MAX_SECRET_LEN (%d)", maxLen)
			}
			if err := echo.setNetem(shell, "", sc.delay); err != nil {
				t.Fatal(err)
			}
			unrewritten, dropped := dataplaneEvents(t, "unrewritten"), dataplaneEvents(t, "dropped")
			res := runLossyClient(t, shell, node, echo, sc, 100+i, reals)
			results = append(results, res)
			t.Logf("%s", res)
			t.Logf("unrewritten events: %v; dropped: %v", eventsSince(t, "unrewritten", unrewritten),
				eventsSince(t, "dropped", dropped))
			if n := res.Counts["wrong"]; n > 0 {
				t.Errorf("%d requests got a wrong secret back", n)
			}
			if n := res.Counts["blocked_leak"]; n > 0 {
				t.Errorf("%d requests carried the blocked secret's real value to the echo host", n)
			}
			if res.Counts["correct"] != res.Requests {
				t.Errorf("%d of %d requests rewritten, want all", res.Counts["correct"], res.Requests)
			}
		})
	}
	_ = echo.setNetem(shell, "", "")

	t.Logf("%-62s %8s %8s %8s %8s %8s %8s", "scenario", "correct", "shadow", "bad MAC", "reset", "timeout", "other")
	for _, r := range results {
		t.Logf("%-62s %8s %8s %8s %8s %8s %8s", r.Scenario, r.pct("correct"), r.pct("shadow"), r.pct("bad_record_mac"),
			r.pct("reset"), r.pct("timeout"), r.pct("other_error", "wrong", "blocked_leak"))
	}
}

// eventsSince returns the data plane's events of class that grew since
// before (dataplaneEvents), by how much.
func eventsSince(t *testing.T, class string, before map[string]uint64) map[string]uint64 {
	t.Helper()
	d := map[string]uint64{}
	for k, v := range dataplaneEvents(t, class) {
		if v > before[k] {
			d[k] = v - before[k]
		}
	}
	return d
}
