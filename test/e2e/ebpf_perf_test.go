//go:build e2e_ebpf

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestEBPFPerformance measures what kloak adds to a request carrying a
// secret, by length (kloak#383: up to 1 MiB), for the README's Performance
// table. The client is the lossy-network test's (test/e2e/lossy-tls: Go
// crypto/tls, one connection, one Write per message, the echo returning
// it), run once with kloak and once opted out (it then reads the real
// secret itself), on a clean network. It reports, per length:
//   - the requests' round trip (p50, p99), with and without kloak;
//   - the kernel time of kloak's BPF programs (kernel.bpf_stats_enabled,
//     read with the node's bpftool), per request and per KiB of secret: the
//     TLS write uprobe (its dispatch trampoline, which tail-calls the
//     verification and staging), the tcp_sendmsg kprobes, and tc (the patch
//     entry, which tail-calls the ledger and its GHASH stage); and their
//     total per GB of secret bytes rewritten.
//
// E2E_PERF=1 runs it (it needs the node shell of the lossy test: a
// privileged hostPID pod, and bpftool on the node). E2E_PERF_REPORT=<file>
// writes the results as JSON lines. Lengths past E2E_MAX_SECRET_LEN skip.
func TestEBPFPerformance(t *testing.T) {
	if os.Getenv("E2E_PERF") != "1" {
		t.Skip("E2E_PERF=1 runs the performance measurements (privileged node shell, bpftool on the node)")
	}
	echo, node := deployLossyEcho(t)
	shell := newNodeShell(t, node)
	prev, err := shell.run(findBpftool + "cat /proc/sys/kernel/bpf_stats_enabled; sysctl -qw kernel.bpf_stats_enabled=1")
	if err != nil {
		t.Skipf("the node lacks bpftool or kernel.bpf_stats_enabled: %v\n%s", err, prev)
	}
	t.Cleanup(func() { _, _ = shell.run("sysctl -qw kernel.bpf_stats_enabled=" + strings.TrimSpace(prev)) })

	blocked := map[string][]byte{"api-key": []byte(secretOfLen("BLOCKE", 100))}
	createEnabledSecret(t, "lossy-blocked", blocked, nil, map[string]string{"getkloak.io/hosts": "example.com"})
	assertShadowSecret(t, "lossy-blocked", blocked)

	lengths := []struct{ n, requests int }{
		{1 << 10, 500}, {16 << 10, 300}, {64 << 10, 200}, {256 << 10, 100}, {1 << 20, 50},
	}
	var report []perfResult
	for _, l := range lengths {
		t.Run(fmt.Sprintf("%dB", l.n), func(t *testing.T) {
			skipLongerThanSupported(t, l.n)
			name := fmt.Sprintf("perf-%d", l.n)
			real := secretOfLen("PERF", l.n)
			data := map[string][]byte{"api-key": []byte(real)}
			createEnabledSecret(t, name, data, nil, map[string]string{"getkloak.io/hosts": echo.fqdn})
			assertShadowSecret(t, name, data)
			reals := map[string]string{name: real, "lossy-blocked": string(blocked["api-key"])}

			r := perfResult{Len: l.n, Requests: l.requests}
			for i, noKloak := range []bool{true, false} {
				sc := lossyScenario{name: fmt.Sprintf("perf %d bytes, kloak %v", l.n, !noKloak), secret: name,
					requests: l.requests, timeout: 20 * time.Second, noKloak: noKloak}
				before := bpfProgStats(t, shell)
				res := runLossyClient(t, shell, node, echo, sc, 1000+2*len(report)+i, reals)
				delta := bpfStatsDelta(before, bpfProgStats(t, shell))
				t.Logf("%s; latency %v", res, res.Latency)
				if res.Counts["correct"] != res.Requests {
					t.Errorf("%d of %d requests came back with the real secret, want all", res.Counts["correct"], res.Requests)
				}
				if noKloak {
					r.BaseLatency = res.Latency
					continue
				}
				r.Latency = res.Latency
				r.Progs = delta
			}
			r.summarize()
			t.Logf("%s", r)
			report = append(report, r)
		})
	}
	t.Logf("%-8s %10s %10s %10s %10s %12s %12s %12s %10s %8s", "length", "p50", "p50 base", "p99", "p99 base",
		"uprobe/req", "kprobe/req", "tc/req", "tc/KiB", "s/GB")
	for _, r := range report {
		t.Logf("%-8d %8dus %8dus %8dus %8dus %10dns %10dns %10dns %8dns %8.2f", r.Len, r.Latency["p50"], r.BaseLatency["p50"],
			r.Latency["p99"], r.BaseLatency["p99"], r.UprobeNsPerReq, r.KprobeNsPerReq, r.TCNsPerReq, r.TCNsPerKiB, r.SecondsPerGB)
	}
	if path := os.Getenv("E2E_PERF_REPORT"); path != "" {
		var lines []string
		for _, r := range report {
			b, _ := json.Marshal(r)
			lines = append(lines, string(b))
		}
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Errorf("writing %s: %v", path, err)
		}
	}
}

// bpfProg is one program's bpf_stats, as the node's bpftool shows them.
type bpfProg struct {
	ID        int    `json:"id"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	RunTimeNs uint64 `json:"run_time_ns"`
	RunCnt    uint64 `json:"run_cnt"`
}

// findBpftool sets $bpftool to a bpftool that runs on the node: Ubuntu's
// /usr/sbin/bpftool is a wrapper that only runs the one of the kernel's
// linux-tools package, which a kernel of another source has not; any
// release's bpftool reads program stats.
const findBpftool = `bpftool=
for b in bpftool /usr/lib/linux-tools/*/bpftool; do
  if "$b" version >/dev/null 2>&1; then bpftool=$b; break; fi
done
[ -n "$bpftool" ] || { echo "no working bpftool on the node" >&2; exit 1; }
`

// bpfProgStats reads every program's stats on the node.
func bpfProgStats(t *testing.T, shell nodeShell) map[int]bpfProg {
	t.Helper()
	out, err := shell.run(findBpftool + `"$bpftool" -j prog show`)
	if err != nil {
		t.Fatalf("bpftool prog show: %v\n%s", err, clipLog(out))
	}
	var progs []bpfProg
	if err := json.Unmarshal([]byte(out[strings.Index(out, "["):]), &progs); err != nil {
		t.Fatalf("bpftool prog show: %v", err)
	}
	m := make(map[int]bpfProg, len(progs))
	for _, p := range progs {
		m[p.ID] = p
	}
	return m
}

// perfProgGroup names kloak's programs that bpf_stats counts: the entry
// programs (a tail-called program's time is its caller's). Kernel program
// names are cut at 15 bytes. Others are not kloak's (or not on the path).
func perfProgGroup(name string) string {
	switch {
	case strings.HasPrefix(name, "kloak_"): // the uprobe dispatch trampolines
		return "uprobe"
	case strings.HasPrefix(name, "bpf_kprobe_tcp"): // both tcp_sendmsg kprobes
		return "kprobe"
	case name == "tc_egress_patch":
		return "tc"
	case strings.HasPrefix(name, "tp_"), strings.HasPrefix(name, "vip_"), name == "tc_dns_rewrite":
		return "other"
	}
	return ""
}

// bpfStatsDelta is what kloak's programs ran between two reads, by name.
func bpfStatsDelta(before, after map[int]bpfProg) map[string]bpfProg {
	d := map[string]bpfProg{}
	for id, a := range after {
		if perfProgGroup(a.Name) == "" || a.RunCnt == before[id].RunCnt {
			continue
		}
		p := d[a.Name]
		p.Name, p.Type = a.Name, a.Type
		p.RunCnt += a.RunCnt - before[id].RunCnt
		p.RunTimeNs += a.RunTimeNs - before[id].RunTimeNs
		d[a.Name] = p
	}
	return d
}

// perfResult is one length's measurements.
type perfResult struct {
	Len, Requests  int
	Latency        map[string]int64 // µs, with kloak
	BaseLatency    map[string]int64 // µs, without
	Progs          map[string]bpfProg
	UprobeNsPerReq int64
	// UprobeNsPerWrite is the uprobe's time per run: a Write of the client
	// runs it once.
	UprobeNsPerWrite int64
	KprobeNsPerReq   int64
	TCNsPerReq       int64
	TCNsPerKiB       int64
	// SecondsPerGB is the CPU time of kloak's programs on a request's path
	// (uprobe, kprobes, tc) per GB of secret bytes rewritten. The others
	// (tracepoints, cgroup hooks) run for the whole node, not per request.
	SecondsPerGB float64
}

func (r *perfResult) summarize() {
	var ns, runs = map[string]uint64{}, map[string]uint64{}
	var total uint64
	for _, p := range r.Progs {
		g := perfProgGroup(p.Name)
		ns[g] += p.RunTimeNs
		runs[g] += p.RunCnt
		if g != "other" {
			total += p.RunTimeNs
		}
	}
	req := uint64(r.Requests)
	r.UprobeNsPerReq = int64(ns["uprobe"] / req)
	if runs["uprobe"] > 0 {
		r.UprobeNsPerWrite = int64(ns["uprobe"] / runs["uprobe"])
	}
	r.KprobeNsPerReq = int64(ns["kprobe"] / req)
	r.TCNsPerReq = int64(ns["tc"] / req)
	r.TCNsPerKiB = int64(ns["tc"] * 1024 / (req * uint64(r.Len)))
	r.SecondsPerGB = float64(total) / 1e9 / (float64(req) * float64(r.Len) / 1e9)
}

func (r perfResult) String() string {
	names := make([]string, 0, len(r.Progs))
	for n := range r.Progs {
		names = append(names, n)
	}
	sort.Strings(names)
	var parts []string
	for _, n := range names {
		p := r.Progs[n]
		parts = append(parts, fmt.Sprintf("%s %d runs %d ns/run", n, p.RunCnt, p.RunTimeNs/max(1, p.RunCnt)))
	}
	return fmt.Sprintf("%d bytes x %d: p50 %d/%d us, p99 %d/%d us (kloak/base); uprobe %d ns/write; %s", r.Len, r.Requests,
		r.Latency["p50"], r.BaseLatency["p50"], r.Latency["p99"], r.BaseLatency["p99"], r.UprobeNsPerWrite, strings.Join(parts, "; "))
}
