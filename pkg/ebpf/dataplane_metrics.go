package ebpf

// The data plane's event counters as Prometheus metrics.
//
// The BPF programs count what they do in debug_counters (bpf/tls_uprobe.c,
// the DBG_* enum) and the tc ledger in ledger_counters (bpf/tc_ledger.h,
// the LDG_* enum), per-CPU arrays, always compiled in: the placeholders
// they rewrite, and every reason one goes out without its real value. The
// controller exports them, summed over CPUs, as
//
//	kloak_dataplane_events_total{event="<name>", class="<class>"}
//
// read from the map at scrape time (dataplaneCollector), so that nothing
// polls it in between. The class says what an event means to an operator
// (eventClass): alert on class "unrewritten", "dropped" and "refused" (see
// the README, Metrics).
//
// debug_counters is pinned with the rest of the data plane (pins.go): a
// controller that adopts it carries on from its values, so the counters
// carry on across the restart. One that loads the data plane again starts
// them at 0, which Prometheus takes as a counter reset (a new process).
// Within one process, the totals never go backwards: a new source (another
// data plane) adds to them, and a value that goes down is taken as a reset.

import (
	"fmt"
	"slices"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// eventClass is what a data-plane event means to an operator.
type eventClass string

const (
	// eventUnrewritten: a placeholder the data plane found went out without
	// its real value, because of a failure or a limit (it fails closed):
	// the request carrying it fails upstream.
	eventUnrewritten eventClass = "unrewritten"
	// eventRefused: a rewrite the policy refused (the pod's secret
	// binding, the SNI check, the secret's host, IP or port), or a connect
	// to a virtual IP refused. Expected for a misbehaving or misconfigured
	// workload; a sudden rise is worth a look.
	eventRefused eventClass = "refused"
	// eventDropped: a segment the tc ledger dropped rather than let it out
	// with a record half patched (TCP sends it again). A few are normal
	// (another CPU held the connection's ledger); a steady rate slows the
	// connections it hits.
	eventDropped eventClass = "dropped"
	// eventAudit: a rewrite an audit mode let through, which enforce would
	// have refused (--secret-binding, --sni-check).
	eventAudit eventClass = "audit"
	// eventInfo: the data plane's normal work, and diagnostics of its steps.
	eventInfo eventClass = "info"
)

// alertClasses are the classes the README's sample alerts select.
var alertClasses = []eventClass{eventUnrewritten, eventDropped, eventRefused}

// dataplaneEvent is one debug_counters index.
type dataplaneEvent struct {
	name  string // the DBG_* constant, lowercased, without DBG_
	class eventClass
}

// debugEvents are debug_counters' indexes, in the order of the DBG_* enum
// in bpf/tls_uprobe.c: entry i is index i. A counter added to the enum
// needs its entry here, at its position, with its class:
// TestDataplaneEventsMatchEnum fails until it has one.
var debugEvents = []dataplaneEvent{
	{"xor_conn_check", eventInfo},
	{"xor_conn_hit", eventInfo},
	{"xor_prescan_match", eventInfo},
	{"xor_prescan_unconfirmed", eventInfo},
	{"xor_tailcall", eventInfo},
	{"xor_path_entered", eventInfo},
	{"xor_secret_found", eventInfo},
	{"xor_delta_done", eventInfo},
	{"tc_entry", eventInfo},
	{"kprobe_bridge", eventInfo},
	{"kprobe_bridge_no_entry", eventInfo},
	// No H for the connection: its staged patches are dropped, and the
	// write's placeholders go out as they are.
	{"kprobe_bridge_h_fail", eventUnrewritten},
	{"evp_init_entry", eventInfo},
	{"evp_init_h_ok", eventInfo},
	{"evp_init_h_zero", eventInfo},
	{"evp_init_chain_fail", eventInfo},
	{"h_extract_cache_hit", eventInfo},
	{"h_extract_cache_miss", eventInfo},
	{"kprobe_bridge_from_pending", eventInfo},
	{"kprobe_walk_legacy", eventInfo},
	{"h_extract_live_walk", eventInfo},
	{"bssl_reached", eventInfo},
	{"bssl_h_ok", eventInfo},
	{"bssl_s3_null", eventInfo},
	{"bssl_aead_null", eventInfo},
	{"bssl_rdkey_fail", eventInfo},
	{"bssl_rounds_bad", eventInfo},
	{"bssl_hzero", eventInfo},
	{"ossl_gcm_gate_fail", eventInfo},
	{"ossl_h_from_hkey1", eventInfo},
	{"secret_binding_deny", eventRefused},
	{"secret_binding_audit", eventAudit},
	{"sni_captured", eventInfo},
	{"sni_deny", eventRefused},
	{"sni_audit", eventAudit},
	{"vip_dns_rewritten", eventInfo},
	// The answer kept the host's real addresses: the pod's connections to
	// it get no host-restricted secret.
	{"vip_dns_unchanged", eventUnrewritten},
	{"vip_connect_redirect", eventInfo},
	{"vip_connect_refused", eventRefused},
	{"vip_dns_unbound", eventInfo},
	{"vip_sock_host_deny", eventRefused},
	{"vip_sock_addr_deny", eventRefused},
	// bpf_xor_path found a placeholder but could not read its bytes: it
	// goes out unchanged.
	{"xor_shadow_read_fail", eventUnrewritten},
	// A placeholder that runs past the end of its write: the bytes it has
	// there are referenced, and the next write must continue it. Every cut
	// counts here; its outcome is xor_cont_match (rewritten), or
	// xor_cont_mismatch / xor_cont_expired (the rest goes out as written).
	{"xor_placeholder_cut", eventInfo},
	// The uprobe's whole-placeholder verification against the secret store
	// (a placeholder whose key matched): its bytes differ from the stored
	// shadow, a chunk of its generation is missing, the entry has no
	// generation, or another task on the CPU overwrote the verification. The
	// placeholder goes out as written.
	{"xor_verify_mismatch", eventUnrewritten},
	{"xor_verify_no_chunk", eventUnrewritten},
	{"xor_verify_gen0", eventUnrewritten},
	{"xor_verify_busy", eventUnrewritten},
	// The write confirmed more candidates than the prescan verifies: the
	// rest go out as written.
	{"xor_prescan_budget", eventUnrewritten},
	// The thread's uprobe state could not be had: the write is not
	// rewritten.
	{"xor_chain_unavailable", eventUnrewritten},
	{"kprobe_send_too_small", eventInfo},
	{"ledger_publish", eventInfo},
	// The socket had no cookie, or the publish failed: the write's
	// placeholders go out as written.
	{"ledger_no_cookie", eventUnrewritten},
	{"ledger_publish_fail", eventUnrewritten},
	{"xor_cont_match", eventInfo},
	// A placeholder cut at the end of a write whose next write did not
	// continue it, or not in time: its rest goes out as written, after its
	// first part went out rewritten (on the socket its policy allowed).
	{"xor_cont_mismatch", eventUnrewritten},
	{"xor_cont_expired", eventUnrewritten},
	// An OpenSSL chain walk reached a cipher context that does not encrypt:
	// the read side (offsets off by a field: a release without its own row),
	// or offsets without the gate. No H: kprobe_bridge_h_fail counts the
	// write, which goes out as written.
	{"ossl_direction_gate_fail", eventInfo},
	// A write's references replaced by the next write's before a send
	// published them, or a memory-BIO write no send published in time: its
	// placeholders go out as written.
	{"xor_pending_replaced", eventUnrewritten},
	{"xor_pending_expired", eventUnrewritten},
	// A write's references for a socket closed since: the socket that now
	// has its address does not take them.
	{"xor_pending_stale_sock", eventUnrewritten},
	// A socket write whose socket the uprobe could not resolve (a Go
	// net.Conn that is neither a *net.TCPConn nor a known wrapper of one):
	// its references are staged for the process's next send on any socket
	// (a Go write's: its goroutine's).
	{"xor_conn_unbound", eventInfo},
	// An unbound Go write whose goroutine wrote to another Conn before its
	// send (TLS in TLS: the inner Conn's records go out as the outer's
	// plaintext): dropped, its placeholders go out as written.
	{"xor_conn_nested", eventUnrewritten},
	// Memory-BIO writes (Node, Bun) are bound to the socket of their SSL's
	// ClientHello random: a send of the process on another socket, or on one
	// whose ClientHello kloak did not see (opened before it attached), does
	// not take them.
	{"membio_other_conn", eventInfo},
	{"membio_no_hello", eventInfo},
	// A memory-BIO write whose place in the TLS stream was before its send:
	// its placeholders go out as written.
	{"membio_anchor_sent", eventUnrewritten},
	// A memory-BIO write not staged: its connection had MEMBIO_QUEUE_MAX
	// writes no send took. Its placeholders go out as written.
	{"membio_queue_full", eventUnrewritten},
	// A BoringSSL (Bun) memory-BIO write retried after SSL_ERROR_WANT_WRITE:
	// counted and staged at its first attempt only.
	{"membio_count_retry", eventInfo},
	// A memory-BIO connection's record count disagreed with the library's
	// (a write kloak missed, a KeyUpdate, a new epoch, an evicted count), or
	// the send that places it is not what the count says: the connection's
	// writes are refused from then on.
	{"membio_count_bad", eventInfo},
	{"membio_base_mismatch", eventInfo},
	// A memory-BIO write with no exact place in its connection's TLS stream
	// (no ClientHello random, no count, a count refused): its placeholders
	// go out as written.
	{"membio_unplaced", eventUnrewritten},
	// The send that places a counted connection holds two records that are
	// its first, or a TLS 1.2 record's explicit nonce is not its sequence
	// number: the connection's writes are refused (membio_unplaced).
	{"membio_base_ambiguous", eventInfo},
	{"membio_nonce_mismatch", eventInfo},
	// A TLS 1.3 counted connection's first record cannot be checked: no
	// fixed-nonce offset for the build, the write key unreadable, or a first
	// write too short to check; or records of the count's lengths of which
	// none decrypts to its first write: its writes are refused.
	{"membio_base_nokey", eventInfo},
	{"membio_base_ks_mismatch", eventInfo},
	{"membio_base_short", eventInfo},
	// An OpenSSL GCM context passed the self-pointer gate at a distro
	// build's key schedule offset (Ubuntu 24.04's 3.0.13): its H is used.
	{"ossl_gcm_gate_alt", eventInfo},
	// The node's pool of published writes was full (--ledger-pending-writes):
	// the write, and the rest of a placeholder it cut in the connection's
	// next writes, go out as written.
	{"ledger_pending_full", eventUnrewritten},
	{"ledger_pending_cont", eventUnrewritten},
	// A placeholder cut by HTTP framing (HTTP/2 frame headers, chunk-size
	// lines) referenced around it: rewritten.
	{"xor_framed_h2", eventInfo},
	{"xor_framed_chunked", eventInfo},
	// A placeholder cut by bytes that are not the framing that can be there,
	// by a frame of another stream or kind, by framing longer than a gap may
	// be, or that goes on past its stream's end; or one needing more
	// references, pieces per TLS record or walk steps than a write has: it
	// (its rest, for one begun in an earlier write) goes out as written.
	{"xor_gap_bad", eventUnrewritten},
	{"xor_gap_stream", eventUnrewritten},
	{"xor_gap_interleaved", eventUnrewritten},
	{"xor_gap_long", eventUnrewritten},
	{"xor_gap_end", eventUnrewritten},
	{"xor_gap_refs", eventUnrewritten},
	{"xor_gap_dense", eventUnrewritten},
	{"xor_gap_steps", eventUnrewritten},
	// xor_pending full (--ledger-pending-writes) or its update failed: the
	// write was not staged, its placeholders go out as written.
	{"xor_pending_full", eventUnrewritten},
	{"xor_pending_fail", eventUnrewritten},
	// A BoringSSL (Bun) memory-BIO write on a server SSL: no record count,
	// which only a client's sends use (membio_count_entry).
	{"membio_count_server", eventInfo},
	// A queued memory-BIO write dropped when its connection's queue
	// overflowed (membio_queue_full): its placeholders go out as written.
	{"membio_queue_dropped", eventUnrewritten},
	// Memory-BIO writes queued, by how deep their connection's queue was
	// with them (the writes no send took yet): how close applications come
	// to MEMBIO_QUEUE_MAX (128).
	{"membio_queue_depth_1", eventInfo},
	{"membio_queue_depth_2_8", eventInfo},
	{"membio_queue_depth_9_32", eventInfo},
	{"membio_queue_depth_33_64", eventInfo},
	{"membio_queue_depth_65_128", eventInfo},
	{"membio_cont_evicted", eventUnrewritten},
	{"ledger_poison_expired", eventUnrewritten},
	{"ledger_poison_unplaced", eventUnrewritten},
	{"ledger_poison_no_h", eventUnrewritten},
	{"ledger_poison_replaced", eventUnrewritten},
	{"ledger_poison_fail", eventUnrewritten},
	// An OpenSSL TLS 1.3 connection that pads its records (block padding, a
	// padding callback, handshake record padding), or whose padding settings
	// could not be read: its writes go out as written (ossl_write_pads).
	{"ossl_pad_block", eventUnrewritten},
	{"ossl_pad_callback", eventUnrewritten},
	{"ossl_pad_hs", eventUnrewritten},
	{"ossl_pad_unread", eventUnrewritten},
	// tc_icmp_scrub dropped an inbound ICMP / ICMPv6 error message whose
	// quote carried the patched ciphertext of a pod packet's TCP payload
	// back toward the pod (where it could be decrypted to the real secret).
	{"icmp_scrubbed", eventDropped},
}

// ledgerEvents are ledger_counters' indexes, in the order of the LDG_* enum
// in bpf/tc_ledger.h, named "ledger_" and the constant without LDG_
// (TestLedgerCounterNames checks them against the enum).
var ledgerEvents = []dataplaneEvent{
	{"ledger_enter", eventInfo},
	{"ledger_adopted", eventInfo},
	// A published write tc could not adopt: gone from the pool before tc
	// read it (swept), too old, or malformed. It goes out as written.
	{"ledger_slot_lost", eventUnrewritten},
	{"ledger_slot_torn", eventInfo},
	{"ledger_slot_expired", eventUnrewritten},
	{"ledger_slot_bad", eventUnrewritten},
	{"ledger_write_retry", eventInfo},
	{"ledger_writes_full", eventInfo},
	// No ledger for the socket (sk_storage memory): its writes go out as
	// written.
	{"ledger_create_fail", eventUnrewritten},
	{"ledger_busy_drop", eventDropped},
	{"ledger_stale_owner", eventInfo},
	{"ledger_cookie_reset", eventInfo},
	{"ledger_hdr_wait_drop", eventDropped},
	// tc lost a write's record chain (a header not seen in time, not a
	// valid header, two copies that differ, a record that cannot be the
	// write's, an unknown TLS version, a write whose records never came): the
	// rest of the write goes out as written.
	{"ledger_lost_stall", eventUnrewritten},
	{"ledger_lost_invalid", eventUnrewritten},
	{"ledger_lost_conflict", eventUnrewritten},
	{"ledger_version_unknown", eventUnrewritten},
	{"ledger_write_expired", eventUnrewritten},
	{"ledger_lost_misfit", eventUnrewritten},
	{"ledger_membio_taken", eventInfo},
	// A memory-BIO write's record at its place was not of the length its
	// connection's count gives it: the rest goes out as written.
	{"ledger_membio_misfit", eventUnrewritten},
	{"ledger_decided", eventInfo},
	// A record tc refused to patch: a byte it changes had already left, the
	// GHASH stage refused it, the node's --ledger-bytes or the connection's
	// window was full, or an earlier piece of its placeholder was refused. Its
	// placeholders go out as written.
	{"ledger_refused_late", eventUnrewritten},
	{"ledger_refused_ghash", eventUnrewritten},
	{"ledger_refused_full", eventUnrewritten},
	{"ledger_refused_window", eventUnrewritten},
	{"ledger_refused_taint", eventUnrewritten},
	{"ledger_budget_drop", eventDropped},
	{"ledger_tailcall_fail", eventDropped},
	{"ledger_resume_lost", eventDropped},
	{"ledger_patched_range", eventInfo},
	{"ledger_patched_tag", eventInfo},
	// A record's delta chunk was gone when a segment of it left (its secret
	// changed more than the grace period ago): the record is freed.
	{"ledger_chunk_missing", eventUnrewritten},
	{"ledger_pull_fail", eventDropped},
	{"ledger_skb_fail", eventDropped},
	{"ledger_freed_acked", eventInfo},
	{"ledger_freed_expired", eventInfo},
	{"ledger_rec_gone", eventInfo},
	{"ledger_apply_budget_drop", eventDropped},
	{"ledger_chain_busy", eventDropped},
	{"ledger_chain_lost", eventDropped},
	{"ledger_stale_chain", eventInfo},
	// The GHASH stage refused a record whose write's H is zero (the producer
	// paths refuse one first): its placeholders go out as written.
	{"ledger_refused_key", eventUnrewritten},
	// A segment past the writes tc adopted while the next one the inbox
	// counts cannot be read from the pool yet: held back (LEDGER_MISS_NS).
	{"ledger_pending_wait_drop", eventDropped},
	{"ledger_renewed", eventInfo},
	// A record with more pieces of its write's references than the GHASH
	// stage takes: the uprobe keeps writes from that, so never expected.
	{"ledger_refused_spans", eventUnrewritten},
}

// dataplaneEvents are the metric's events: debug_counters' then
// ledger_counters' (counterSource reads them in that order).
var dataplaneEvents = append(slices.Clip(debugEvents), ledgerEvents...)

func eventNames(events []dataplaneEvent) []string {
	names := make([]string, len(events))
	for i, e := range events {
		names[i] = e.name
	}
	return names
}

// debugCounterNames and ledgerCounterNames are the events' names, by
// index of their map.
var (
	debugCounterNames  = eventNames(debugEvents)
	ledgerCounterNames = eventNames(ledgerEvents)
)

// counterSource reads the data plane's event counters: one total per
// dataplaneEvents entry, summed over CPUs.
type counterSource interface {
	readCounters() ([]uint64, error)
}

// dataplaneCollector is the Prometheus collector of the data plane's event
// counters (see the top of this file). Safe for concurrent use.
type dataplaneCollector struct {
	desc *prometheus.Desc

	mu     sync.Mutex
	source counterSource // nil: no data plane
	// last is what the source read last; base what earlier sources (or
	// values that went down) left, which the totals add.
	last, base []uint64
}

func newDataplaneCollector() *dataplaneCollector {
	return &dataplaneCollector{
		desc: prometheus.NewDesc("kloak_dataplane_events_total",
			"Events counted by the node's eBPF data plane, summed over CPUs. "+
				`class: "unrewritten" (a placeholder went out without its real value: a failure or a limit), `+
				`"refused" (the policy refused a rewrite, or a connect to a virtual IP), "dropped" (a packet the data plane dropped), `+
				`"audit" (what an audit mode let through), "info" (normal work, diagnostics).`,
			[]string{"event", "class"}, nil),
		last: make([]uint64, len(dataplaneEvents)),
		base: make([]uint64, len(dataplaneEvents)),
	}
}

// dataplaneMetrics is the controller's collector, on controller-runtime's
// registry (the metrics endpoint): the manager sets its source.
var dataplaneMetrics = newDataplaneCollector()

func init() {
	ctrlmetrics.Registry.MustRegister(dataplaneMetrics)
}

// setSource makes the collector read src. Another source than the one read
// last is another data plane, whose counters started at 0: the totals so
// far are kept, and src's add to them.
func (c *dataplaneCollector) setSource(src counterSource) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if src == c.source {
		return
	}
	for i := range c.last {
		c.base[i] += c.last[i]
		c.last[i] = 0
	}
	c.source = src
}

// clearSource stops the collector reading src, if it reads it: before src
// is closed. The totals are kept for a next source (setSource).
func (c *dataplaneCollector) clearSource(src counterSource) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.source == src {
		c.source = nil
	}
}

func (c *dataplaneCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

// Collect reads the source and reports every event's total. A value that
// went down (the counters started again) is a reset: the total carries on
// from what it reached. A failed read reports the last totals.
func (c *dataplaneCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.source == nil {
		return
	}
	if vals, err := c.source.readCounters(); err == nil {
		for i := range c.last {
			var v uint64
			if i < len(vals) {
				v = vals[i]
			}
			if v < c.last[i] {
				c.base[i] += c.last[i]
			}
			c.last[i] = v
		}
	}
	for i, e := range dataplaneEvents {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.CounterValue,
			float64(c.base[i]+c.last[i]), e.name, string(e.class))
	}
}

// dataplaneTotals returns the counters' totals by event name, for logs.
func dataplaneTotals(src counterSource) (map[string]uint64, error) {
	vals, err := src.readCounters()
	if err != nil {
		return nil, err
	}
	if len(vals) < len(dataplaneEvents) {
		return nil, fmt.Errorf("%d counters, want %d", len(vals), len(dataplaneEvents))
	}
	out := make(map[string]uint64, len(dataplaneEvents))
	for i, e := range dataplaneEvents {
		out[e.name] = vals[i]
	}
	return out, nil
}
