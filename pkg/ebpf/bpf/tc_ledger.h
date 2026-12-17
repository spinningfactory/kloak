// tc_ledger.h — The tc ledger (spinningfactory/kloak#383 phases 2 and 3;
// notes/ledger-design.md, contract types in ledger_types.h). BPF only:
// tls_uprobe.c includes it before tc_egress_patch.
//
// The ledger patches a write's placeholders wherever its records and tags
// fall: in any segment, retransmissions included, across records. The
// tcp_sendmsg kprobe publishes each write (its references to verified
// placeholders, anchored at the TCP sequence number its first record starts
// at) in ledger_inbox. tc_egress_patch hands the segments of a connection with
// a published write, or with ledger state, to tc_ledger, which
//   - adopts the published writes into the connection's ledger_conn;
//   - follows the write's record headers as the segments carry them, and at
//     each header decides the record all or nothing: its pieces of the
//     placeholders, and the tag delta, from the GHASH stage (tail call to
//     tc_ghash_stage, which tail-calls back here);
//   - XORs into every segment the decided ranges and tag bytes it holds, the
//     delta read from secret_chunks;
//   - frees decided records once acknowledged (snd_una) or expired.
// A segment that would carry bytes of a record unpatched (past a header not
// seen yet, while another CPU holds the ledger, when the skb cannot be made
// writable) is dropped: TCP sends it again.
//
// A connection is the ledger's when it has a ledger_inbox entry or a
// ledger; every other segment leaves as it is.

#ifndef KLOAK_TC_LEDGER_H
#define KLOAK_TC_LEDGER_H

#ifndef TC_ACT_SHOT
#define TC_ACT_SHOT 2
#endif

_Static_assert(XOR_MAX_REFS == GHASH_JOB_MAX_SPANS,
               "a record's pieces are its GHASH job's spans");
_Static_assert(TC_PROG_GHASH_STAGE < TC_PROG_ARRAY_LEN &&
                   TC_PROG_LEDGER_RESUME < TC_PROG_ARRAY_LEN,
               "tc_prog_array holds the ledger's slots");
_Static_assert((1u << (LEDGER_REC_SEARCH_STEPS - 1)) >= LEDGER_MAX_RECS_PER_CONN,
               "the binary search covers a whole window");
_Static_assert((LEDGER_MAX_WRITES & (LEDGER_MAX_WRITES - 1)) == 0 &&
                   (XOR_MAX_REFS & (XOR_MAX_REFS - 1)) == 0,
               "the ledger's rings are indexed with masks");

// ============================================================================
// Counters: why a write, record or segment was not patched as it came.
// ledgerCounterNames in uprobe.go must match.
// ============================================================================

enum {
  LDG_ENTER = 0,       // tc_ledger ran for a segment
  LDG_ADOPTED,         // a published write adopted
  LDG_SLOT_LOST,       // a published write tc could not read within LEDGER_MISS_NS (swept)
  LDG_SLOT_TORN,       // an inbox or slot checksum did not match (copied while recycled): retried
  LDG_SLOT_EXPIRED,    // a slot older than LEDGER_SLOT_TTL_NS when adopted, a generation no longer current
  LDG_SLOT_BAD,        // a slot without references, or with too many
  LDG_WRITE_RETRY,     // a write anchored before what was already followed: a retry, dropped
  LDG_WRITES_FULL,     // adoption deferred: LEDGER_MAX_WRITES writes being followed
  LDG_CREATE_FAIL,     // no ledger could be created (sk_storage: optmem): the writes go out unpatched
  LDG_BUSY_DROP,       // another CPU held the ledger: segment dropped
  LDG_STALE_OWNER,     // an owner older than LEDGER_OWNER_STALE_NS taken over
  LDG_COOKIE_RESET,    // tests' ledger_conns: the entry was another socket's: reset
  LDG_HDR_WAIT_DROP,   // segment past a header not seen yet: dropped
  LDG_LOST_STALL,      // a header not seen within LEDGER_STALL_NS: rest of the write unpatched
  LDG_LOST_INVALID,    // no valid record header where one was due: rest of the write unpatched
  LDG_LOST_CONFLICT,   // a header byte differs between two copies: rest of the write unpatched
  LDG_VERSION_UNKNOWN, // write of unknown TLS version whose first record is not exactly it: refused
  LDG_WRITE_EXPIRED,   // a write whose first header did not come within LEDGER_SLOT_TTL_NS
  LDG_LOST_MISFIT,     // a record in a write's chain that cannot be the write's (TLS 1.3
                       // post-handshake message, key change): rest of the write unpatched
  LDG_MEMBIO_TAKEN,    // memory-BIO write already decided
  LDG_MEMBIO_MISFIT,   // memory-BIO write: a record at its place not of the length its
                       // connection's count gives (the rest goes out as written)
  LDG_DECIDED,         // record decided: its ranges and tag delta kept
  LDG_REFUSED_LATE,    // record refused: a byte it changes already left
  LDG_REFUSED_GHASH,   // record refused by the GHASH stage (chunk, gen, range)
  LDG_REFUSED_FULL,    // record refused: ledger_recs full (the node's --ledger-bytes)
  LDG_REFUSED_WINDOW,  // record refused: LEDGER_MAX_RECS_PER_CONN unacknowledged records
  LDG_REFUSED_TAINT,   // piece skipped: its placeholder was refused in an earlier record
  LDG_BUDGET_DROP,     // more decisions than one skb's tail calls allow: dropped
  LDG_TAILCALL_FAIL,   // a tail call failed (tc_ledger or the GHASH stage not wired)
  LDG_RESUME_LOST,     // resumed after the GHASH stage without holding the ledger
  LDG_PATCHED_RANGE,   // a range's bytes XORed into a segment
  LDG_PATCHED_TAG,     // a tag's bytes XORed into a segment
  LDG_CHUNK_MISSING,   // a delta chunk gone when applying: the record freed
  LDG_PULL_FAIL,       // bpf_skb_pull_data failed: dropped
  LDG_SKB_FAIL,        // an skb load or store failed: dropped
  LDG_FREED_ACKED,     // record freed: acknowledged
  LDG_FREED_EXPIRED,   // record freed: past its TTL
  LDG_REC_GONE,        // a record of the window not in ledger_recs (swept: expired long ago)
  LDG_APPLY_BUDGET_DROP, // more than LEDGER_APPLY_MAX_RECS decided records in a segment: dropped
  LDG_CHAIN_BUSY,      // another chain on this CPU held the scratch (PREEMPT_RT): dropped
  LDG_CHAIN_LOST,      // a stage found the scratch taken over by another chain: dropped
  LDG_STALE_CHAIN,     // a chain older than LEDGER_OWNER_STALE_NS taken over on this CPU
  LDG_REFUSED_KEY,     // record refused by the GHASH stage: the write's H is zero
  LDG_PENDING_WAIT_DROP, // segment past the adopted writes while the next one is not readable: dropped
  LDG_RENEWED,         // a slot or write past LEDGER_SLOT_TTL_NS, its generations current: renewed
  LDG_REFUSED_SPANS,   // record refused: its pieces of the write's references are more than GHASH_JOB_MAX_SPANS
  LDG_MAX,
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 64); // must be >= LDG_MAX
  __type(key, __u32);
  __type(value, __u64);
} ledger_counters SEC(".maps");
_Static_assert(LDG_MAX <= 64, "ledger_counters holds every counter");

static __always_inline void ldg_inc(__u32 idx) {
  __u64 *val = bpf_map_lookup_elem(&ledger_counters, &idx);
  if (val)
    __sync_fetch_and_add(val, 1);
}

// ============================================================================
// Maps
// ============================================================================

// Pending writes: ledger_inbox and ledger_pending, published by the
// tcp_sendmsg kprobe (tls_uprobe.c, ledger_publish).

// The ledger of each socket with writes to patch (ledger_types.h: why
// sk_storage), created zeroed.
struct {
  __uint(type, BPF_MAP_TYPE_SK_STORAGE);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __type(key, int);
  __type(value, struct ledger_conn);
} ledger_sk SEC(".maps");

// Tests only (ledger_storage_hash): the ledgers in a hash map, as
// BPF_PROG_TEST_RUN's sockets do not outlive one run. tc never deletes an
// entry (one deleted while another CPU holds a pointer to it can be reused
// under that pointer); the lifecycle sweep deletes idle ones.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __uint(max_entries, 4096);
  __type(key, struct ledger_key);
  __type(value, struct ledger_conn);
} ledger_conns SEC(".maps");

// Load-time constant: 1 puts the ledgers in ledger_conns (tests), 0 (what the
// controller loads) in ledger_sk; the verifier prunes the other path.
volatile const __u32 ledger_storage_hash = 0;
// Load-time constant: LEDGER_MIN_FRAGMENT, what the controller loads. Tests
// that cut tiny records every way lower it.
volatile const __u32 ledger_min_fragment = LEDGER_MIN_FRAGMENT;

// The decided records of every ledger, keyed by (ledger id, ordinal)
// (ledger_types.h). max_entries is set at load from the controller's
// --ledger-bytes; a record that finds it full is refused (LDG_REFUSED_FULL).
// Entries are allocated as records are decided (BPF_F_NO_PREALLOC). A ledger
// deletes its own records once acknowledged or expired; the lifecycle sweep
// deletes those of closed sockets, LEDGER_REC_SWEEP_GRACE_NS after they
// expire.
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __uint(max_entries, 65536);
  __type(key, struct ledger_rec_key);
  __type(value, struct ledger_rec);
} ledger_recs SEC(".maps");

// An all-zero ledger_conn, the value a new ledger_conns entry is created
// from (a memset that large is not inlined). Never written. Bytes, not a struct
// ledger_conn: a helper may not read a map value across its bpf_spin_lock
// (the update leaves the new entry's lock alone anyway).
struct ledger_conn_bytes {
  __u8 b[sizeof(struct ledger_conn)];
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct ledger_conn_bytes);
} ledger_conn_zero SEC(".maps");

// Memory-BIO writes decided (membio_id), at their first record: a write the
// kprobe could not bind to its connection (no client-random offset for its
// library) is published on every connection of the process, and is matched
// by its records' lengths on whichever carries them first; the others must
// not patch records of the same lengths (§7).
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 1024);
  __type(key, __u64);
  __type(value, __u64);
} ledger_membio_done SEC(".maps");

// What tc_ledger knows of the segment, across its tail calls (tc only). The
// chain of one packet has it to itself while it holds this CPU's
// ledger_chain.
#define LEDGER_PHASE_NONE 0
#define LEDGER_PHASE_ENTRY 1 // set by tc_egress_patch
#define LEDGER_PHASE_GHASH 2 // set before the tail call to the GHASH stage

// ledger_decide's walk over the pieces of a write's references that a record
// holds (ledger_decide_step): the reference and piece next, and what it found.
struct ledger_decide_cur {
  struct ledger_cursor cur;   // the cursor at its header (layout: ledger_pkt.layout)
  __u32 rec_end;              // write offset after its plaintext
  __u32 n_refs;               // the write's references
  __u32 k;                    // reference next
  __u32 j;                    // its piece next
  __u32 refs_here;            // references with a piece in the record
  __u32 first;                // sequence number of the first byte it changes
  __u32 overflow;             // more pieces than GHASH_JOB_MAX_SPANS
  __u32 refused;              // the write's refused_refs
  struct xor_ref refs[XOR_MAX_REFS]; // the write's references
};

struct ledger_pkt {
  struct ledger_key key;
  __u64 now;
  __u64 cookie;          // bpf_get_socket_cookie
  __u64 rec_write;       // slot.seq of the write the record being decided is from
  __u32 phase;
  __u32 payload_off;     // TCP payload offset in the skb
  __u32 pkt_seq;
  __u32 pkt_len;
  __u32 decisions;       // GHASH jobs this packet
  __u32 drop;            // the segment must not leave
  __u32 me;              // ledger_conn.owner value: CPU + 1
  __u32 rec_new_taint;   // refs the pending record tainted, cleared if it is decided
  struct ledger_rec rec; // the record being decided
  struct ledger_rec_layout layout; // layout of the record at the cursor (for ledger_decide)
  struct ledger_slot slot; // a slot being adopted
  struct ledger_inbox inbox; // the connection's inbox, as last read (ledger_inbox_read)
  struct ledger_pending_key pk; // the slot being adopted's key
  struct ledger_decide_cur dc; // ledger_decide's walk over the write's pieces
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct ledger_pkt);
} ledger_pkt_scratch SEC(".maps");

// ============================================================================
// One chain per CPU (ledger_chain)
//
// A packet's chain (tc_egress_patch -> tc_ledger -> tc_ghash_stage ->
// tc_ledger ...) keeps its state in per-CPU scratch: ledger_pkt_scratch,
// and the GHASH stage's ghash_job and ghash_engine_scratch. That needs no
// other chain to run on the CPU between its first stage and its last. tc
// runs in softirq or with BH disabled (__netif_receive_skb_core and
// __dev_queue_xmit under rcu_read_lock_bh, net/core/dev.c), which holds
// that on a kernel without PREEMPT_RT, and on PREEMPT_RT up to 6.17 (BH
// sections are preemptible there, but serialized per CPU by
// softirq_ctrl.lock, kernel/softirq.c). It does not hold on PREEMPT_RT 6.18
// and later without CONFIG_PREEMPT_RT_NEEDS_BH_LOCK (the default): that
// per-CPU lock is gone and two softirq threads can interleave on a CPU,
// migration disabled only. BPF_PROG_RUN does the same up to 6.2: there
// bpf_test_run (net/bpf/test_run.c) runs a tc program under rcu_read_lock
// and migrate_disable only; 6.3 added local_bh_disable around it.
//
// So a chain holds its CPU's ledger_chain from tc_egress_patch's hand-off to
// its last stage, and carries the token in skb->cb[0]: another chain that
// finds the CPU held drops a segment the ledger claims (TCP sends it again),
// and every stage checks the token before it trusts the scratch. With one
// chain per CPU, ledger_conn.owner == CPU + 1 means this CPU's previous
// chain ended without releasing the ledger (ledger_own).
// ============================================================================

struct ledger_chain {
  struct bpf_spin_lock lock;
  __u32 holder; // token of the chain holding this CPU, 0 if none
  __u32 seq;    // last token handed out on this CPU
  __u32 _pad;
  __u64 since;  // bpf_ktime_get_ns() when holder took it
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY); // not per-CPU: bpf_spin_lock
  __uint(max_entries, 1024);        // the possible CPUs, set at load (uprobe.go)
  __type(key, __u32);               // bpf_get_smp_processor_id()
  __type(value, struct ledger_chain);
} ledger_chain SEC(".maps");

// ledger_age is now - since, 0 when since is later: a chain that read the
// clock before another one took the lock must not see it as stale.
static __always_inline __u64 ledger_age(__u64 now, __u64 since) {
  return (__s64)(now - since) > 0 ? now - since : 0;
}

// ledger_chain_take takes this CPU for a chain, returning its token (never
// 0), or 0 if another chain holds it.
static __always_inline __u32 ledger_chain_take(__u64 now) {
  __u32 cpu = bpf_get_smp_processor_id();
  struct ledger_chain *c = bpf_map_lookup_elem(&ledger_chain, &cpu);
  if (!c)
    return 0;
  __u32 token = 0;
  int stale = 0;
  bpf_spin_lock(&c->lock);
  if (c->holder == 0 || ledger_age(now, c->since) > LEDGER_OWNER_STALE_NS) {
    stale = c->holder != 0;
    token = c->seq + 1;
    if (token == 0)
      token = 1;
    c->seq = token;
    c->holder = token;
    c->since = now;
  }
  bpf_spin_unlock(&c->lock);
  if (stale)
    ldg_inc(LDG_STALE_CHAIN);
  return token;
}

// ledger_chain_held reports whether the chain of token still holds this CPU.
static __always_inline int ledger_chain_held(__u32 token) {
  __u32 cpu = bpf_get_smp_processor_id();
  struct ledger_chain *c = bpf_map_lookup_elem(&ledger_chain, &cpu);
  return c && token != 0 && *(volatile __u32 *)&c->holder == token;
}

// ledger_chain_release ends the chain of token, reporting whether it still
// held the CPU (if not, another chain took the scratch over and what this
// one did to its segment cannot be trusted).
static __always_inline int ledger_chain_release(__u32 token) {
  __u32 cpu = bpf_get_smp_processor_id();
  struct ledger_chain *c = bpf_map_lookup_elem(&ledger_chain, &cpu);
  if (!c || token == 0)
    return 0;
  int held = 0;
  bpf_spin_lock(&c->lock);
  if (c->holder == token) {
    c->holder = 0;
    held = 1;
  }
  bpf_spin_unlock(&c->lock);
  return held;
}

// ============================================================================
// Ownership (ledger_types.h, ledger_conn)
// ============================================================================

static __always_inline int ledger_own(struct ledger_conn *lc, __u32 me,
                                      __u64 now) {
  int got = 0, stale = 0;
  bpf_spin_lock(&lc->lock);
  // owner == me: this CPU's last chain ended without releasing it (one
  // chain per CPU: ledger_chain). The age is 0 for an owner that took the
  // ledger after p->now was read (on another CPU).
  if (lc->owner == 0 || lc->owner == me ||
      ledger_age(now, lc->owner_since) > LEDGER_OWNER_STALE_NS) {
    stale = lc->owner != 0 && lc->owner != me;
    lc->owner = me;
    lc->owner_since = now;
    got = 1;
  }
  bpf_spin_unlock(&lc->lock);
  if (stale)
    ldg_inc(LDG_STALE_OWNER);
  return got;
}

static __always_inline void ledger_release(struct ledger_conn *lc, __u32 me) {
  bpf_spin_lock(&lc->lock);
  if (lc->owner == me)
    lc->owner = 0;
  bpf_spin_unlock(&lc->lock);
}

// ============================================================================
// Decided records (ledger_recs): ordinals [rec_first, rec_next) of a ledger,
// in sequence order
// ============================================================================

static __always_inline int ledger_has_recs(const struct ledger_conn *lc) {
  return lc->rec_next != lc->rec_first;
}

// ledger_rec_get returns record ord of lc, or NULL when it is gone (swept
// long after it expired) or its element is being reused for another record.
static __always_inline struct ledger_rec *ledger_rec_get(const struct ledger_conn *lc,
                                                         __u32 ord) {
  struct ledger_rec_key k = {.id = lc->id, .ord = ord};
  struct ledger_rec *r = bpf_map_lookup_elem(&ledger_recs, &k);
  if (r && (r->id != k.id || r->ord != ord))
    return NULL;
  return r;
}

struct ledger_search_ctx {
  const struct ledger_conn *lc;
  __u32 seq;
  __u32 lo, hi; // offsets from rec_first
};

static int ledger_search_step(__u32 i, struct ledger_search_ctx *c) {
  if (c->lo >= c->hi)
    return 1;
  __u32 mid = c->lo + (c->hi - c->lo) / 2;
  struct ledger_rec *r = ledger_rec_get(c->lc, c->lc->rec_first + mid);
  // A record gone was swept LEDGER_REC_SWEEP_GRACE_NS after it expired, and
  // every earlier one expired with it, give or take the slot TTL: search
  // after it.
  if (r && ledger_rec_ends_after(r->hdr_seq, r->end_off, c->seq))
    c->hi = mid;
  else
    c->lo = mid + 1;
  return 0;
}

// ledger_rec_search returns the ordinal of the first record of lc that ends
// after seq (rec_next when none does).
static __always_inline __u32 ledger_rec_search(const struct ledger_conn *lc,
                                               __u32 seq) {
  struct ledger_search_ctx c = {.lc = lc, .seq = seq, .lo = 0,
                                .hi = lc->rec_next - lc->rec_first};
  if (c.hi > LEDGER_MAX_RECS_PER_CONN)
    c.hi = LEDGER_MAX_RECS_PER_CONN;
  bpf_loop(LEDGER_REC_SEARCH_STEPS, ledger_search_step, &c, 0);
  return lc->rec_first + c.lo;
}

// ============================================================================
// Writes
// ============================================================================

static __always_inline struct ledger_write *ledger_cur_write(struct ledger_conn *lc) {
  return &lc->writes[lc->w_head & (LEDGER_MAX_WRITES - 1)];
}

// ledger_pop_write ends the write being followed (or the oldest queued one):
// what the cursor passed is followed, anchors before it are retries.
static __always_inline void ledger_pop_write(struct ledger_conn *lc) {
  if (lc->w_count) {
    lc->w_head++;
    lc->w_count--;
  }
  if (lc->state == LEDGER_FOLLOWING)
    lc->follow_end = lc->cur.hdr_seq;
  lc->state = LEDGER_IDLE;
  ledger_hdr_acc_reset(&lc->acc);
  lc->stall_since = 0;
}

// ledger_lose gives up on the write being followed: no further record of it
// is decided (fail closed), records already decided are still applied.
static __always_inline void ledger_lose(struct ledger_conn *lc, __u32 why) {
  ldg_inc(why);
  ledger_pop_write(lc);
}

// ledger_start_write starts following the oldest queued write, or returns 0.
static __always_inline int ledger_start_write(struct ledger_conn *lc) {
  if (lc->w_count == 0)
    return 0;
  struct ledger_write *w = ledger_cur_write(lc);
  if (lc->state == LEDGER_NEW) {
    lc->follow_end = w->slot.write_seq;
    lc->sent_end = w->slot.write_seq;
  }
  // An anchor before what was followed: a non-blocking write retried after
  // part of its record went out (its anchor is inside that record), or a
  // write whose start left before the ledger knew of it.
  if (ledger_seq_before(w->slot.write_seq, lc->follow_end)) {
    ldg_inc(LDG_WRITE_RETRY);
    lc->w_head++;
    lc->w_count--;
    return 1;
  }
  ledger_cursor_begin(&lc->cur, w->slot.write_seq);
  ledger_hdr_acc_reset(&lc->acc);
  lc->stall_since = 0;
  lc->state = LEDGER_FOLLOWING;
  return 1;
}

// ============================================================================
// Adopting published writes
// ============================================================================

// ledger_inbox_read copies the connection's inbox into p->inbox. Returns 1,
// 0 when it has none (or another socket's: ignored), -1 when the copy is torn
// (the element was recycled under it: read it again on the next segment).
static __always_inline int ledger_inbox_read(struct ledger_pkt *p) {
  struct ledger_inbox *in = bpf_map_lookup_elem(&ledger_inbox, &p->key);
  if (!in)
    return 0;
  __builtin_memcpy(&p->inbox, in, sizeof(p->inbox));
  if (ledger_inbox_csum(&p->inbox) != p->inbox.csum) {
    ldg_inc(LDG_SLOT_TORN);
    return -1;
  }
  // An inbox of another socket behind the same key is not this one's.
  if (p->inbox.cookie && p->inbox.cookie != p->cookie)
    return 0;
  return 1;
}

// ledger_pending_writes reports whether the inbox p->inbox (read) counts
// writes the ledger has not adopted.
static __always_inline int ledger_pending_writes(const struct ledger_pkt *p,
                                                 const struct ledger_conn *lc) {
  if (lc->inbox_epoch != p->inbox.epoch)
    return p->inbox.next_seq > 1;
  return p->inbox.next_seq > lc->adopted_seq + 1;
}

// ledger_refs_current reports whether every reference of a slot is to its
// secret's current generation (secret_map). A slot or write past
// LEDGER_SLOT_TTL_NS whose generations are current is renewed, not expired:
// the store keeps a generation whole for secretStoreGrace (30 s) after
// secret_map stops pointing at it, which is after now, so its records can be
// re-applied until now + LEDGER_REC_TTL_NS. A socket can hold a write back
// for longer than the TTL (a slow or lossy path, a peer that reads slowly).
static __always_inline int ledger_refs_current(const struct ledger_slot *sl) {
  for (__u32 i = 0; i < XOR_MAX_REFS; i++) {
    if (i >= sl->n_refs)
      break;
    struct secret_value *v = bpf_map_lookup_elem(&secret_map, &sl->refs[i].key);
    if (!v || v->gen != sl->refs[i].gen)
      return 0;
  }
  return 1;
}

struct ledger_adopt_ctx {
  struct ledger_pkt *p;
  struct ledger_conn *lc;
};

// ledger_adopt_step adopts the connection's next published write: a
// bpf_loop callback, so that the verifier checks one write's paths once,
// and the segment's following goes on from one state, not from each of the
// unrolled loop's outcomes (clang 21's code for it, unrolled, took tc_ledger
// past the verifier's 1M instructions on x86). 1: stop.
static int ledger_adopt_step(__u32 i, struct ledger_adopt_ctx *c) {
  struct ledger_pkt *p = c->p;
  struct ledger_conn *lc = c->lc;
  __u64 s = lc->adopted_seq + 1;
  if (s >= p->inbox.next_seq)
    return 1;
  if (lc->w_count >= LEDGER_MAX_WRITES) {
    ldg_inc(LDG_WRITES_FULL);
    return 1;
  }
  p->pk.conn = p->key;
  p->pk.epoch = p->inbox.epoch;
  p->pk.seq = s;
  struct ledger_slot *sl = bpf_map_lookup_elem(&ledger_pending, &p->pk);
  int ok = 0;
  if (sl) {
    __builtin_memcpy(&p->slot, sl, sizeof(p->slot));
    ok = p->slot.seq == s && ledger_pending_csum(&p->slot, &p->pk) == p->slot.csum;
    if (!ok)
      ldg_inc(LDG_SLOT_TORN);
  }
  if (!ok) {
    // Counted by the inbox, not readable: not visible on this CPU yet,
    // torn, or swept. Looked at again on the next segments, and given up
    // after LEDGER_MISS_NS (its records then go out as written).
    if (lc->miss_since == 0) {
      lc->miss_since = p->now;
      return 1;
    }
    if (ledger_age(p->now, lc->miss_since) <= LEDGER_MISS_NS)
      return 1;
    ldg_inc(LDG_SLOT_LOST);
    lc->miss_since = 0;
    lc->adopted_seq = s;
    return 0;
  }
  // The slot is the ledger's now: out of the node's pool.
  bpf_map_delete_elem(&ledger_pending, &p->pk);
  lc->miss_since = 0;
  lc->adopted_seq = s;
  // ledger_age: a slot published after this packet read the time (by
  // another CPU, adopted in the middle of the packet) is not from the past.
  if (ledger_age(p->now, p->slot.created_at) > LEDGER_SLOT_TTL_NS) {
    if (!ledger_refs_current(&p->slot)) {
      ldg_inc(LDG_SLOT_EXPIRED);
      return 0;
    }
    ldg_inc(LDG_RENEWED);
    p->slot.created_at = p->now;
  }
  if (p->slot.n_refs == 0 || p->slot.n_refs > XOR_MAX_REFS) {
    ldg_inc(LDG_SLOT_BAD);
    return 0;
  }
  struct ledger_write *w =
      &lc->writes[(lc->w_head + lc->w_count) & (LEDGER_MAX_WRITES - 1)];
  __builtin_memcpy(&w->slot, &p->slot, sizeof(w->slot));
  w->refused_refs = 0;
  w->scanned = 0;
  lc->w_count++;
  ldg_inc(LDG_ADOPTED);
  return 0;
}

// ledger_adopt moves the writes the kprobe published since the last
// adoption from ledger_pending into the ledger, in order, as far as
// LEDGER_MAX_WRITES (ledger-design.md §1.2, consumer protocol); p->inbox
// is the connection's inbox, read.
static __always_inline void ledger_adopt(struct ledger_pkt *p,
                                         struct ledger_conn *lc) {
  if (lc->inbox_epoch != p->inbox.epoch) {
    // A new epoch (the inbox was evicted and created again): the older
    // epoch's slots tc did not adopt are never read; the sweep deletes them.
    lc->inbox_epoch = p->inbox.epoch;
    lc->adopted_seq = 0;
    lc->miss_since = 0;
  }
  // As many steps as the ledger holds writes: a step that gives a lost
  // write up adopts nothing, and the next segment goes on.
  struct ledger_adopt_ctx c = {.p = p, .lc = lc};
  bpf_loop(LEDGER_MAX_WRITES, ledger_adopt_step, &c, 0);
}

// ============================================================================
// Following and deciding (bpf_loop over the headers a segment holds)
// ============================================================================

#define LEDGER_F_DONE 0  // nothing more to follow in this segment
#define LEDGER_F_GHASH 1 // a record's GHASH job is filled: tail-call the stage

struct ledger_follow_ctx {
  struct __sk_buff *skb;
  struct ledger_pkt *p;
  struct ledger_conn *lc;
  int result;
};

// ledger_sock is the segment's socket, as sk_storage needs it.
static __always_inline struct bpf_sock *ledger_sock(struct __sk_buff *skb) {
  struct bpf_sock *sk = skb->sk;
  return sk ? bpf_sk_fullsock(sk) : NULL;
}

// ledger_get returns the connection's ledger, or NULL when it has none.
static __always_inline struct ledger_conn *ledger_get(struct __sk_buff *skb,
                                                      const struct ledger_key *key) {
  if (ledger_storage_hash)
    return bpf_map_lookup_elem(&ledger_conns, key);
  struct bpf_sock *sk = ledger_sock(skb);
  return sk ? bpf_sk_storage_get(&ledger_sk, sk, NULL, 0) : NULL;
}

// Steps of ledger_decide's walk: a piece added, or a reference finished, per
// step; past GHASH_JOB_MAX_SPANS pieces it stops.
#define LEDGER_DECIDE_STEPS (XOR_MAX_REFS * (GHASH_JOB_MAX_SPANS + 2) + 1)

struct ledger_decide_ctx {
  struct ledger_pkt *p;
  struct ghash_job *job;
};

// ledger_decide_step takes the record's next piece of the write's
// references (ledger_decide_cur), as a range of the record and a span of its
// GHASH job.
static int ledger_decide_step(__u32 i, struct ledger_decide_ctx *c) {
  struct ledger_pkt *p = c->p;
  struct ghash_job *job = c->job;
  struct ledger_decide_cur *d = &p->dc;
  struct ledger_rec *r = &p->rec;
  __u32 k = d->k;
  if (k >= d->n_refs || k >= XOR_MAX_REFS)
    return 1;
  barrier_var(k); // keep the mask: older verifiers lose k's bound
  const struct xor_ref *ref = &d->refs[k & (XOR_MAX_REFS - 1)];
  __u32 woff = 0, doff = 0;
  __u32 plen = xor_ref_piece(ref, d->j, &woff, &doff);
  int next = plen == 0 || woff >= d->rec_end;
  struct ledger_piece pc;
  if (!next) {
    d->j++;
    if (!ledger_rec_piece(&d->cur, &p->layout, woff, plen, &pc))
      return 0;
    d->refs_here |= 1u << k;
    if ((d->refused >> k) & 1) {
      ldg_inc(LDG_REFUSED_TAINT);
      next = 1;
    }
  }
  if (next) {
    __u32 nk = k + 1;
    d->k = nk;
    if (nk < d->n_refs && nk < XOR_MAX_REFS) {
      barrier_var(nk);
      d->j = xor_ref_piece_at(&d->refs[nk & (XOR_MAX_REFS - 1)], d->cur.pt_done);
    }
    return 0;
  }
  if (r->n_ranges >= XOR_MAX_REFS) {
    d->overflow = 1; // the uprobe's density rule keeps this from happening
    return 1;
  }
  __u32 n = r->n_ranges & (XOR_MAX_REFS - 1);
  struct ledger_range *rg = &r->ranges[n];
  __builtin_memcpy(&rg->key, &ref->key, sizeof(rg->key));
  rg->gen = ref->gen;
  rg->delta_off = doff + pc.range_off;
  rg->len = pc.len;
  rg->seq = pc.seq;
  struct ghash_job_span *sp = &job->spans[n];
  __builtin_memcpy(&sp->key, &ref->key, sizeof(sp->key));
  sp->gen = ref->gen;
  sp->delta_off = rg->delta_off;
  sp->len = pc.len;
  sp->ct_off = pc.rec_off;
  r->n_ranges = n + 1;
  if (ledger_seq_before(pc.seq, d->first))
    d->first = pc.seq;
  return 0;
}

// ledger_decide works out the record at the cursor (layout in p->layout) of the
// current write: its pieces of the write's placeholders. Global function (KLOAK_GLOBAL_FN):
// verified once on its own rather than per incoming branch state of
// ledger_follow_step. Returns 1 when its GHASH job is filled (the cursor
// already past it), 0 when there is nothing to decide or it was refused (the
// cursor past it too), -1 when it must wait (no tail call left for this skb:
// the cursor stays at its header).
KLOAK_GLOBAL_FN int ledger_decide(struct __sk_buff *skb) {
  __u32 z = 0;
  struct ledger_pkt *p = bpf_map_lookup_elem(&ledger_pkt_scratch, &z);
  if (!p)
    return 0;
  struct ledger_conn *lc = ledger_get(skb, &p->key);
  if (!lc)
    return 0;
  struct ledger_write *w = ledger_cur_write(lc);
  const struct ledger_rec_layout *l = &p->layout;
  struct ledger_rec *r = &p->rec;
  r->hdr_seq = lc->cur.hdr_seq;
  r->end_off = l->end_off;
  r->tag_seq = lc->cur.hdr_seq + l->tag_off;
  r->n_ranges = 0;
  r->expires_at = w->slot.created_at + LEDGER_REC_TTL_NS;
  __u32 n_refs = w->slot.n_refs;
  __u32 refs_here = 0, first = r->tag_seq;
  struct ghash_job *job = bpf_map_lookup_elem(&ghash_job, &z);
  if (!job)
    return 0;
  // Each reference's pieces in the record (one for a plain reference; a
  // reference cut by HTTP framing has a piece per frame or chunk: struct
  // xor_ref), from the first that ends after the record's first byte. A
  // bpf_loop: the verifier would walk a loop over references and pieces
  // once per path through it.
  struct ledger_decide_cur *d = &p->dc;
  d->cur = lc->cur;
  d->rec_end = lc->cur.pt_done + l->pt_len;
  d->n_refs = n_refs;
  d->k = 0;
  d->refused = w->refused_refs;
  __builtin_memcpy(d->refs, w->slot.refs, sizeof(d->refs));
  d->j = xor_ref_piece_at(&d->refs[0], lc->cur.pt_done);
  d->refs_here = 0;
  d->first = first;
  d->overflow = 0;
  struct ledger_decide_ctx dctx = {.p = p, .job = job};
  bpf_loop(LEDGER_DECIDE_STEPS, ledger_decide_step, &dctx, 0);
  if (d->k < n_refs && !d->overflow)
    d->overflow = 1; // the walk did not finish
  refs_here = d->refs_here;
  first = d->first;
  __u32 overflow = d->overflow;
  if (r->n_ranges == 0)
    return 0;
  if (p->decisions >= LEDGER_MAX_DECISIONS_PER_SKB) {
    ldg_inc(LDG_BUDGET_DROP);
    return -1;
  }
  // From here the record is decided now or never: a refusal taints its
  // placeholders, so their later records are not patched either (the server
  // gets a whole shadow, not a mix).
  __u32 taint = refs_here & ~w->refused_refs;
  w->refused_refs |= refs_here;
  if (overflow) {
    ldg_inc(LDG_REFUSED_SPANS);
    return 0;
  }
  if (!ledger_rec_untouched(first, lc->sent_end)) {
    ldg_inc(LDG_REFUSED_LATE);
    return 0;
  }
  if (lc->rec_next - lc->rec_first >= LEDGER_MAX_RECS_PER_CONN) {
    ldg_inc(LDG_REFUSED_WINDOW);
    return 0;
  }
  // Decided if the stage computes the tag delta: the taint is lifted then.
  p->rec_new_taint = taint;
  p->rec_write = w->slot.seq;
  __builtin_memcpy(job->h, w->slot.h, sizeof(job->h));
  job->ct_len = l->ct_len;
  job->nspans = r->n_ranges;
  job->next_prog = TC_PROG_LEDGER_RESUME;
  job->status = GHASH_JOB_PENDING;
  p->decisions++;
  return 1;
}

static int ledger_follow_step(__u32 i, struct ledger_follow_ctx *c) {
  struct ledger_pkt *p = c->p;
  struct ledger_conn *lc = c->lc;
  if (lc->state != LEDGER_FOLLOWING) {
    // Out of adopted writes: the segment (a GSO packet of many writes) may
    // carry writes published since the segment's start.
    if (lc->w_count == 0) {
      int in = ledger_inbox_read(p);
      if (in < 0) {
        p->drop = 1;
        return 1;
      }
      if (in)
        ledger_adopt(p, lc);
      // The inbox counts a write the pool cannot give yet (not visible on
      // this CPU yet, or torn): the rest of the segment may be its records.
      // Held back until it is adopted, or given up (LEDGER_MISS_NS).
      if (in && lc->w_count == 0 && ledger_pending_writes(p, lc) &&
          (lc->state == LEDGER_NEW ||
           ledger_seg_vs_hdr(lc->cur.hdr_seq, p->pkt_seq, p->pkt_len) != LEDGER_SEG_BEFORE)) {
        ldg_inc(LDG_PENDING_WAIT_DROP);
        p->drop = 1;
        return 1;
      }
    }
    if (!ledger_start_write(lc))
      return 1;
  }
  if (lc->state != LEDGER_FOLLOWING)
    return 0; // a retried write was dropped: try the next one
  struct ledger_write *w = ledger_cur_write(lc);
  int membio = w->slot.flags & LEDGER_SLOT_MEMBIO;
  // A memory-BIO write is followed from its exact place in the TLS stream
  // like a socket write; the producer publishes no other (one without that
  // flag is not followed: nothing would tell its records from another
  // write's of the same length).
  if (membio && !(w->slot.flags & LEDGER_SLOT_ANCHORED)) {
    ledger_lose(lc, LDG_MEMBIO_MISFIT);
    return 0;
  }
  // A write whose first record has not come within its references' life.
  if (lc->cur.pt_done == 0 && lc->acc.have == 0 &&
      ledger_age(p->now, w->slot.created_at) > LEDGER_SLOT_TTL_NS) {
    if (!ledger_refs_current(&w->slot)) {
      ledger_lose(lc, LDG_WRITE_EXPIRED);
      return 0;
    }
    ldg_inc(LDG_RENEWED);
    w->slot.created_at = p->now;
  }

  int where = ledger_seg_vs_hdr(lc->cur.hdr_seq, p->pkt_seq, p->pkt_len);
  if (where == LEDGER_SEG_BEFORE)
    return 1;
  int st = LEDGER_HDR_PARTIAL;
  if (where == LEDGER_SEG_HDR) {
    struct ledger_overlap o;
    ledger_seq_overlap(lc->cur.hdr_seq, TLS_RECORD_HDR_LEN, p->pkt_seq,
                       p->pkt_len, &o);
    __u64 m = ledger_len_m1(o.len);
    if (m >= TLS_RECORD_HDR_LEN)
      return 1;
    __u8 src[TLS_RECORD_HDR_LEN] = {};
    if (bpf_skb_load_bytes(c->skb, p->payload_off + o.pkt_off, src, m + 1) < 0) {
      ldg_inc(LDG_SKB_FAIL);
      p->drop = 1;
      return 1;
    }
    st = ledger_hdr_acc_merge(&lc->acc, src, o.range_off, o.len);
    if (st == LEDGER_HDR_CONFLICT) {
      ledger_lose(lc, LDG_LOST_CONFLICT);
      return 0;
    }
  }
  if (st == LEDGER_HDR_PARTIAL) {
    // Header bytes are never changed: a segment that ends inside the header
    // passes. One that reaches past a header not seen whole yet carries
    // bytes of a record not decided: hold it back until the header comes.
    if (where == LEDGER_SEG_HDR &&
        !ledger_seq_before(lc->cur.hdr_seq + TLS_RECORD_HDR_LEN,
                           p->pkt_seq + p->pkt_len))
      return 1;
    if (lc->stall_since == 0) {
      lc->stall_since = p->now;
    } else if (p->now - lc->stall_since > LEDGER_STALL_NS) {
      ledger_lose(lc, LDG_LOST_STALL);
      return 0;
    }
    ldg_inc(LDG_HDR_WAIT_DROP);
    p->drop = 1;
    return 1;
  }
  lc->stall_since = 0;

  // A write of unknown version (no TLS-version offset for its library
  // build, or the producer's version read failed) is patched only when its
  // first record is exactly the write, under one of the two layouts. The
  // producer reads the version for OpenSSL, BoringSSL and Bun (SSL3_STATE),
  // Go crypto/tls and the libcrypto hook.
  if (w->slot.version == 0) {
    __u32 rec_len = 0, nonce = 0;
    if (tls_record_hdr_kind(lc->acc.b, &rec_len) != TLS_REC_APPDATA ||
        !tls_appdata_reclen_match(rec_len, w->slot.write_len, TLS_NONCE_UNKNOWN,
                                  &nonce)) {
      ledger_lose(lc, LDG_VERSION_UNKNOWN);
      return 0;
    }
    w->slot.version = nonce ? TLS_VERSION_1_2 : TLS_VERSION_1_3;
    w->slot.nonce_len = (__u8)nonce;
  }
  int kind = ledger_parse_rec(lc->acc.b, w->slot.version, w->slot.nonce_len,
                              &p->layout);
  if (kind == LEDGER_REC_INVALID) {
    ledger_lose(lc, LDG_LOST_INVALID);
    return 0;
  }
  // TLS 1.3 sends every record as application_data: a post-handshake message
  // (KeyUpdate, NewSessionTicket, post-handshake authentication) among the
  // write's records would take the write's bytes, and the key changes after a
  // KeyUpdate. A record that cannot be the write's next one, or a TLS 1.2
  // handshake or ChangeCipherSpec record once the write's first byte went,
  // refuses the rest of the write (records already decided stay so: they
  // are the write's). Before the first byte, other records are handshake
  // records or the like, which the producer's anchor can precede.
  //
  // A memory-BIO write placed by its connection's record count (BoringSSL:
  // slot.frag set) is exactly the records the count gave it: each record,
  // from the anchor on, of the length the library cuts it to
  // (ledger_membio_rec_len: records of frag bytes, the last the rest).
  // Anything else at its place means the count was not the stream's: the
  // rest of the write goes out as written.
  //
  // A memory-BIO write placed by its BIO's byte count (OpenSSL) starts at
  // the library's output at the write's start, which may begin with a small
  // record it writes before the write's own (a TLS 1.3 KeyUpdate, sent under
  // the old key: the kprobe reads H at the send, after the change): skipped,
  // up to LEDGER_MEMBIO_SCAN.
  if (membio && w->slot.frag) {
    if (kind != LEDGER_REC_APPDATA ||
        p->layout.pt_len != ledger_membio_rec_len(lc->cur.pt_done,
                                                  w->slot.write_len,
                                                  w->slot.frag)) {
      ledger_lose(lc, LDG_MEMBIO_MISFIT);
      return 0;
    }
  } else if ((kind == LEDGER_REC_APPDATA &&
              !ledger_rec_fits_write(lc->cur.pt_done, w->slot.write_len,
                                     p->layout.pt_len, ledger_min_fragment)) ||
             (kind == LEDGER_REC_OTHER && lc->cur.pt_done != 0)) {
    if (membio && kind == LEDGER_REC_APPDATA && lc->cur.pt_done == 0 &&
        p->layout.pt_len < ledger_min_fragment &&
        ++w->scanned < LEDGER_MEMBIO_SCAN) {
      lc->cur.hdr_seq += p->layout.end_off;
      ledger_hdr_acc_reset(&lc->acc);
      return 0;
    }
    ledger_lose(lc, LDG_LOST_MISFIT);
    return 0;
  }

  // A memory-BIO write is decided once: the kprobe may publish it again
  // at a later send of its connection.
  if (membio && kind == LEDGER_REC_APPDATA && lc->cur.pt_done == 0) {
    __u64 one = 1;
    if (bpf_map_update_elem(&ledger_membio_done, &w->slot.membio_id, &one,
                            BPF_NOEXIST)) {
      ledger_lose(lc, LDG_MEMBIO_TAKEN);
      return 0;
    }
  }

  int d = 0;
  if (kind == LEDGER_REC_APPDATA) {
    d = ledger_decide(c->skb);
    if (d < 0) {
      p->drop = 1; // the cursor stays at the header: a retransmission resumes
      return 1;
    }
  }
  ledger_cursor_advance(&lc->cur, &p->layout, kind);
  ledger_hdr_acc_reset(&lc->acc);
  if (ledger_write_done(&lc->cur, w->slot.write_len))
    ledger_pop_write(lc);
  if (d > 0) {
    c->result = LEDGER_F_GHASH;
    return 1;
  }
  return 0;
}

static __always_inline int ledger_follow(struct __sk_buff *skb,
                                         struct ledger_pkt *p,
                                         struct ledger_conn *lc) {
  struct ledger_follow_ctx c = {.skb = skb, .p = p, .lc = lc, .result = LEDGER_F_DONE};
  bpf_loop(LEDGER_MAX_HDRS_PER_SKB, ledger_follow_step, &c, 0);
  return c.result;
}

// ledger_commit stores the record the GHASH stage computed the tag delta of.
static __always_inline void ledger_commit(struct ledger_pkt *p,
                                          struct ledger_conn *lc) {
  __u32 z = 0;
  struct ghash_job *job = bpf_map_lookup_elem(&ghash_job, &z);
  if (!job || job->status != GHASH_JOB_OK) {
    ldg_inc(job && job->status == GHASH_JOB_REFUSED_KEY ? LDG_REFUSED_KEY
                                                        : LDG_REFUSED_GHASH);
    return;
  }
  if (lc->rec_next - lc->rec_first >= LEDGER_MAX_RECS_PER_CONN) {
    ldg_inc(LDG_REFUSED_WINDOW);
    return;
  }
  struct ledger_rec_key k = {.id = lc->id, .ord = lc->rec_next};
  p->rec.id = k.id;
  p->rec.ord = k.ord;
  p->rec._pad = 0;
  __builtin_memcpy(p->rec.tag_delta, job->tag_delta, sizeof(p->rec.tag_delta));
  // The node's records (ledger_recs' max_entries) or memory may be exhausted:
  // refused, as if never decided (its placeholders stay tainted).
  if (bpf_map_update_elem(&ledger_recs, &k, &p->rec, BPF_NOEXIST)) {
    ldg_inc(LDG_REFUSED_FULL);
    return;
  }
  lc->rec_next++;
  ldg_inc(LDG_DECIDED);
  // Lift the taint the decision put on its placeholders, if their write is
  // still the one followed (else it is done: nothing more to taint).
  if (lc->w_count) {
    struct ledger_write *w = ledger_cur_write(lc);
    if (w->slot.seq == p->rec_write)
      w->refused_refs &= ~p->rec_new_taint;
  }
}

// ============================================================================
// Applying (bpf_loop over records x ranges, chunk by chunk, then tags)
// ============================================================================

struct ledger_apply_ctx {
  struct __sk_buff *skb;
  struct ledger_pkt *p;
  struct ledger_conn *lc;
  __u32 first;  // ordinal of the first record that ends after the segment's start
  __u32 n;      // records from first to look at: the last one starts in the segment
  __u32 stopped; // the extent pass reached a record past the segment
  __u32 extent; // end of the last byte to write, from the payload's start
  int failed;
};

struct ledger_chunk_ctx {
  struct __sk_buff *skb;
  __u32 at;  // skb offset of the next byte
  __u32 pos; // delta offset of the next byte
  __u32 rem;
  struct secret_chunk_key ck;
  int missing, failed;
};

struct ledger_buf {
  __u8 b[SECRET_CHUNK_LEN];
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct ledger_buf);
} ledger_apply_buf SEC(".maps");

// The bytes of the delta [pos, pos + rem) one chunk holds: load, XOR, store.
static int ledger_chunk_step(__u32 i, struct ledger_chunk_ctx *c) {
  if (c->rem == 0)
    return 1;
  __u32 idx, off;
  __u32 n = ledger_chunk_span(c->pos, c->rem, &idx, &off);
  __u64 m = ledger_len_m1(n);
  if (m >= SECRET_CHUNK_LEN)
    return 1;
  c->ck.idx = idx;
  struct secret_chunk *ch = bpf_map_lookup_elem(&secret_chunks, &c->ck);
  if (!ch) {
    c->missing = 1;
    return 1;
  }
  __u32 z = 0;
  struct ledger_buf *buf = bpf_map_lookup_elem(&ledger_apply_buf, &z);
  if (!buf)
    return 1;
  if (bpf_skb_load_bytes(c->skb, c->at, buf->b, m + 1) < 0) {
    c->failed = 1;
    return 1;
  }
  // The whole buffer, a constant bound; only n bytes are stored.
  for (__u32 j = 0; j < SECRET_CHUNK_LEN; j++)
    buf->b[j] ^= ch->delta[(off + j) & (SECRET_CHUNK_LEN - 1)];
  if (bpf_skb_store_bytes(c->skb, c->at, buf->b, m + 1, 0) < 0) {
    c->failed = 1;
    return 1;
  }
  c->pos += n;
  c->at += n;
  c->rem -= n;
  return 0;
}

// ledger_rec_extent: the end of the bytes record r changes in the segment.
static __always_inline __u32 ledger_rec_extent(const struct ledger_rec *r,
                                               const struct ledger_pkt *p) {
  struct ledger_overlap o;
  __u32 ext = 0;
  for (__u32 k = 0; k < XOR_MAX_REFS; k++) {
    if (k >= r->n_ranges)
      break;
    if (ledger_seq_overlap(r->ranges[k].seq, r->ranges[k].len, p->pkt_seq,
                           p->pkt_len, &o) &&
        o.pkt_off + o.len > ext)
      ext = o.pkt_off + o.len;
  }
  if (ledger_tag_overlap(r->tag_seq, p->pkt_seq, p->pkt_len, &o) &&
      o.pkt_off + o.len > ext)
    ext = o.pkt_off + o.len;
  return ext;
}

// ledger_rec_live: record r has something to apply now (a record past its
// TTL is never used: its generation may be gone, and the sweep may delete it).
static __always_inline int ledger_rec_live(const struct ledger_rec *r,
                                           const struct ledger_pkt *p) {
  return r->n_ranges != 0 && p->now <= r->expires_at;
}

static int ledger_extent_step(__u32 i, struct ledger_apply_ctx *a) {
  __u32 ord = a->first + i;
  if (ord == a->lc->rec_next) {
    a->stopped = 1;
    return 1;
  }
  struct ledger_rec *r = ledger_rec_get(a->lc, ord);
  if (r) {
    if (!ledger_seq_before(r->hdr_seq, a->p->pkt_seq + a->p->pkt_len)) {
      a->stopped = 1; // it and the later ones start past the segment
      return 1;
    }
    if (ledger_rec_live(r, a->p)) {
      __u32 ext = ledger_rec_extent(r, a->p);
      if (ext > a->extent)
        a->extent = ext;
    }
  }
  a->n = i + 1;
  return 0;
}

// One (record, range) pair: i = record * XOR_MAX_REFS + range.
static int ledger_range_step(__u32 i, struct ledger_apply_ctx *a) {
  __u32 rec = i / XOR_MAX_REFS, k = i % XOR_MAX_REFS;
  if (rec >= a->n)
    return 1;
  struct ledger_rec *r = ledger_rec_get(a->lc, a->first + rec);
  if (!r || !ledger_rec_live(r, a->p) || k >= r->n_ranges)
    return 0;
  struct ledger_range *rg = &r->ranges[k];
  struct ledger_overlap o;
  if (!ledger_seq_overlap(rg->seq, rg->len, a->p->pkt_seq, a->p->pkt_len, &o))
    return 0;
  struct ledger_chunk_ctx c = {};
  c.skb = a->skb;
  c.at = a->p->payload_off + o.pkt_off;
  c.pos = rg->delta_off + o.range_off;
  c.rem = o.len;
  __builtin_memcpy(&c.ck.key, &rg->key, sizeof(c.ck.key));
  c.ck.gen = rg->gen;
  // A range is at most a record's plaintext: 2^14 / chunk + 2 chunk steps.
  bpf_loop(TLS_MAX_PLAINTEXT_LEN / SECRET_CHUNK_LEN + 2, ledger_chunk_step, &c, 0);
  if (c.missing) {
    // Its generation's grace period is over: this record can no longer be
    // made whole. What is left of it leaves unpatched (its tag check fails).
    ldg_inc(LDG_CHUNK_MISSING);
    r->n_ranges = 0;
    return 0;
  }
  if (c.failed || c.rem) {
    a->failed = 1;
    return 1;
  }
  ldg_inc(LDG_PATCHED_RANGE);
  return 0;
}

static int ledger_tag_step(__u32 i, struct ledger_apply_ctx *a) {
  if (i >= a->n)
    return 1;
  struct ledger_rec *r = ledger_rec_get(a->lc, a->first + i);
  if (!r || !ledger_rec_live(r, a->p))
    return 0;
  struct ledger_overlap o;
  if (!ledger_tag_overlap(r->tag_seq, a->p->pkt_seq, a->p->pkt_len, &o))
    return 0;
  __u64 m = ledger_len_m1(o.len);
  if (m >= TLS_GCM_TAG_LEN)
    return 0;
  __u8 win[TLS_GCM_TAG_LEN], buf[TLS_GCM_TAG_LEN] = {};
  __u32 off = a->p->payload_off + o.pkt_off;
  if (bpf_skb_load_bytes(a->skb, off, buf, m + 1) < 0) {
    a->failed = 1;
    return 1;
  }
  ledger_tag_window(r->tag_delta, o.range_off, o.len, win);
  for (int j = 0; j < TLS_GCM_TAG_LEN; j++)
    buf[j] ^= win[j];
  if (bpf_skb_store_bytes(a->skb, off, buf, m + 1, 0) < 0) {
    a->failed = 1;
    return 1;
  }
  ldg_inc(LDG_PATCHED_TAG);
  return 0;
}

// ledger_apply XORs into the segment every decided byte it holds, after
// making the skb writable up to the last of them, so that no store fails
// half way. Returns 0 when the segment must be dropped.
static __always_inline int ledger_apply(struct __sk_buff *skb,
                                        struct ledger_pkt *p,
                                        struct ledger_conn *lc) {
  if (!ledger_has_recs(lc))
    return 1;
  struct ledger_apply_ctx a = {.skb = skb, .p = p, .lc = lc};
  a.first = ledger_rec_search(lc, p->pkt_seq);
  bpf_loop(LEDGER_APPLY_MAX_RECS, ledger_extent_step, &a, 0);
  if (!a.stopped) {
    // More decided records reach into this segment than one pass looks at:
    // its retransmissions are one MSS at most, which they fit in.
    ldg_inc(LDG_APPLY_BUDGET_DROP);
    return 0;
  }
  if (a.extent == 0)
    return 1;
  if (bpf_skb_pull_data(skb, p->payload_off + a.extent) < 0) {
    ldg_inc(LDG_PULL_FAIL);
    return 0;
  }
  bpf_loop(LEDGER_APPLY_MAX_RECS * XOR_MAX_REFS, ledger_range_step, &a, 0);
  if (!a.failed)
    bpf_loop(LEDGER_APPLY_MAX_RECS, ledger_tag_step, &a, 0);
  if (a.failed) {
    ldg_inc(LDG_SKB_FAIL);
    return 0;
  }
  return 1;
}

// ============================================================================
// GC, adoption, the program
// ============================================================================

struct ledger_gc_ctx {
  struct ledger_pkt *p;
  struct ledger_conn *lc;
  __u32 have_una; // snd_una could be read
  __u32 snd_una;
};

// One record at the front of the window: freed when acknowledged or expired
// (records are acknowledged in ordinal order; expiry is about in that order,
// a later one at most LEDGER_SLOT_TTL_NS earlier: it waits for the front).
static int ledger_gc_step(__u32 i, struct ledger_gc_ctx *g) {
  struct ledger_conn *lc = g->lc;
  if (!ledger_has_recs(lc))
    return 1;
  struct ledger_rec_key k = {.id = lc->id, .ord = lc->rec_first};
  struct ledger_rec *r = bpf_map_lookup_elem(&ledger_recs, &k);
  if (r && r->id == k.id && r->ord == k.ord) {
    if (g->have_una && ledger_range_acked(r->hdr_seq, r->end_off, g->snd_una))
      ldg_inc(LDG_FREED_ACKED);
    else if (g->p->now > r->expires_at)
      ldg_inc(LDG_FREED_EXPIRED);
    else
      return 1;
    bpf_map_delete_elem(&ledger_recs, &k);
  } else {
    ldg_inc(LDG_REC_GONE);
  }
  lc->rec_first++;
  return 0;
}

// ledger_gc frees the records the peer acknowledged (snd_una, read from the
// socket without its lock: an older value only keeps records longer) and the
// expired ones, from the front of the window.
static __always_inline void ledger_gc(struct __sk_buff *skb, struct ledger_pkt *p,
                                      struct ledger_conn *lc) {
  if (!ledger_has_recs(lc))
    return;
  struct ledger_gc_ctx g = {.p = p, .lc = lc};
  struct bpf_sock *sk = skb->sk;
  if (sk) {
    sk = bpf_sk_fullsock(sk);
    if (sk) {
      struct bpf_tcp_sock *tp = bpf_tcp_sock(sk);
      if (tp) {
        g.have_una = 1;
        g.snd_una = tp->snd_una;
      }
    }
  }
  bpf_loop(LEDGER_GC_STEPS, ledger_gc_step, &g, 0);
}

// ledger_reset starts a connection's ledger over: a new entry, or the entry
// of a socket that had the same key.
static __always_inline void ledger_reset(struct ledger_conn *lc,
                                         const struct ledger_pkt *p,
                                         __u64 cookie) {
  lc->inbox_epoch = 0;
  lc->adopted_seq = 0;
  lc->miss_since = 0;
  lc->cur.hdr_seq = p->pkt_seq;
  lc->cur.pt_done = 0;
  ledger_hdr_acc_reset(&lc->acc);
  lc->state = LEDGER_NEW;
  lc->sent_end = p->pkt_seq;
  lc->follow_end = p->pkt_seq;
  lc->w_head = 0;
  lc->stall_since = 0;
  lc->w_count = 0;
  lc->cookie = cookie;
  // A new window: the former one's records (a reused tc_dest_key in tests)
  // are left to expire and be swept.
  lc->id = ((__u64)bpf_get_prandom_u32() << 32 | bpf_get_prandom_u32()) | 1;
  lc->rec_first = 0;
  lc->rec_next = 0;
}

#define LEDGER_CONTINUE 1000

// ledger_create creates the connection's ledger, zeroed (last_used 0: set up
// by ledger_begin), or returns NULL.
static __always_inline struct ledger_conn *ledger_create(struct __sk_buff *skb,
                                                         const struct ledger_key *key) {
  if (ledger_storage_hash) {
    __u32 z = 0;
    struct ledger_conn_bytes *zero = bpf_map_lookup_elem(&ledger_conn_zero, &z);
    if (!zero)
      return NULL;
    bpf_map_update_elem(&ledger_conns, key, zero, BPF_NOEXIST);
    return bpf_map_lookup_elem(&ledger_conns, key);
  }
  // Charged to the socket's optmem (notes/ledger-design.md §2.9): may fail.
  struct bpf_sock *sk = ledger_sock(skb);
  return sk ? bpf_sk_storage_get(&ledger_sk, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE)
            : NULL;
}

// ledger_begin is a segment's first pass: find or create the connection's
// ledger, take it, adopt what was published. Returns LEDGER_CONTINUE with
// *out set, or the verdict.
static __always_inline int ledger_begin(struct __sk_buff *skb, struct ledger_pkt *p,
                                        struct ledger_conn **out) {
  int in = ledger_inbox_read(p);
  if (in < 0)
    return TC_ACT_SHOT; // the segment may carry a write it counts: sent again
  struct ledger_conn *lc = ledger_get(skb, &p->key);
  if (!lc) {
    if (!in || p->inbox.next_seq <= 1)
      return TC_PASS;
    lc = ledger_create(skb, &p->key);
    if (!lc) {
      ldg_inc(LDG_CREATE_FAIL);
      return TC_PASS;
    }
  }
  // ledger_conns (tests): an entry of another socket behind the same key is
  // started over only by a socket that published a write of its own (then
  // the key was reused); another one's segments leave it alone.
  if (ledger_storage_hash && lc->last_used && lc->cookie &&
      lc->cookie != p->cookie && !(in && p->inbox.cookie == p->cookie))
    return TC_PASS;
  if (!ledger_own(lc, p->me, p->now)) {
    // Another CPU patches this connection now. A segment of a connection
    // with something to patch is held back: it may carry decided bytes,
    // a header the other CPU has not seen, or a write not adopted yet
    // (read unlocked: at worst a segment more is held back).
    if (lc->w_count || ledger_has_recs(lc) || (in && ledger_pending_writes(p, lc))) {
      ldg_inc(LDG_BUSY_DROP);
      return TC_ACT_SHOT;
    }
    return TC_PASS;
  }
  if (lc->last_used == 0) {
    ledger_reset(lc, p, in ? p->inbox.cookie : 0);
  } else if (ledger_storage_hash && lc->cookie && lc->cookie != p->cookie) {
    ldg_inc(LDG_COOKIE_RESET);
    ledger_reset(lc, p, p->cookie);
  }
  lc->last_used = p->now;
  if (in)
    ledger_adopt(p, lc);
  *out = lc;
  return LEDGER_CONTINUE;
}

// ledger_key_of is the ledger's key of a tc_dest_key and the segment's
// destination port (network byte order).
static __always_inline void ledger_key_of(struct ledger_key *k,
                                          const struct tc_dest_key *key,
                                          __u16 dst_port) {
  __builtin_memcpy(k->dst_ip, key->dst_ip, sizeof(k->dst_ip));
  k->src_port = key->src_port;
  k->dst_port = dst_port;
  k->_pad = 0;
  k->cgroup_id = key->cgroup_id;
}

// ledger_claims reports whether tc_egress_patch hands this connection's
// segments to tc_ledger: it has published writes, or a ledger.
static __always_inline int ledger_claims(struct __sk_buff *skb,
                                         const struct tc_dest_key *key,
                                         __u16 dst_port) {
  struct ledger_key k;
  ledger_key_of(&k, key, dst_port);
  return bpf_map_lookup_elem(&ledger_inbox, &k) || ledger_get(skb, &k);
}

// ledger_enter is tc_egress_patch's tail call into tc_ledger for a segment
// of payload_len bytes at payload_off, sequence number pkt_seq. If the tail
// call fails, a connection with something to patch has its segment dropped
// rather than let through unpatched.
static __always_inline int ledger_enter(struct __sk_buff *skb,
                                        const struct tc_dest_key *key,
                                        __u16 dst_port, __u32 payload_off,
                                        __u32 pkt_seq, __u32 payload_len) {
  __u32 z = 0;
  struct ledger_pkt *p = bpf_map_lookup_elem(&ledger_pkt_scratch, &z);
  if (!p)
    return TC_PASS;
  // The IP length does not cover a BIG TCP skb (its tot_len is 0): what
  // the skb holds past the TCP header does.
  __u32 avail = skb->len > payload_off ? skb->len - payload_off : 0;
  if (payload_len > avail)
    payload_len = avail;
  if (payload_len == 0)
    return TC_PASS;
  __u64 now = bpf_ktime_get_ns();
  __u32 token = ledger_chain_take(now);
  if (!token) {
    // Another chain is between two stages on this CPU (PREEMPT_RT): the
    // scratch is its. The connection has something to patch: hold the
    // segment back.
    ldg_inc(LDG_CHAIN_BUSY);
    return TC_ACT_SHOT;
  }
  skb->cb[0] = token;
  ledger_key_of(&p->key, key, dst_port);
  p->now = now;
  p->cookie = bpf_get_socket_cookie(skb);
  p->phase = LEDGER_PHASE_ENTRY;
  p->payload_off = payload_off;
  p->pkt_seq = pkt_seq;
  p->pkt_len = payload_len;
  p->decisions = 0;
  p->drop = 0;
  p->me = bpf_get_smp_processor_id() + 1;
  bpf_tail_call(skb, &tc_prog_array, TC_PROG_LEDGER_RESUME);
  ldg_inc(LDG_TAILCALL_FAIL);
  p->phase = LEDGER_PHASE_NONE;
  struct ledger_conn *lc = ledger_get(skb, &p->key);
  int v = lc && (lc->w_count || ledger_has_recs(lc)) ? TC_ACT_SHOT : TC_PASS;
  ledger_chain_release(token);
  skb->cb[0] = 0;
  return v;
}

// ledger_run is a tc_ledger stage, on the scratch its chain holds. It
// returns the segment's verdict, or does not return when it tail-calls the
// GHASH stage.
static __always_inline int ledger_run(struct __sk_buff *skb, struct ledger_pkt *p) {
  __u32 phase = p->phase;
  p->phase = LEDGER_PHASE_NONE; // a chain that ends here leaves nothing to resume
  struct ledger_conn *lc = NULL;
  if (phase == LEDGER_PHASE_GHASH) {
    lc = ledger_get(skb, &p->key);
    if (!lc || lc->owner != p->me) {
      ldg_inc(LDG_RESUME_LOST);
      return TC_ACT_SHOT;
    }
    ledger_commit(p, lc);
  } else if (phase == LEDGER_PHASE_ENTRY) {
    ldg_inc(LDG_ENTER);
    int v = ledger_begin(skb, p, &lc);
    if (v != LEDGER_CONTINUE || !lc)
      return v == LEDGER_CONTINUE ? TC_PASS : v;
  } else {
    return TC_PASS;
  }

  if (!p->drop && ledger_follow(skb, p, lc) == LEDGER_F_GHASH) {
    p->phase = LEDGER_PHASE_GHASH;
    bpf_tail_call(skb, &tc_prog_array, TC_PROG_GHASH_STAGE);
    // The record stays undecided (its placeholders tainted), and this
    // segment may hold its bytes.
    p->phase = LEDGER_PHASE_NONE;
    ldg_inc(LDG_TAILCALL_FAIL);
    p->drop = 1;
  }
  if (!p->drop && !ledger_apply(skb, p, lc))
    p->drop = 1;
  ledger_gc(skb, p, lc);
  if (!p->drop) {
    __u32 end = p->pkt_seq + p->pkt_len;
    if (ledger_seq_before(lc->sent_end, end))
      lc->sent_end = end;
  }
  lc->last_used = p->now;
  ledger_release(lc, p->me);
  return p->drop ? TC_ACT_SHOT : TC_PASS;
}

SEC("tc")
int tc_ledger(struct __sk_buff *skb) {
  __u32 z = 0;
  __u32 token = skb->cb[0];
  struct ledger_pkt *p = bpf_map_lookup_elem(&ledger_pkt_scratch, &z);
  if (!p || !ledger_chain_held(token)) {
    // The scratch is another chain's: this one's state is gone.
    ldg_inc(LDG_CHAIN_LOST);
    return TC_ACT_SHOT;
  }
  int v = ledger_run(skb, p);
  // The chain ends here: if another chain took the CPU over meanwhile
  // (stale), what this one did to the segment cannot be trusted.
  if (!ledger_chain_release(token)) {
    ldg_inc(LDG_CHAIN_LOST);
    v = TC_ACT_SHOT;
  }
  skb->cb[0] = 0; // not left to the programs after this one (a CNI's)
  return v;
}

#endif // KLOAK_TC_LEDGER_H
