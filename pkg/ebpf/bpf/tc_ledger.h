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
// The other connections keep the single-record path (tc_pending, filled by
// today's kprobe) until the producer switches over: a connection is the
// ledger's when it has a ledger_inbox or ledger_conns entry.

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
_Static_assert((LEDGER_INBOX_SLOTS & (LEDGER_INBOX_SLOTS - 1)) == 0 &&
                   (LEDGER_MAX_WRITES & (LEDGER_MAX_WRITES - 1)) == 0 &&
                   (LEDGER_MAX_RECS & (LEDGER_MAX_RECS - 1)) == 0 &&
                   (XOR_MAX_REFS & (XOR_MAX_REFS - 1)) == 0,
               "the ledger's rings are indexed with masks");

// ============================================================================
// Counters: why a write, record or segment was not patched as it came.
// ledgerCounterNames in uprobe.go must match.
// ============================================================================

enum {
  LDG_ENTER = 0,       // tc_ledger ran for a segment
  LDG_ADOPTED,         // a published write adopted
  LDG_SLOT_LOST,       // a published write overwritten before tc adopted it
  LDG_SLOT_TORN,       // a slot's checksum did not match (copied while recycled): retried
  LDG_SLOT_EXPIRED,    // a slot older than LEDGER_SLOT_TTL_NS when adopted
  LDG_SLOT_BAD,        // a slot without references, or with too many
  LDG_WRITE_RETRY,     // a write anchored before what was already followed: a retry, dropped
  LDG_WRITES_FULL,     // adoption deferred: LEDGER_MAX_WRITES writes being followed
  LDG_CREATE_FAIL,     // no ledger_conns entry could be created: the writes go out unpatched
  LDG_BUSY_DROP,       // another CPU held the ledger: segment dropped
  LDG_STALE_OWNER,     // an owner older than LEDGER_OWNER_STALE_NS taken over
  LDG_COOKIE_RESET,    // the ledger was another socket's (4-tuple reused): reset
  LDG_HDR_WAIT_DROP,   // segment past a header not seen yet: dropped
  LDG_LOST_STALL,      // a header not seen within LEDGER_STALL_NS: rest of the write unpatched
  LDG_LOST_INVALID,    // no valid record header where one was due: rest of the write unpatched
  LDG_LOST_CONFLICT,   // a header byte differs between two copies: rest of the write unpatched
  LDG_VERSION_UNKNOWN, // write of unknown TLS version whose first record is not exactly it: refused
  LDG_WRITE_EXPIRED,   // a write whose first header did not come within LEDGER_SLOT_TTL_NS
  LDG_WRITE_OVERSHOOT, // a write's records carried more than its length (a foreign record?)
  LDG_MEMBIO_NO_MATCH, // memory-BIO write: no record of its length near the anchor
  LDG_MEMBIO_TAKEN,    // memory-BIO write already decided on another connection
  LDG_DECIDED,         // record decided: its ranges and tag delta kept
  LDG_REFUSED_LATE,    // record refused: a byte it changes already left
  LDG_REFUSED_GHASH,   // record refused by the GHASH stage (chunk, gen, range)
  LDG_REFUSED_FULL,    // record refused: LEDGER_MAX_RECS records kept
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

// Pending writes, published by the tcp_sendmsg kprobe (notes/ledger-design.md
// §1.2: it is the only writer, tc only reads). Defined here until the
// producer lands; one definition stays when the branches meet.
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 4096);
  __type(key, struct tc_dest_key);
  __type(value, struct ledger_inbox);
} ledger_inbox SEC(".maps");

// The ledger of each connection with writes to patch (ledger_types.h: why a
// hash map, why tc never deletes; the lifecycle sweep does).
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(map_flags, BPF_F_NO_PREALLOC);
  __uint(max_entries, 4096);
  __type(key, struct tc_dest_key);
  __type(value, struct ledger_conn);
} ledger_conns SEC(".maps");

// An all-zero ledger_conn, the value a new ledger_conns entry is created
// from (a 3 KB memset is not inlined). Never written. Bytes, not a struct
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

// Memory-BIO writes decided (membio_id): a write is matched by its record's
// length on whichever of the process's connections carries one first; the
// others must not patch a record of the same length (§7).
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 1024);
  __type(key, __u64);
  __type(value, __u64);
} ledger_membio_done SEC(".maps");

// What tc_ledger knows of the segment, across its tail calls (tc only: tc
// softirq does not nest on a CPU, so the chain of one packet has it to
// itself).
#define LEDGER_PHASE_NONE 0
#define LEDGER_PHASE_ENTRY 1 // set by tc_egress_patch
#define LEDGER_PHASE_GHASH 2 // set before the tail call to the GHASH stage

struct ledger_pkt {
  struct tc_dest_key key;
  __u64 now;
  __u64 cookie;          // bpf_get_socket_cookie
  __u64 rec_write;       // slot.seq of the write the record being decided is from
  __u32 phase;
  __u32 payload_off;     // TCP payload offset in the skb
  __u32 pkt_seq;
  __u32 pkt_len;
  __u32 decisions;       // GHASH jobs this packet
  __u32 drop;            // the segment must not leave
  __u32 me;              // owner value: CPU + 1
  __u32 rec_new_taint;   // refs the pending record tainted, cleared if it is decided
  struct ledger_rec rec; // the record being decided
  struct ledger_slot slot; // a slot being adopted
};

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct ledger_pkt);
} ledger_pkt_scratch SEC(".maps");

// ============================================================================
// Ownership (ledger_types.h, ledger_conn)
// ============================================================================

static __always_inline int ledger_own(struct ledger_conn *lc, __u32 me,
                                      __u64 now) {
  int got = 0, stale = 0;
  bpf_spin_lock(&lc->lock);
  // owner == me: this CPU's last chain ended without releasing it (tc does
  // not nest on a CPU).
  if (lc->owner == 0 || lc->owner == me ||
      now - lc->owner_since > LEDGER_OWNER_STALE_NS) {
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

// ledger_decide works out the record at the cursor (layout l) of the write w:
// its pieces of w's placeholders. Returns 1 when its GHASH job is filled (the
// cursor already past it), 0 when there is nothing to decide or it was
// refused (the cursor past it too), -1 when it must wait (no tail call left
// for this skb: the cursor stays at its header).
static __always_inline int ledger_decide(struct ledger_pkt *p,
                                         struct ledger_conn *lc,
                                         struct ledger_write *w,
                                         const struct ledger_rec_layout *l) {
  struct ledger_rec *r = &p->rec;
  r->hdr_seq = lc->cur.hdr_seq;
  r->end_off = l->end_off;
  r->tag_seq = lc->cur.hdr_seq + l->tag_off;
  r->n_ranges = 0;
  r->expires_at = w->slot.created_at + LEDGER_REC_TTL_NS;
  __u32 n_refs = w->slot.n_refs;
  __u32 refs_here = 0, first = r->tag_seq;
  __u32 z = 0;
  struct ghash_job *job = bpf_map_lookup_elem(&ghash_job, &z);
  if (!job)
    return 0;
  for (__u32 k = 0; k < XOR_MAX_REFS; k++) {
    if (k >= n_refs)
      break;
    const struct xor_ref *ref = &w->slot.refs[k];
    struct ledger_piece pc;
    if (!ledger_rec_piece(&lc->cur, l, ref->write_off, ref->len, &pc))
      continue;
    refs_here |= 1u << k;
    if ((w->refused_refs >> k) & 1) {
      ldg_inc(LDG_REFUSED_TAINT);
      continue;
    }
    __u32 n = r->n_ranges & (XOR_MAX_REFS - 1);
    struct ledger_range *rg = &r->ranges[n];
    __builtin_memcpy(&rg->key, &ref->key, sizeof(rg->key));
    rg->gen = ref->gen;
    rg->delta_off = ref->delta_off + pc.range_off;
    rg->len = pc.len;
    rg->seq = pc.seq;
    struct ghash_job_span *sp = &job->spans[n];
    __builtin_memcpy(&sp->key, &ref->key, sizeof(sp->key));
    sp->gen = ref->gen;
    sp->delta_off = rg->delta_off;
    sp->len = pc.len;
    sp->ct_off = pc.rec_off;
    r->n_ranges = n + 1;
    if (ledger_seq_before(pc.seq, first))
      first = pc.seq;
  }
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
  if (!ledger_rec_untouched(first, lc->sent_end)) {
    ldg_inc(LDG_REFUSED_LATE);
    return 0;
  }
  // TODO(kloak#383): spill decided records into a hash map keyed by
  // (connection, hdr_seq) for placeholders whose records outrun
  // LEDGER_MAX_RECS unacknowledged ones (a 1 MiB value is 64 records).
  if (lc->n_recs >= LEDGER_MAX_RECS) {
    ldg_inc(LDG_REFUSED_FULL);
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
  if (lc->state != LEDGER_FOLLOWING && !ledger_start_write(lc))
    return 1;
  if (lc->state != LEDGER_FOLLOWING)
    return 0; // a retried write was dropped: try the next one
  struct ledger_write *w = ledger_cur_write(lc);
  int membio = w->slot.flags & LEDGER_SLOT_MEMBIO;
  // A write whose first record has not come within its references' life.
  if (lc->cur.pt_done == 0 && lc->acc.have == 0 &&
      p->now - w->slot.created_at > LEDGER_SLOT_TTL_NS) {
    ledger_lose(lc, LDG_WRITE_EXPIRED);
    return 0;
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

  // A write of unknown version (no TLS-version offset for its library) is
  // patched only when its first record is exactly the write, under one of
  // the two layouts.
  // TODO(kloak#383): derive the version for BoringSSL / Bun, so their
  // multi-record writes are patched too.
  if (w->slot.version == 0) {
    __u32 rec_len = 0, nonce = 0;
    if (tls_record_hdr_kind(lc->acc.b, &rec_len) != TLS_REC_APPDATA ||
        !tls_appdata_reclen_match(rec_len, w->slot.write_len, TLS_NONCE_UNKNOWN,
                                  &nonce)) {
      if (!membio) {
        ledger_lose(lc, LDG_VERSION_UNKNOWN);
        return 0;
      }
    } else {
      w->slot.version = nonce ? TLS_VERSION_1_2 : TLS_VERSION_1_3;
      w->slot.nonce_len = (__u8)nonce;
    }
  }
  struct ledger_rec_layout l;
  int kind = LEDGER_REC_INVALID;
  if (w->slot.version)
    kind = ledger_parse_rec(lc->acc.b, w->slot.version, w->slot.nonce_len, &l);
  else if (tls_record_hdr_kind(lc->acc.b, &l.rec_len) != TLS_REC_INVALID) {
    // A memory-BIO candidate's other records, while the version is unknown.
    l.end_off = TLS_RECORD_HDR_LEN + l.rec_len;
    kind = LEDGER_REC_OTHER;
  }
  if (kind == LEDGER_REC_INVALID) {
    ledger_lose(lc, LDG_LOST_INVALID);
    return 0;
  }

  // A memory-BIO write is the first record of its exact length from the
  // candidate anchor (one record: TODO(kloak#383) multi-record memory-BIO
  // writes, refused for now), decided on one connection only.
  if (membio) {
    if (kind != LEDGER_REC_APPDATA || l.pt_len != w->slot.write_len) {
      lc->cur.hdr_seq += l.end_off;
      ledger_hdr_acc_reset(&lc->acc);
      if (++w->scanned >= LEDGER_MEMBIO_SCAN)
        ledger_lose(lc, LDG_MEMBIO_NO_MATCH);
      return 0;
    }
    __u64 one = 1;
    if (bpf_map_update_elem(&ledger_membio_done, &w->slot.membio_id, &one,
                            BPF_NOEXIST)) {
      ledger_lose(lc, LDG_MEMBIO_TAKEN);
      return 0;
    }
  }

  int d = 0;
  if (kind == LEDGER_REC_APPDATA) {
    d = ledger_decide(p, lc, w, &l);
    if (d < 0) {
      p->drop = 1; // the cursor stays at the header: a retransmission resumes
      return 1;
    }
  }
  ledger_cursor_advance(&lc->cur, &l, kind);
  ledger_hdr_acc_reset(&lc->acc);
  if (ledger_write_done(&lc->cur, w->slot.write_len)) {
    if (lc->cur.pt_done != w->slot.write_len)
      ldg_inc(LDG_WRITE_OVERSHOOT);
    ledger_pop_write(lc);
  }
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
    ldg_inc(LDG_REFUSED_GHASH);
    return;
  }
  struct ledger_rec *dst = NULL;
  for (__u32 i = 0; i < LEDGER_MAX_RECS; i++) {
    if (lc->recs[i].n_ranges == 0) {
      dst = &lc->recs[i];
      break;
    }
  }
  if (!dst) {
    ldg_inc(LDG_REFUSED_FULL);
    return;
  }
  __builtin_memcpy(dst, &p->rec, sizeof(*dst));
  __builtin_memcpy(dst->tag_delta, job->tag_delta, sizeof(dst->tag_delta));
  lc->n_recs++;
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

static int ledger_extent_step(__u32 i, struct ledger_apply_ctx *a) {
  struct ledger_rec *r = &a->lc->recs[i & (LEDGER_MAX_RECS - 1)];
  if (r->n_ranges == 0)
    return 0;
  __u32 ext = ledger_rec_extent(r, a->p);
  if (ext > a->extent)
    a->extent = ext;
  return 0;
}

// One (record, range) pair: i = record * XOR_MAX_REFS + range.
static int ledger_range_step(__u32 i, struct ledger_apply_ctx *a) {
  struct ledger_rec *r = &a->lc->recs[(i / XOR_MAX_REFS) & (LEDGER_MAX_RECS - 1)];
  __u32 k = i % XOR_MAX_REFS;
  if (k >= r->n_ranges)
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
    a->lc->n_recs--;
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
  struct ledger_rec *r = &a->lc->recs[i & (LEDGER_MAX_RECS - 1)];
  if (r->n_ranges == 0)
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
  if (lc->n_recs == 0)
    return 1;
  struct ledger_apply_ctx a = {.skb = skb, .p = p, .lc = lc};
  bpf_loop(LEDGER_MAX_RECS, ledger_extent_step, &a, 0);
  if (a.extent == 0)
    return 1;
  if (bpf_skb_pull_data(skb, p->payload_off + a.extent) < 0) {
    ldg_inc(LDG_PULL_FAIL);
    return 0;
  }
  bpf_loop(LEDGER_MAX_RECS * XOR_MAX_REFS, ledger_range_step, &a, 0);
  if (!a.failed)
    bpf_loop(LEDGER_MAX_RECS, ledger_tag_step, &a, 0);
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

static int ledger_gc_step(__u32 i, struct ledger_gc_ctx *g) {
  struct ledger_rec *r = &g->lc->recs[i & (LEDGER_MAX_RECS - 1)];
  if (r->n_ranges == 0)
    return 0;
  if (g->have_una && ledger_range_acked(r->hdr_seq, r->end_off, g->snd_una)) {
    ldg_inc(LDG_FREED_ACKED);
  } else if (g->p->now > r->expires_at) {
    ldg_inc(LDG_FREED_EXPIRED);
  } else {
    return 0;
  }
  r->n_ranges = 0;
  if (g->lc->n_recs)
    g->lc->n_recs--;
  return 0;
}

// ledger_gc frees the records the peer acknowledged (snd_una, read from the
// socket without its lock: an older value only keeps records longer) and the
// expired ones.
static __always_inline void ledger_gc(struct __sk_buff *skb, struct ledger_pkt *p,
                                      struct ledger_conn *lc) {
  if (lc->n_recs == 0)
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
  bpf_loop(LEDGER_MAX_RECS, ledger_gc_step, &g, 0);
}

// ledger_reset starts a connection's ledger over: a new entry, or the entry
// of a socket that had the same key.
static __always_inline void ledger_reset(struct ledger_conn *lc,
                                         const struct ledger_pkt *p,
                                         __u64 cookie) {
  lc->inbox_epoch = 0;
  lc->adopted_seq = 0;
  lc->cur.hdr_seq = p->pkt_seq;
  lc->cur.pt_done = 0;
  ledger_hdr_acc_reset(&lc->acc);
  lc->state = LEDGER_NEW;
  lc->sent_end = p->pkt_seq;
  lc->follow_end = p->pkt_seq;
  lc->w_head = 0;
  lc->stall_since = 0;
  lc->w_count = 0;
  lc->n_recs = 0;
  lc->cookie = cookie;
  for (__u32 i = 0; i < LEDGER_MAX_RECS; i++)
    lc->recs[i].n_ranges = 0;
}

// ledger_adopt copies the writes the kprobe published since the last
// adoption into the ledger (ledger-design.md §1.2, consumer protocol).
static __always_inline void ledger_adopt(struct ledger_pkt *p,
                                         struct ledger_conn *lc,
                                         const struct ledger_inbox *in) {
  if (lc->inbox_epoch != in->epoch) {
    lc->inbox_epoch = in->epoch;
    lc->adopted_seq = 0;
  }
  for (__u32 k = 0; k < LEDGER_INBOX_SLOTS; k++) {
    __u64 s = lc->adopted_seq + 1;
    if (s >= in->next_seq)
      break;
    if (lc->w_count >= LEDGER_MAX_WRITES) {
      ldg_inc(LDG_WRITES_FULL);
      break;
    }
    __builtin_memcpy(&p->slot, &in->slot[s & (LEDGER_INBOX_SLOTS - 1)],
                     sizeof(p->slot));
    if (p->slot.seq > s) { // overwritten by a later write
      ldg_inc(LDG_SLOT_LOST);
      lc->adopted_seq = s;
      continue;
    }
    if (p->slot.seq != s || ledger_slot_csum(&p->slot) != p->slot.csum) {
      ldg_inc(LDG_SLOT_TORN);
      break; // copied while recycled: the next segment reads it again
    }
    lc->adopted_seq = s;
    if (p->now - p->slot.created_at > LEDGER_SLOT_TTL_NS) {
      ldg_inc(LDG_SLOT_EXPIRED);
      continue;
    }
    if (p->slot.n_refs == 0 || p->slot.n_refs > XOR_MAX_REFS) {
      ldg_inc(LDG_SLOT_BAD);
      continue;
    }
    struct ledger_write *w =
        &lc->writes[(lc->w_head + lc->w_count) & (LEDGER_MAX_WRITES - 1)];
    __builtin_memcpy(&w->slot, &p->slot, sizeof(w->slot));
    w->refused_refs = 0;
    w->scanned = 0;
    lc->w_count++;
    ldg_inc(LDG_ADOPTED);
  }
}

#define LEDGER_CONTINUE 1000

// ledger_begin is a segment's first pass: find or create the connection's
// ledger, take it, adopt what was published. Returns LEDGER_CONTINUE with
// *out set, or the verdict.
static __always_inline int ledger_begin(struct ledger_pkt *p,
                                        struct ledger_conn **out) {
  struct ledger_inbox *in = bpf_map_lookup_elem(&ledger_inbox, &p->key);
  // An inbox of another socket behind the same key is not this one's.
  if (in && in->cookie && in->cookie != p->cookie)
    in = NULL;
  struct ledger_conn *lc = bpf_map_lookup_elem(&ledger_conns, &p->key);
  if (!lc) {
    if (!in || in->next_seq <= 1)
      return TC_PASS;
    __u32 z = 0;
    struct ledger_conn_bytes *zero = bpf_map_lookup_elem(&ledger_conn_zero, &z);
    if (!zero)
      return TC_PASS;
    bpf_map_update_elem(&ledger_conns, &p->key, zero, BPF_NOEXIST);
    lc = bpf_map_lookup_elem(&ledger_conns, &p->key);
    if (!lc) {
      ldg_inc(LDG_CREATE_FAIL);
      return TC_PASS;
    }
  }
  if (!ledger_own(lc, p->me, p->now)) {
    // Another CPU patches this connection now. A segment of a connection
    // with something to patch is held back: it may carry decided bytes,
    // or a header the other CPU has not seen.
    if (lc->w_count || lc->n_recs) {
      ldg_inc(LDG_BUSY_DROP);
      return TC_ACT_SHOT;
    }
    return TC_PASS;
  }
  if (lc->last_used == 0) {
    ledger_reset(lc, p, in ? in->cookie : 0);
  } else if (lc->cookie && lc->cookie != p->cookie) {
    ldg_inc(LDG_COOKIE_RESET);
    ledger_reset(lc, p, in ? in->cookie : 0);
  }
  lc->last_used = p->now;
  if (in)
    ledger_adopt(p, lc, in);
  *out = lc;
  return LEDGER_CONTINUE;
}

// ledger_claims reports whether tc_egress_patch hands this connection's
// segments to tc_ledger.
static __always_inline int ledger_claims(const struct tc_dest_key *key) {
  return bpf_map_lookup_elem(&ledger_conns, key) ||
         bpf_map_lookup_elem(&ledger_inbox, key);
}

// ledger_enter is tc_egress_patch's tail call into tc_ledger for a segment
// of payload_len bytes at payload_off, sequence number pkt_seq. If the tail
// call fails, a connection with something to patch has its segment dropped
// rather than let through unpatched.
static __always_inline int ledger_enter(struct __sk_buff *skb,
                                        const struct tc_dest_key *key,
                                        __u32 payload_off, __u32 pkt_seq,
                                        __u32 payload_len) {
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
  __builtin_memcpy(&p->key, key, sizeof(p->key));
  p->now = bpf_ktime_get_ns();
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
  struct ledger_conn *lc = bpf_map_lookup_elem(&ledger_conns, key);
  return lc && (lc->w_count || lc->n_recs) ? TC_ACT_SHOT : TC_PASS;
}

SEC("tc")
int tc_ledger(struct __sk_buff *skb) {
  __u32 z = 0;
  struct ledger_pkt *p = bpf_map_lookup_elem(&ledger_pkt_scratch, &z);
  if (!p)
    return TC_PASS;
  __u32 phase = p->phase;
  p->phase = LEDGER_PHASE_NONE; // a chain that ends here leaves nothing to resume
  struct ledger_conn *lc = NULL;
  if (phase == LEDGER_PHASE_GHASH) {
    lc = bpf_map_lookup_elem(&ledger_conns, &p->key);
    if (!lc || lc->owner != p->me) {
      ldg_inc(LDG_RESUME_LOST);
      return TC_ACT_SHOT;
    }
    ledger_commit(p, lc);
  } else if (phase == LEDGER_PHASE_ENTRY) {
    ldg_inc(LDG_ENTER);
    int v = ledger_begin(p, &lc);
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

#endif // KLOAK_TC_LEDGER_H
