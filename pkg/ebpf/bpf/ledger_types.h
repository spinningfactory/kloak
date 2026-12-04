// ledger_types.h — The contract between the three parts of the phase 2 data
// plane (spinningfactory/kloak#383, notes/ledger-design.md "Contracts"):
//
//   uprobe (verify placeholders, xor_ref)  ->  tcp_sendmsg kprobe (ledger_inbox
//   slots, anchored by write_seq)  ->  tc ledger (ledger_conn in sk_storage)
//   <->  GHASH stage (ghash_job, PLAN.md "GHASH stage", ghash-engine's).
//
// Types, constants and pure helpers only: each map is defined once in
// tls_uprobe.c by the part that owns it. tls_uprobe.c includes this file
// after struct secret_key; the userspace tests define it (and struct
// bpf_spin_lock) themselves. struct xor_ref is the coordinator's (PLAN.md
// "Placeholder reference"), defined here so that producer and consumer share
// one definition. Changes go through notes/ledger-design.md and the streams'
// status files.

#ifndef KLOAK_LEDGER_TYPES_H
#define KLOAK_LEDGER_TYPES_H

#include "ledger.h"

// ============================================================================
// References (uprobe -> kprobe -> tc)
// ============================================================================

// References per write: the uprobe's XOR_MAX_MATCHES, the GHASH stage's
// GHASH_JOB_MAX_SPANS (tls_uprobe.c static-asserts they are equal).
#define XOR_MAX_REFS 4

// One verified placeholder, or the part of one, in a write (PLAN.md
// "Placeholder reference"). Its delta bytes are
// secret_chunks[(key, gen, (delta_off + i) / 256)].delta[(delta_off + i) % 256];
// the delta itself never leaves the secret store.
struct xor_ref {
  struct secret_key key; // store entry (raw or HPACK-Huffman), secret_chunks key
  __u32 gen;             // generation the uprobe verified the placeholder against (never 0)
  __u32 write_off;       // offset of the first patched byte in the write's plaintext
  __u32 delta_off;       // offset of that byte in the entry's delta
                         // (0 unless the placeholder began in an earlier write)
  __u32 len;             // bytes to patch in this write, >= 1
};
_Static_assert(sizeof(struct xor_ref) == 24, "xor_ref layout");

// ============================================================================
// Pending writes (kprobe -> tc): ledger_inbox
//
// LRU_HASH keyed by struct tc_dest_key, the key tc_pending uses today (both
// sides compute it as they do now), 4096 entries. Single writer, the tcp_sendmsg
// kprobe: it copies the connection's entry into its per-CPU scratch, adds the
// write, and publishes the whole value with bpf_map_update_elem (the hash map
// links a fully written element under RCU, so a reader sees the old or the new
// value; no atomics: arm64's JIT has none but add before Linux 6.0, and a
// kprobe cannot use a map with a bpf_spin_lock). tc never writes it: it keeps
// what it adopted in its own state (ledger_conn.adopted_seq). A copy can still
// tear when the element tc is reading is recycled for another update (hash
// map elements are reused at once, not after an RCU grace period): every slot
// carries a checksum, and tc ignores a slot whose checksum does not match.
// ============================================================================

#define LEDGER_INBOX_SLOTS 4 // writes published but not yet adopted by tc

// ledger_slot.flags
#define LEDGER_SLOT_MEMBIO 0x1 // memory-BIO write (Node, Bun): write_seq is only a
                               // candidate anchor, the record is matched by framing

// How long a slot (and the references in it) stays valid after the uprobe
// looked the secrets up: the secret store keeps a generation whole for at
// least 30 s after secret_map stops pointing at it.
#define LEDGER_SLOT_TTL_NS 10000000000ULL // 10 s, as TC_PENDING_TTL_NS
#define LEDGER_REC_TTL_NS 25000000000ULL  // a decided record re-applies its deltas
                                          // (retransmissions) until created_at + 25 s

struct ledger_slot {
  __u64 seq;           // publish number in this inbox epoch: 1, 2, ...; 0 = empty
  __u64 created_at;    // bpf_ktime_get_ns() when the uprobe looked up the oldest ref's entry
  __u64 membio_id;     // LEDGER_SLOT_MEMBIO: (tgid << 32) | the uprobe's write counter,
                       // so one write is decided on one connection only; else 0
  __u8 h[16];          // the GHASH key the write's records are encrypted under
                       // (tls_conn_state.ghash_h form): per write, as TLS 1.3 KeyUpdate
                       // changes it mid-connection
  __u32 write_seq;     // tcp_sock.write_seq at the kprobe: the write's first header
  __u32 write_len;     // the write's plaintext length
  __u16 version;       // TLS_VERSION_1_2 or TLS_VERSION_1_3; 0: unknown (see notes)
  __u8 nonce_len;      // 8 (TLS 1.2), 0 (TLS 1.3), TLS_NONCE_UNKNOWN with version 0
  __u8 flags;          // LEDGER_SLOT_*
  __u32 n_refs;        // 1 .. XOR_MAX_REFS, in write_off order, not overlapping,
                       // write_off + len <= write_len
  struct xor_ref refs[XOR_MAX_REFS];
  __u64 csum;          // ledger_slot_csum of everything above
};
_Static_assert(sizeof(struct ledger_slot) == 160, "ledger_slot layout");

struct ledger_inbox {
  __u64 epoch;     // random when the entry is created (bpf_get_prandom_u32): tc
                   // restarts adopted_seq when it changes (LRU eviction, new socket)
  __u64 next_seq;  // seq of the next slot published; slot[seq % LEDGER_INBOX_SLOTS] holds seq
  __u64 cookie;    // the socket's cookie (sk->__sk_common.skc_cookie), 0 when not set:
                   // a different socket behind the same tc_dest_key resets the entry
  struct ledger_slot slot[LEDGER_INBOX_SLOTS];
};
_Static_assert(sizeof(struct ledger_inbox) == 24 + 160 * LEDGER_INBOX_SLOTS,
               "ledger_inbox layout");

#define LEDGER_SLOT_WORDS ((sizeof(struct ledger_slot) - sizeof(__u64)) / 8)

// An 8-byte word of a struct read in place: may_alias, as the checksum reads
// the slot's fields as words.
typedef __u64 __attribute__((__may_alias__)) ledger_word;

// ledger_slot_csum: FNV-1a over the slot's 8-byte words but csum. Not a MAC:
// it only has to tell a torn copy (two slots' bytes mixed) from a whole one.
// Constant bound, no branch. The words are loaded in place (the slot is
// 8-byte aligned): copied out with __builtin_memcpy, clang unrolls the loop
// and gives every copy a stack slot, past the BPF stack limit.
HELPER_INLINE __u64 ledger_slot_csum(const struct ledger_slot *s) {
  const ledger_word *w = (const ledger_word *)s;
  __u64 h = 0xcbf29ce484222325ULL;
  for (__u32 i = 0; i < LEDGER_SLOT_WORDS; i++)
    h = (h ^ w[i]) * 0x100000001b3ULL;
  return h;
}
_Static_assert(_Alignof(struct ledger_slot) == 8, "ledger_slot is read as words");

// ============================================================================
// The tc ledger (tc only): ledger_conn, in a BPF_MAP_TYPE_HASH keyed by
// struct tc_dest_key (BPF_F_NO_PREALLOC: memory follows the connections with
// writes to patch)
//
// Created on the first segment of a connection whose inbox has a slot to
// adopt. Not sk_storage: BPF_PROG_TEST_RUN gives every run a new dummy socket,
// so the ledger's state would not survive from one test segment to the next
// (measured on 6.1 and 7.2). cookie guards against a 4-tuple reused by
// another socket (0: not checked). tc never deletes an entry: an element
// deleted while another CPU holds a pointer to it can be reused under that
// CPU; the controller's lifecycle sweep deletes entries idle for over
// LEDGER_IDLE_SWEEP_NS instead. lock guards owner only: the program that sets
// owner holds the ledger for one packet's chain of tail calls (no bpf_loop or
// helper call under the lock itself).
// ============================================================================

#define LEDGER_IDLE_SWEEP_NS 60000000000ULL // 60 s without a segment: swept

#define LEDGER_MAX_WRITES 4 // adopted writes not yet followed to their end
#define LEDGER_MAX_RECS 16  // decided records kept until acknowledged or expired

#define LEDGER_IDLE 0      // no write being followed
#define LEDGER_FOLLOWING 1 // the cursor follows writes[w_head]'s records
#define LEDGER_LOST 2      // lost track: no record of the current write is decided
#define LEDGER_NEW 3       // (re)set, no write followed yet: follow_end and sent_end
                           // come from the first write's anchor (none of a write's
                           // bytes can pass before its slot is published, whatever
                           // segment, reordered, made the ledger)

// A decided record's change: delta bytes [delta_off, delta_off + len) of the
// entry (key, gen), XORed into ciphertext [seq, seq + len). Laid out like
// ghash_job_span, with the sequence number for ct_off.
struct ledger_range {
  struct secret_key key;
  __u32 gen;
  __u32 delta_off;
  __u32 len;
  __u32 seq;
};
_Static_assert(sizeof(struct ledger_range) == 24, "ledger_range layout");

struct ledger_rec {
  __u32 hdr_seq;    // the record is [hdr_seq, hdr_seq + end_off)
  __u32 end_off;
  __u32 tag_seq;    // hdr_seq + tag_off
  __u32 n_ranges;   // 0: free entry
  __u64 expires_at; // slot.created_at + LEDGER_REC_TTL_NS
  __u8 tag_delta[16];
  struct ledger_range ranges[XOR_MAX_REFS];
};
_Static_assert(sizeof(struct ledger_rec) == 136, "ledger_rec layout");

#define LEDGER_MEMBIO_SCAN 8 // records looked at from a memory-BIO candidate anchor

struct ledger_write {
  struct ledger_slot slot; // as adopted (checksum verified)
  __u32 refused_refs;      // refs left unpatched: one of their records was refused
  __u32 scanned;           // memory BIO: records looked at for the write's length
};

struct ledger_conn {
  struct bpf_spin_lock lock;
  __u32 owner;             // 0, or bpf_get_smp_processor_id() + 1 of the holder
  __u64 owner_since;       // bpf_ktime_get_ns(); a holder older than
                           // LEDGER_OWNER_STALE_NS is taken over (a failed tail call)
  __u64 inbox_epoch;       // ledger_inbox.epoch adopted_seq counts in
  __u64 adopted_seq;       // last slot seq adopted
  struct ledger_cursor cur;     // the record chain of writes[w_head]
  struct ledger_hdr_acc acc;    // the next header, as far as seen
  __u32 state;             // LEDGER_IDLE / _FOLLOWING / _LOST
  __u32 sent_end;          // end of the furthest segment passed (serial max)
  __u32 follow_end;        // seq after the last record followed: anchors before it are
                           // retries of a write already followed
  __u32 w_head;            // writes[] ring: oldest adopted write
  __u64 stall_since;       // first drop waiting for the next header, 0 when not stalled
  __u32 w_count;
  __u32 n_recs;            // entries of recs[] with n_ranges != 0
  __u64 cookie;            // the socket's cookie, from the inbox (0: not checked)
  __u64 last_used;         // bpf_ktime_get_ns() of the last segment; 0: not set up yet
  struct ledger_write writes[LEDGER_MAX_WRITES];
  struct ledger_rec recs[LEDGER_MAX_RECS];
};
_Static_assert(sizeof(struct ledger_write) == 168, "ledger_write layout");
_Static_assert(sizeof(struct ledger_conn) ==
                   96 + 168 * LEDGER_MAX_WRITES + 136 * LEDGER_MAX_RECS,
               "ledger_conn layout (2944 bytes)");

#define LEDGER_OWNER_STALE_NS 10000000ULL // 10 ms: a tc chain takes microseconds
#define LEDGER_STALL_NS 1000000000ULL     // 1 s waiting for a header: LEDGER_LOST
#define LEDGER_MAX_HDRS_PER_SKB 32768     // headers followed per skb (bpf_loop bound):
                                          // 512 KiB BIG TCP skb / 22-byte records
#define LEDGER_MAX_DECISIONS_PER_SKB 12   // 2 tail calls each, under the limit of 33

// ============================================================================
// The GHASH stage: struct ghash_job, its map and TC_PROG_GHASH_STAGE are
// ghash-engine's (PLAN.md "GHASH stage"). The ledger fills the job for one
// record, its pieces as spans (ledger_range minus seq, ct_off = the piece's
// rec_off), with next_prog = TC_PROG_LEDGER_RESUME, and tail-calls
// TC_PROG_GHASH_STAGE.
// tc_prog_array slots: 0 tc_ghash_update (until the switchover), 1 the GHASH
// stage, 2 the ledger's resume program, 3 spare: max_entries becomes
// TC_PROG_ARRAY_LEN.
// ============================================================================

#define TC_PROG_LEDGER_RESUME 2
#define TC_PROG_ARRAY_LEN 4

#endif // KLOAK_LEDGER_TYPES_H
