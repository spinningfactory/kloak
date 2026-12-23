//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Tests that a BoringSSL (Bun) server's memory-BIO writes get no record
// count (membio_count_entry, SSL.server): only a client's sends use one, and
// on a busy server the server connections' counts evicted the clients' from
// membio_counts (an LRU), whose writes were then refused.

// fakeBSSLSrc is a process with a C SSL_write (the uprobe's target, reading
// its arguments by the C calling convention) on fake BoringSSL objects laid
// out by argv's offsets: SSL (s3, wbio, max_send_fragment 16384, the server
// bit), SSL3_STATE (TLS 1.3, write_sequence, client_random) and a memory BIO
// (num 0). After each write it advances write_sequence by the records
// BoringSSL would seal. It prints "ready", then per stdin line:
//
//	c <n>   writes argv's payload (hex) on the client connection, n times
//	s <n>   writes a short response on n server connections, each with its
//	        own ClientHello random (a new SSL each, as a busy server's)
//
// and prints "ok".
const fakeBSSLSrc = `
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline, used)) int SSL_write(void *ssl, const void *buf, int num) {
  __asm__ volatile("" : : "r"(ssl), "r"(buf), "r"(num) : "memory");
  return num;
}

struct conn { unsigned char ssl[512], s3[1024], bio[128]; };
static unsigned o_s3, o_wbio, o_num, o_ver, o_frag, o_seq, o_cr, o_server;

static void conn_init(struct conn *c, int server, uint64_t id) {
  memset(c, 0, sizeof(*c));
  void *s3 = c->s3, *bio = c->bio;
  memcpy(c->ssl + o_s3, &s3, 8);
  memcpy(c->ssl + o_wbio, &bio, 8);
  uint16_t ver = 0x0304, frag = 16384;
  memcpy(c->s3 + o_ver, &ver, 2);
  memcpy(c->ssl + o_frag, &frag, 2);
  for (int i = 0; i < 32; i++)
    c->s3[o_cr + i] = (unsigned char)(id >> (8 * (i % 8))) ^ (unsigned char)(server ? 0xa5 : 0x5a) ^ i;
  if (server && o_server)
    c->ssl[o_server / 8] |= 1u << (o_server % 8);
}

static void conn_write(struct conn *c, const void *buf, int n) {
  SSL_write(c->ssl, buf, n);
  uint64_t seq;
  memcpy(&seq, c->s3 + o_seq, 8);
  seq += (n + 16383) / 16384;
  memcpy(c->s3 + o_seq, &seq, 8);
}

int main(int argc, char **argv) {
  unsigned *o[] = {&o_s3, &o_wbio, &o_num, &o_ver, &o_frag, &o_seq, &o_cr, &o_server};
  for (int i = 0; i < 8; i++) *o[i] = (unsigned)atoi(argv[1 + i]);
  const char *hex = argv[9];
  int plen = (int)strlen(hex) / 2;
  unsigned char *payload = malloc(plen);
  for (int i = 0; i < plen; i++) sscanf(hex + 2 * i, "%2hhx", &payload[i]);
  setvbuf(stdout, NULL, _IONBF, 0);
  static struct conn client, server;
  conn_init(&client, 0, 1);
  uint64_t next_server = 1;
  puts("ready");
  char cmd;
  long n;
  while (scanf(" %c %ld", &cmd, &n) == 2) {
    for (long i = 0; i < n; i++) {
      if (cmd == 'c') {
        conn_write(&client, payload, plen);
      } else {
        conn_init(&server, 1, next_server++);
        conn_write(&server, "HTTP/1.1 200 OK\r\n\r\n", 19);
      }
    }
    puts("ok");
  }
  return 0;
}
`

// TestMemoryBIOCountServerSSLs: a client connection's count survives a
// flood of server connections three times membio_counts' size, and its next
// write is placed by it (counted, at the ciphertext of the writes before
// it), because server SSLs get no count (membio_count_server). Without the
// server bit's offset (a build kloak has no offset for, counted as before),
// the same flood evicts the client's count: what the test would catch.
func TestMemoryBIOCountServerSSLs(t *testing.T) {
	for _, withBit := range []bool{true, false} {
		t.Run(fmt.Sprintf("server bit known %v", withBit), func(t *testing.T) {
			runMembioServerFlood(t, withBit)
		})
	}
}

// membioFloodRounds bounds the control's extra floods (each of
// membio_counts' size) after the first, three times its size.
const membioFloodRounds = 8

// pinOneCPU pins pid (one thread) to the first CPU the test may run on.
func pinOneCPU(t *testing.T, pid int) {
	t.Helper()
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		t.Fatal(err)
	}
	for cpu := 0; cpu < len(set)*64; cpu++ {
		if set.IsSet(cpu) {
			var one unix.CPUSet
			one.Set(cpu)
			if err := unix.SchedSetaffinity(pid, &one); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("no CPU in the test's affinity mask")
}

func runMembioServerFlood(t *testing.T, withBit bool) {
	f := newVerifyFixture(t, realOfLen(300))
	cgroupID := selfCgroupID(t)
	one := uint8(1)
	if err := f.objs.TrackedCgroups.Put(cgroupID, &one); err != nil {
		t.Fatal(err)
	}
	off := boringsslOffsetTable["default"]
	serverBit := off.SSLToServerBit
	if !withBit {
		serverBit = 0
	}
	shadow := []byte(f.secrets[0].Shadow)
	payload := bytes.Join([][]byte{[]byte("POST /v1 HTTP/1.1\r\nAuthorization: Bearer "), shadow,
		[]byte("\r\n\r\n")}, nil)

	bin := buildELF(t, t.TempDir(), "fake_bssl", fakeBSSLSrc)
	args := []string{}
	for _, v := range []uint32{off.SSLToS3, off.SSLToWBIO, off.BIOToNum, off.S3ToVersion,
		off.SSLToMaxSendFragment, off.S3ToWriteSequence, off.S3ToClientRandom, off.SSLToServerBit} {
		args = append(args, strconv.Itoa(int(v)))
	}
	cmd := exec.Command(bin, append(args, hex.EncodeToString(payload))...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
	// One CPU for every write: the kernel's LRU keeps a new entry on its
	// CPU's local pending list until that CPU's next allocation that runs
	// out of free nodes, so a flood written from another CPU could not
	// evict the client's count (the control's check), however long.
	pinOneCPU(t, cmd.Process.Pid)
	out := bufio.NewReader(stdout)
	run := func(c string, n int) {
		t.Helper()
		if _, err := fmt.Fprintf(stdin, "%s %d\n", c, n); err != nil {
			t.Fatal(err)
		}
		done := make(chan string, 1)
		go func() {
			l, _ := out.ReadString('\n')
			done <- strings.TrimSpace(l)
		}()
		select {
		case l := <-done:
			if l != "ok" && l != "ready" {
				t.Fatalf("fake_bssl: %q", l)
			}
		case <-time.After(120 * time.Second):
			t.Fatal("fake_bssl timed out")
		}
	}
	if l, err := out.ReadString('\n'); err != nil || strings.TrimSpace(l) != "ready" {
		t.Fatalf("fake_bssl: %q %v", l, err)
	}

	val := bpfTLSOffsets{
		TLSLib: bpfTLSLibBoringSSL, SSLToWBIO: off.SSLToWBIO, BioToNum: off.BIOToNum,
		BsslSSLToS3: off.SSLToS3, BsslS3ToAEAD: off.S3ToAEAD, BsslAEADToAESKey: off.AEADToAESKey,
		BsslS3ToVersion: off.S3ToVersion, BsslS3ToClientRandom: off.S3ToClientRandom,
		BsslSSLToMaxSendFragment: off.SSLToMaxSendFragment, BsslS3ToWriteSequence: off.S3ToWriteSequence,
		BsslS3ToUnreported: off.S3ToUnreportedBytes, BsslS3ToPendingWrite: off.S3ToPendingWrite,
		BsslAEADToFixedNonce: off.AEADToFixedNonce, BsslSSLToServerBit: serverBit,
	}
	if err := f.objs.TlsOffsetConfig.Put(&tlsuprobeTlsBinaryKey{CgroupId: cgroupID}, &val); err != nil {
		t.Fatal(err)
	}
	ex, err := link.OpenExecutable(bin)
	if err != nil {
		t.Fatal(err)
	}
	up, err := ex.Uprobe("SSL_write", f.objs.BpfUprobeSslWrite, &link.UprobeOptions{PID: cmd.Process.Pid})
	if err != nil {
		t.Skipf("cannot attach the SSL_write uprobe: %v", err)
	}
	t.Cleanup(func() { _ = up.Close() })

	// The client's ClientHello random, as fake_bssl makes it.
	var client tlsuprobeTlsRandomKey
	for i := range client.R {
		client.R[i] = byte(uint64(1)>>(8*(i%8))) ^ 0x5a ^ byte(i)
	}
	countOf := func() (tlsuprobeMembioCount, bool) {
		var c tlsuprobeMembioCount
		err := f.objs.MembioCounts.Lookup(&client, &c)
		if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
			return c, false
		} else if err != nil {
			t.Fatal(err)
		}
		return c, true
	}

	before := f.counters(t, "membio_count_server")
	run("c", 1)
	first, ok := countOf()
	if !ok {
		t.Fatal("the client's first write started no count")
	}

	maxEntries := int(f.objs.MembioCounts.MaxEntries())
	flood := 3 * maxEntries
	run("s", flood)
	if !withBit {
		// The kernel's LRU is not a strict one: a node referenced since
		// it was last looked at gets another pass through the active
		// list. Flood again, up to a bound, until the client's count is
		// gone (a lookup from user space does not reference it).
		for round := 0; round < membioFloodRounds; round++ {
			if _, ok := countOf(); !ok {
				break
			}
			run("s", maxEntries)
			flood += maxEntries
		}
		if _, ok := countOf(); ok {
			t.Skipf("the client's count survived %d counted server connections (membio_counts holds %d): "+
				"the kernel's LRU kept it, the control cannot tell", flood, maxEntries)
		}
	}
	wantServer := uint64(0)
	if withBit {
		wantServer = uint64(flood)
	}
	if d := debugCounter(t, f.objs, "membio_count_server") - before["membio_count_server"]; d != wantServer {
		t.Errorf("membio_count_server +%d, want +%d", d, wantServer)
	}
	entries := 0
	var k tlsuprobeTlsRandomKey
	var v tlsuprobeMembioCount
	for it := f.objs.MembioCounts.Iterate(); it.Next(&k, &v); {
		entries++
	}

	var pk tlsuprobeXorPendingKey
	var pval tlsuprobeXorPendingVal
	var stale []tlsuprobeXorPendingKey
	for it := f.objs.XorPending.Iterate(); it.Next(&pk, &pval); {
		if pk.Tgid == uint32(cmd.Process.Pid) {
			stale = append(stale, pk)
		}
	}
	for _, k := range stale {
		_ = f.objs.XorPending.Delete(&k)
	}
	run("c", 1)
	after, kept := countOf()
	pv, staged := pendingOf(f.objs, cmd.Process.Pid), false
	var p tlsuprobeXorPendingVal
	if len(pv) == 1 {
		p, staged = pv[0], true
	}
	// Where the second write starts: past the first's record (header,
	// inner content type, tag).
	wantPos := uint64(len(payload) + 5 + 1 + 16)
	counted := staged && p.MembioBind&membioBindCounted != 0 && p.BioWritten == wantPos &&
		p.MembioSeq == first.Seq0+1
	if !withBit {
		// Today's behaviour: the server connections took the map.
		if entries < maxEntries/2 {
			t.Errorf("%d counts after the flood without the server bit: the flood did not fill the map", entries)
		}
		if kept && after.Seq0 == first.Seq0 && counted {
			t.Error("the client's count survived a flood of counted server connections: the test cannot tell")
		}
		return
	}
	if entries != 1 {
		t.Errorf("%d counts after the flood, want the client's only", entries)
	}
	if !kept || after.Seq0 != first.Seq0 || after.Recs != 1 || after.Ct != wantPos {
		t.Fatalf("the client's count after the flood: present %v, %+v; first %+v", kept, after, first)
	}
	if !counted {
		t.Fatalf("the client's write after the flood: staged %v, %+v; want counted at %d (seq %d)",
			staged, p, wantPos, first.Seq0+1)
	}
}
