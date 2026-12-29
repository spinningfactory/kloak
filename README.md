<div align="center">
  <a href="https://getkloak.io/"><img src="transparent-logo.svg" alt="Kloak Logo" width="120"/></a>
</div>

<h1 align="center"><a href="https://getkloak.io/">Kloak</a></h1>

<p align="center">
  <b>Secure Your Secrets, Agentless</b><br>
  Kubernetes eBPF HTTPS interceptor. Transparent secret injection without application changes or sidecars.
</p>

<div align="center">

[![CI](https://github.com/spinningfactory/kloak/actions/workflows/ci.yml/badge.svg)](https://github.com/spinningfactory/kloak/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/dhiaayachi/2d4be46e60ee478d5703d8b009dbd6e9/raw/kloak-coverage.json)](https://gist.github.com/dhiaayachi/2d4be46e60ee478d5703d8b009dbd6e9)
[![Go Version](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go)](https://go.dev/)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-1.28+-326CE5?logo=kubernetes)](https://kubernetes.io/)
[![License](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)

</div>

---

Kloak transparently intercepts outbound TLS traffic in Kubernetes using eBPF uprobes, replacing placeholders with real secrets in-kernel by patching the encrypted TLS record on its way out of the pod. Applications never handle actual credentials, and no sidecars or code changes are required.

## Features

- **No code changes** -- No SDK, no library, no application modifications. Mount a secret, make HTTPS requests, and Kloak handles the rest.
- **Secret isolation** -- Applications only see random shadow values (`kl::…`, same length as the real value). The real value is never written into the pod's memory; it is XOR-patched into the AES-GCM ciphertext in-kernel.
- **Zero overhead** -- eBPF uprobes operate in kernel space with negligible latency impact. No userspace proxy or sidecar in the data path.
- **Kubernetes native** -- Works with standard Kubernetes Secrets. Enable with a single label.
- **Per-pod secret binding** -- A pod can only use the secrets it references in its spec (Secret volume, `secretKeyRef`, `envFrom`). A placeholder sent by any other pod, even one that learned it, goes out unchanged.
- **Host and IP filtering** -- Secrets annotated with `getkloak.io/hosts` are only sent to specific destination hostnames or IP addresses, preventing exfiltration to unauthorized servers. Each restricted hostname gets its own virtual IP, so kloak knows which host a connection is for even when hosts share addresses (a CDN, a shared ingress).
- **Port-based filtering** -- Secrets annotated with `getkloak.io/port` are restricted to connections on a specific destination port.
- **Broad runtime support** -- Hooks into OpenSSL, BoringSSL, and Go's native `crypto/tls`. Works with Python, Node.js, Bun, Go, Rust, Ruby, PHP, curl, and any OpenSSL-linked runtime.

## Quick Start

### Prerequisites

- Kubernetes cluster (1.28+) with Linux kernel 5.17+ (6.6+ attaches the tc patch program via TCX; older kernels fall back to a clsact qdisc + cls_bpf filter, see `controller.ebpf.tcAttachMode`)
- The virtual IP ranges kloak hands out (default `198.18.0.0/15` and `2001:2::/48`, reserved for benchmarking and never routed) must not be used by the cluster or its nodes. The controller checks this at startup and refuses to start otherwise (`controller.ebpf.virtualIPRange`).
- containerd 2.0+ or CRI-O 1.30+ is recommended: through their NRI hook, kloak sets up a pod's DNS rewrite before its containers start, and attaches each container's TLS uprobes before it starts, so even its first request gets the secret. On other runtimes the rewrite is set up as soon as the pod's sandbox runs and a container is attached once the pod's status reports it running, which leaves a short window at pod start (see `controller.nri` in the chart values). A client that resolves a secret's host in that window gets its real address, and gets no host-restricted secret until it resolves the name again and opens a new connection. Clients that cache DNS answers and keep their connections open (Bun's `fetch`, connection pools) can stay on that connection for minutes, sending placeholders: run them on a runtime with NRI.
- [Helm](https://helm.sh/docs/intro/install/) 3.12+
- `kubectl` configured with cluster access

### Install with Helm

```bash
helm repo add kloak https://chart.getkloak.io
helm repo update

helm install kloak kloak/kloak -n kloak-system --create-namespace

kubectl get pods -n kloak-system
```

### Restarts, upgrades and uninstalling

A controller that stops for a restart, a rollout or an upgrade leaves its node's eBPF programs attached (`controller.ebpf.persist`, on by default). They stay pinned under `/sys/fs/bpf/kloak`, the next controller adopts them, and the pods' secrets are rewritten all along. When an upgrade changes the eBPF programs themselves, the new controller loads its own instead, and until it has attached them, the pods' TLS writes carry their placeholders: they fail closed. So do the first upgrade from a version without this, a rollback to one, and turning `controller.ebpf.persist` off: the stopping controller then detaches the programs, as the next one would not adopt them.

`helm uninstall` tears the programs down on every node. A pre-delete hook has each controller detach them and remove their pins, then lists the nodes it could not confirm (`uninstall.hook`). A controller also tears them down when it stops and finds its DaemonSet gone, as with `helm uninstall --no-hooks` or a deleted namespace.

A node whose controller was not running then, or that left the DaemonSet's scope (its node selector or tolerations changed), keeps them until it reboots. To remove them without a reboot, run `kloak cleanup` as root on the node, for example:

```bash
kubectl debug node/<node> -it --profile=sysadmin --image=ghcr.io/spinningfactory/kloak:<version> \
  --custom=<(echo '{"securityContext":{"runAsUser":0}}') -- \
  /kloak cleanup --pin-path /host/sys/fs/bpf/kloak --node-lock /host/run/kloak/lock
```

The pinned maps hold the real secrets. As with a running controller's maps, only the node's root can read them.

### Upgrading from v0.2.x and earlier

Host-restricted secrets now use virtual IPs (see [Host Verification](#host-verification)) instead of reading the DNS answers pods receive:

- Restart kloak-enabled pods after the upgrade. Pods that were already running keep the addresses they resolved, and a connection to a real address gets no host-restricted secret.
- If the controller refuses to start because a virtual IP range overlaps an address range of the cluster or a node, set `controller.ebpf.virtualIPRange` to free ranges.

### Labels and Annotations

| Key | Type | Scope | Description |
|-----|------|-------|-------------|
| `getkloak.io/enabled=true` | Label | Secret, Namespace, Pod | Enables Kloak for the target resource. On namespaces and pods, controls webhook scope. On secrets, triggers shadow secret creation. |
| `getkloak.io/hosts=host` | Annotation | Secret | Restricts which destination host or IP address a secret can be sent to (single value only) |
| `getkloak.io/port=443` | Annotation | Secret | Restricts which destination port a secret can be sent to |
| `getkloak.io/managed=true` | Label | Secret | Marks shadow secrets created by Kloak (do not set manually) |

### Try the Demo

```bash
# Full demo: creates a Lima VM with K3s, deploys Kloak and sample apps
./examples/setup-demo.sh

export KUBECONFIG=/tmp/kloak-k3s.yaml

# View logs (should show real secrets in httpbin.org responses)
kubectl logs -f -l app=demo-python -n kloak-demo -c demo-app

# Cleanup
./examples/destroy-demo.sh
```

## Architecture

Kloak consists of a control plane (controller + webhook) and an eBPF data plane that runs entirely in kernel space.

```mermaid
graph TD
    subgraph Control_Plane [Control Plane]
        C[Kloak Controller - DaemonSet]
        W[Mutating Webhook - Deployment]
    end

    subgraph Data_Plane [Data Plane - eBPF in Kernel]
        UP[TLS Uprobes]
        HX[H Extract]
        XOR[XOR Path]
        DNSR[DNS Rewrite - pod netns]
        CG[Connect Redirect - cgroup hooks]
        TP[Connect/Close Tracepoints]
        PROC[Process Tracepoints]
        TCP[tcp_sendmsg Kprobe]
        TC[TC Ledger - host-side veth]
        GHASH[TC GHASH Stage]
    end

    subgraph App [Application]
        P[Pod with Shadow Secret]
    end

    C -->|Creates shadow secrets and syncs BPF maps| UP
    C -->|Attaches probes to container processes| UP
    W -->|Rewrites secret references to shadow secrets| P
    P -->|TLS write with kl:: placeholder| UP
    UP -->|Tail call: libcrypto-hook processes| HX
    UP -->|Tail call| XOR
    HX -->|Tail call| XOR
    XOR -->|Stores references in xor_pending| TCP
    TCP -->|Publishes writes: ledger_pending + ledger_inbox| TC
    TC -->|Tail call: a record's tag delta| GHASH
    GHASH -->|Tail call back| TC
    TC -->|Patched ciphertext + tag, retransmissions too| Internet
    DNSR -->|Virtual IPs in DNS answers| P
    P -->|Connects to a virtual IP| CG
    CG -->|Redirects to a real address, records the host of the socket| TCP
    TP -->|Populates conn_ip_map| UP
    PROC -->|Tracks process lifecycle| C
```

### Components

| Component | Description |
|-----------|-------------|
| **Controller** (DaemonSet) | Watches Secrets labeled `getkloak.io/enabled=true`, creates shadow secrets with random `kl::…` placeholders of the same length as each real value, syncs real values into eBPF maps, and attaches TLS uprobes to container processes via cgroup discovery. |
| **Webhook** (Deployment) | Mutating admission webhook that intercepts Pod creation. Rewrites Secret volume mounts and environment variable references (`secretKeyRef`, `envFrom`) to point to shadow secrets. Evaluates enablement through pod labels or namespace labels. Rejects pods if the shadow secret has not been created yet (fail-closed). Two webhook entries ensure only kloak-enabled namespaces and pods are affected; non-kloak workloads are never impacted, even when the webhook is down. |
| **TLS Uprobes** | Attach to `SSL_write` / `SSL_write_ex` (OpenSSL/BoringSSL), `crypto/tls.(*Conn).Write` (Go native), and `SSL_write` at a pre-computed file offset in symbol-stripped Bun binaries. Intercept outbound TLS writes and scan the plaintext for `kl::` placeholders. The plaintext buffer is only read, never modified. |
| **H Extract** | Recovers the connection's AES-GCM GHASH key `H`, which is needed to fix the authentication tag after patching. For processes whose `libcrypto` exposes `EVP_CipherInit_ex`, a uprobe captures it at cipher init. Otherwise the `tcp_sendmsg` kprobe walks the library's TLS structs to it. BoringSSL keeps only the AES key schedule, so `H = AES_K(0)` is recomputed in-kernel. |
| **XOR Path + TC Ledger** | Used for every runtime. The uprobe verifies each placeholder against the node's secret store, byte for byte, and stages a reference to its entry (never its value) when the pod may use it; a placeholder cut at the end of a write is continued in the next. The `tcp_sendmsg` kprobe keeps only the references whose host/IP/port policy matches the socket the record leaves on, and publishes them with the connection's GHASH key `H` to the tc ledger, on the host side of the pod's veth pair. The ledger follows the connection's TLS records in TCP sequence space: it XOR-patches the AES-GCM ciphertext of every segment carrying a placeholder's bytes, retransmissions included, from the store's `shadow XOR real` deltas, and fixes the tag with the delta the GHASH stage (`tc_ghash_stage`, a tail call) computes. The real secret is never written to user-space memory, and patching outside the pod's network namespace keeps the patched ciphertext out of reach of in-pod packet capture. A companion program (`tc_icmp_scrub`) on the inbound side of the same veth drops ICMP/ICMPv6 error messages that quote a pod packet's TCP payload, so the patched ciphertext can't be reflected back into the pod inside an error message (where the app's own session keys would decrypt it); error messages that quote only headers pass, so path-MTU discovery still works. |
| **DNS Rewrite** | A tc program inside the pod's network namespace. For a pod that references a secret restricted to a hostname, it replaces that host's A and AAAA records in answers from a trusted resolver with the host's virtual IPs, and records the real addresses. Other pods get the real answers. The controller attaches it while the container runtime creates the pod's sandbox (NRI), before its containers start. |
| **Connect Redirect** | `cgroup/connect4` and `connect6` programs on the pods' cgroups. A connect to a virtual IP goes to one of the host's real addresses, and the socket records the host it is for; `getpeername` still reports the virtual IP. A connect to a virtual IP with no known address is refused. |
| **Connect/Close Tracepoints** | Hooks `sys_enter/exit_connect` to track the TCP connections a process makes (fd to destination IP in `conn_ip_map`), which tells them apart from the connections it accepts. Hooks `sys_enter_close` to clean up stale entries. |
| **Process Tracepoints** | Hooks `sched_process_exec` and `sched_process_exit` to track container process lifecycle for uprobe attachment and cleanup. |

### Supported Runtimes

| Runtime | TLS Library | Hook Point |
|---------|------------|------------|
| Python, Rust, Ruby, PHP, curl | OpenSSL (libssl.so) | `SSL_write` / `SSL_write_ex` uprobe |
| Node.js | OpenSSL (statically linked into `node`) | `SSL_write` uprobe on the main executable |
| Apps linked against BoringSSL | BoringSSL (libssl.so) | `SSL_write` uprobe |
| Bun (incl. single-executable apps) | BoringSSL (statically linked, symbols stripped) | `SSL_write` uprobe at a per-version file offset (`tools/bun-offsets/`) |
| Go | crypto/tls (native) | `crypto/tls.(*Conn).Write` uprobe |

Secrets are patched into **AES-128-GCM and AES-256-GCM** records (TLS 1.2 and 1.3). Other ciphers (e.g. ChaCha20-Poly1305) and some libraries (GnuTLS, Go built with `GOEXPERIMENT=boringcrypto`) are not supported yet.

A placeholder of any length is rewritten across TLS records, TCP segments (retransmissions included) and the application's writes (a buffered writer flushing in the middle of it), up to 4 placeholders per write. No real byte ever goes to a connection its secret's policy refuses. Where kloak cannot rewrite a placeholder, it sends it as the application wrote it. When the write it cannot rewrite holds the first part of a placeholder spread over several writes (its send found no key, or a memory-BIO write waited too long or has no exact place), the rest goes out as written too (`ledger_pending_cont`, `ledger_poison_*`). The exception is a placeholder spread over several writes or TLS records: if a later part cannot be rewritten (the next write does not continue it in time, a later write finds the pending-write pool full, or tc refuses a later record), the first part has already gone out rewritten. It then arrives half real, half placeholder, at the connection its policy allows, and is counted (`xor_cont_mismatch`, `xor_cont_expired`, `ledger_pending_full`, `ledger_refused_*`; see [Metrics](#metrics)). A connection may hold back any number of writes in its socket before they leave (Go's HTTP/1.1 client writes a long header 4 KiB at a time): they wait in a node-wide pool sized by `controller.ebpf.ledgerPendingWrites` (see [Sizing](#sizing)). A write that finds the pool full is not rewritten, and neither is the rest of the placeholder it cuts, in the next write (`ledger_pending_full`, `ledger_pending_cont`): a placeholder that starts in it leaves whole as written.

Not rewritten (sent as written):

- a memory-BIO write (Node.js, Bun) that the TLS library cuts into more than one record (a write over 16 KiB);
- the writes of a memory-BIO connection (Node.js, Bun, Python's `SSLObject`) whose application encrypts more than 128 placeholder-carrying writes before it sends any of them: the 129th and the 128 waiting all go out as written, so a placeholder spread over them never arrives part real (`membio_queue_full`, `membio_queue_dropped`; a 1 MiB secret in Bun's 16 KiB writes is 64), and the waiting writes of a connection whose queue is evicted (more than 4096 memory-BIO connections with writes waiting at once), with the rest of a placeholder they cut (`membio_cont_evicted`);
- a write on a TLS 1.3 connection whose OpenSSL pads its records (`SSL_CTX_set_block_padding`, a record padding callback, or handshake padding; none is set by default; counted as `ossl_pad_block`, `ossl_pad_callback`, `ossl_pad_hs`, and `ossl_pad_unread` when the settings could not be read). Go's `crypto/tls` and BoringSSL never pad. An OpenSSL build whose padding settings kloak cannot find is rewritten without this check (`kloak_openssl_padding_unchecked_total`);
- a placeholder whose first 8 bytes (its lookup key) are cut across two writes: the first write's bytes can't be told from text, and leave before the next write shows the rest;
- an HTTP/2 header value cut by a frame boundary (a header block over 16 KiB, sent as HEADERS + CONTINUATION), or an HTTP/1.1 body value cut by chunked encoding.

## Host Verification

Secrets with `getkloak.io/hosts` annotations are only rewritten on a connection to that host. This prevents secret exfiltration to unauthorized servers, even if an application is compromised.

```mermaid
sequenceDiagram
    participant App as Application
    participant DNS as kube-dns
    participant RW as eBPF DNS rewrite (pod netns)
    participant CG as eBPF connect hook
    participant UP as eBPF uprobe
    participant KP as eBPF tcp_sendmsg kprobe
    participant TC as tc patch (host veth)
    participant Srv as api.stripe.com
    participant Evil as evil.com

    Note over App,Evil: 1. DNS Resolution
    App->>DNS: resolve api.stripe.com
    DNS-->>RW: A 52.55.108.115
    RW-->>App: A 198.18.4.2 (virtual IP of api.stripe.com)

    Note over App,Evil: 2. TCP Connect
    App->>CG: connect(198.18.4.2:443)
    CG->>CG: host of the socket = api.stripe.com
    CG->>Srv: connect(52.55.108.115:443)

    Note over App,Evil: 3. TLS Write (Allowed)
    App->>UP: SSL_write with kl::a1b2c3d4
    UP->>UP: stage XOR delta
    App->>KP: Encrypted record sent on the socket
    KP->>KP: host of the socket matches allowed_host -> keep the patch
    KP->>TC: Encrypted record leaves the pod
    TC->>TC: XOR-patch ciphertext, recompute GCM tag
    TC->>Srv: Real secret decrypted only by api.stripe.com

    Note over App,Evil: 4. TLS Write (Blocked)
    App->>UP: SSL_write to evil.com with kl::a1b2c3d4
    UP->>UP: stage XOR delta
    App->>KP: Encrypted record sent on the socket
    KP->>KP: socket connected to evil.com, not to a virtual IP -> drop the patch
    App->>Evil: Placeholder sent as-is
```

### How Host Verification Works

1. **Virtual IPs** -- The controller gives every hostname in a `getkloak.io/hosts` annotation a stable virtual IP from `controller.ebpf.virtualIPRange` (an IPv4 and an IPv6 range). They are kept in BPF maps pinned on the node, so a controller restart keeps them.

2. **DNS rewrite** -- In the network namespace of each pod that references a secret restricted to the host, a tc program replaces the host's A and AAAA records in answers from a trusted resolver (kube-dns, or `controller.dns.trustedServers`) with its virtual IPs, and records the real addresses. Other pods get the real answers. With NRI (containerd 2.0+, CRI-O 1.30+), the container runtime waits for kloak to set this up before it starts the pod's containers. Without NRI, a lookup made before kloak has set it up for the pod gets the real addresses (see Prerequisites).

3. **Connect redirect** -- A connect to a virtual IP goes to one of the host's real addresses, and the socket records the host it is for. A connect to a virtual IP whose host has no known address fails. The application still sees the virtual IP as its peer.

4. **Secret filtering** -- When the encrypted record is sent, the `tcp_sendmsg` kprobe compares the host of the socket (and the address and port it connected to, for a secret restricted to an IP or a port) with the secret's policy. Match: the patch goes on to the tc program. Mismatch: the patch is dropped and the placeholder is sent as-is, keeping the secret safe. A connection that did not go through a virtual IP (a hardcoded address, DNS over HTTPS) gets no host-restricted secret.

5. **SNI check** -- The socket's host is not enough on its own: CDNs and cloud load balancers serve many customers on the same IPs and route each TLS connection by its SNI, so a compromised app could connect to the virtual IP of `api.stripe.com` while naming another tenant's domain in its ClientHello. A kprobe on `tcp_sendmsg` records the SNI of each connection's first ClientHello, and a secret restricted to a hostname is only rewritten on a connection whose SNI is that host. The comparison is exact and case-insensitive: a client that connects to a short in-cluster name (`my-svc`) does not match an annotation with the full name (`my-svc.ns.svc.cluster.local`), so use the same name in both. Connections without SNI, with an encrypted ClientHello (ECH), or whose ClientHello could not be read are refused. Refusals are logged by the controller as an `SNI check violation`. Set `controller.ebpf.sniCheck: audit` to let them through while logging each one. Secrets restricted to an IP address, or to `*`, are not SNI-checked.

## How It Works

### 1. Label and Annotate Your Secrets

Add `getkloak.io/enabled=true` as a label to enable Kloak. Use annotations for host and port filtering. Kloak generates a shadow secret whose values are random `kl::…` placeholders of exactly the same length as the originals. Each value must be at least 8 bytes long and at most `secrets.maxLength` (default 64 KiB, up to 1 MiB, Kubernetes' limit on a whole Secret): the webhook rejects a Secret with a shorter or longer one. Each node's secret store (`controller.ebpf.secretStoreBytes`, default 16 MiB) holds the placeholders and patches of the secrets its pods use: a secret that does not fit goes out as its placeholder until there is room (counted in `kloak_secret_store_refused_entries`). A value a pod reads as an environment variable (`env`, `envFrom`) is also bounded by the kernel: one `NAME=value` string can be at most 128 KiB (`MAX_ARG_STRLEN`), and a process's environment and arguments together at most a quarter of its stack limit (2 MiB with the usual 8 MiB). The placeholder the pod gets is exactly as long as the value, so a value that fits in an environment variable without kloak fits with it; mount longer ones as files.

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: api-credentials
  labels:
    getkloak.io/enabled: "true"
  annotations:
    getkloak.io/hosts: "api.stripe.com"
    getkloak.io/port: "443"
data:
  api-key: c2stbGl2ZS14eXoxMjM=  # sk-live-xyz123
```

### 2. Deploy Your Application

The webhook automatically rewrites the pod's secret references (volume mounts, `secretKeyRef`, `envFrom`) to use the shadow secret. Your application sees only `kl::…` placeholders and never handles real credentials.

```
# What the application reads from the mounted secret (same length as the real value):
kl::q7XmB2rTa9
```

Only the pods that reference a secret this way can use it. The controller binds each pod's containers to the secrets in its spec, and the data plane refuses to rewrite a placeholder for any other pod: the placeholder goes out unchanged and the controller logs a `secret binding violation`. Apps that read a shadow secret through the Kubernetes API instead of mounting it are refused too. Set `controller.ebpf.secretBinding: audit` to let such rewrites through while logging each one, to find these workloads before enforcing.

### 3. Automatic In-Kernel Rewrite

When the application makes an outbound HTTPS request, the eBPF uprobe reads the TLS write, verifies each placeholder against the node's secret store and stages a reference to its patch, which is kept only if the connection is to an allowed destination (see [Host Verification](#host-verification)). After the TLS library encrypts the records, a tc program on the host side of the pod's veth follows the connection's records, XOR-patches the ciphertext so that it decrypts to the real secret, and recomputes each AES-GCM tag, in every segment the records leave in, retransmissions included. The real value never exists in the pod's memory.

```
# What the application writes (and what is in its memory):
Authorization: Bearer kl::q7XmB2rTa9

# What api.stripe.com decrypts (after the in-kernel ciphertext patch):
Authorization: Bearer sk-live-xyz123
```

## Metrics

Each controller pod serves Prometheus metrics for its node at `/metrics` on its `metrics` port (8080; Helm `controller.metrics.port`, `0` disables it), with controller-runtime's own metrics.

| Metric | Type | |
|---|---|---|
| `kloak_dataplane_events_total{event, class}` | counter | What the node's eBPF data plane counted, summed over CPUs: one series per event. |
| `kloak_secret_store_capacity_chunks` | gauge | Chunks the node's secret store holds at most (`controller.ebpf.secretStoreBytes`). |
| `kloak_secret_store_used_chunks` | gauge | Chunks in use, the previous values of changed secrets included for 30 s. |
| `kloak_secret_store_refused_entries{reason}` | gauge | Secret entries the last sync left out of the data plane: `full` (no room), `too_long` (longer than `secrets.maxLength`). Their placeholders go out unchanged. |
| `kloak_go_write_uprobe_entry_fallbacks_total{reason}` | counter | Go `crypto/tls.(*Conn).Write` uprobes attached at the function's entry instead of past its stack-split check: `stack_check_unrecognized` (a Go release or build mode whose check kloak does not decode), `function_unreadable` (the function's code could not be read). There, a Write that grows its goroutine's stack runs the uprobe twice, and a placeholder cut across two Writes may go out partly unpatched. kloak's tests decode Write as every supported Go release compiles it, so a fallback is a Go version or build mode they have not seen: please report it. |
| `kloak_openssl_padding_unchecked_total{reason}` | counter | OpenSSL offset pushes without the TLS 1.3 record padding check: kloak reads where a build keeps its padding settings from the build's own `SSL_get_record_padding_callback_arg` (a distro may move them: Ubuntu's and Debian's 3.0 do), and could not here: `getter_missing` (no such function), `getter_unrecognized` (code kloak does not decode), `getter_unreadable`, `getter_mismatch` (it reads a field too far from the offset table's). That build's writes on a connection that pads are not refused. kloak's tests decode it as every committed distro build compiles it, on both arches: please report a build that falls back. |

The data plane's counters live in a pinned BPF map: they carry on across controller restarts that keep the data plane, and start again at 0 when it is loaded again (an upgrade that changes the eBPF programs), which `rate()` and `increase()` take as a counter reset.

Each event has a `class`. Alert on the first three:

| Class | Meaning | Events |
|---|---|---|
| `unrewritten` | A placeholder went out without its real value because of a failure or a limit: kloak fails closed, and the request carrying it fails upstream. | `kprobe_bridge_h_fail` (no GCM key for the connection: the write's placeholders go out as they are), `vip_dns_unchanged` (a DNS answer for a watched host kept its real addresses: the pod's connections to it get no host-restricted secret), `xor_shadow_read_fail` (a placeholder whose bytes could not be read), `xor_cont_mismatch` / `xor_cont_expired` (a placeholder cut across two writes whose next write did not continue it, or not in time: its first part went out rewritten, the rest as written), `ledger_lost_misfit` / `ledger_refused_*` (tc could not fit a write's placeholders into its TLS records, or follow the connection's records, and left them as written), `ledger_chunk_missing` (the secret changed more than 30 s before its record left), `ossl_pad_*` (a write on a TLS 1.3 connection whose OpenSSL pads its records, or whose padding settings could not be read: see [Supported Runtimes](#supported-runtimes)) |
| `dropped` | A packet the data plane dropped: TCP sends it again, so a few are harmless; a steady rate slows the pod's connections. | `ledger_busy_drop`, `ledger_chain_busy`, `ledger_chain_lost`, `ledger_hdr_wait_drop`, `ledger_budget_drop`, `ledger_apply_budget_drop` (tc could not patch the segment yet: another CPU held the connection, another chain held this CPU's scratch (PREEMPT_RT), a record header it carries bytes of has not passed, or the packet needs more work than one pass allows), `ledger_tailcall_fail`, `ledger_resume_lost`, `ledger_pull_fail`, `ledger_skb_fail` |
| `refused` | The policy refused a rewrite, or a connect to a virtual IP: expected for a workload that uses a secret it should not, or sends it elsewhere. | `secret_binding_deny` (a pod redeemed a placeholder of a secret it does not reference; the controller logs which), `sni_deny` (the connection's SNI is not the secret's host), `vip_sock_host_deny` / `vip_sock_addr_deny` (the connection did not go to the secret's host, IP or port), `vip_connect_refused` (a connect to a virtual IP with no address known yet) |
| `audit` | What `--secret-binding=audit` or `--sni-check=audit` let through, and enforcing would refuse. | `secret_binding_audit`, `sni_audit` |
| `info` | The data plane's normal work (`ledger_decided`: records rewritten), and diagnostics of its steps. | the rest |

Select by class rather than by event: new failure modes join their class. Sample alerts (`pod` is the controller pod, one per node):

```yaml
groups:
  - name: kloak
    rules:
      - alert: KloakPlaceholdersNotRewritten
        expr: sum by (pod, event) (increase(kloak_dataplane_events_total{class=~"unrewritten|dropped"}[10m])) > 0
        labels: {severity: critical}
        annotations:
          summary: "kloak on {{ $labels.pod }}: {{ $labels.event }}: placeholders went out without their real values"
      - alert: KloakRewritesRefused
        expr: sum by (pod, event) (increase(kloak_dataplane_events_total{class="refused"}[10m])) > 0
        labels: {severity: warning}
        annotations:
          summary: "kloak on {{ $labels.pod }} refused rewrites: {{ $labels.event }} (see the controller's log)"
      - alert: KloakSecretStoreFull
        expr: max by (pod) (kloak_secret_store_refused_entries{reason="full"}) > 0
        labels: {severity: critical}
        annotations:
          summary: "kloak on {{ $labels.pod }}: secrets left out of a full store (raise controller.ebpf.secretStoreBytes)"
      - alert: KloakGoWriteUprobeAtEntry
        expr: sum by (pod, reason) (increase(kloak_go_write_uprobe_entry_fallbacks_total[1h])) > 0
        labels: {severity: warning}
        annotations:
          summary: "kloak on {{ $labels.pod }}: a Go program's TLS Write uprobe is at its entry ({{ $labels.reason }}; the controller's log names the executable)"
      - alert: KloakOpenSSLPaddingUnchecked
        expr: sum by (pod, reason) (increase(kloak_openssl_padding_unchecked_total[1h])) > 0
        labels: {severity: warning}
        annotations:
          summary: "kloak on {{ $labels.pod }}: an OpenSSL build's TLS 1.3 padding is not checked ({{ $labels.reason }}; the controller's log names the library)"
```

With the Prometheus Operator, a `PodMonitor` selecting the controller pods (`app.kubernetes.io/component: controller`) on the `metrics` port scrapes them.

## Sizing

Two per-node kernel budgets bound how much secret traffic kloak rewrites. Both are charged to the controller pod's memory (`controller.resources.limits.memory`), and changing either loads the node's data plane again at the next controller restart.

**Secret store** (`controller.ebpf.secretStoreBytes`, default 16 MiB, reserved up front). It holds, for every secret a node's pods use, its placeholder and its patch in 256-byte chunks of about 600 bytes of kernel memory each, twice: as the value is written, and in its HPACK-Huffman form (what HTTP/2 clients send). A secret of *L* bytes takes

    chunks = ⌈L / 256⌉ + ⌈H / 256⌉

where *H* is its HPACK-Huffman length: about 0.8 *L* for tokens (base64, hex, JWTs), 0.85 *L* for PEM (each newline takes 30 bits), and never more than 2 ⌈*L* / 256⌉ chunks for text. When a secret changes, its previous value stays for 30 s (data in flight may still need it), so leave room for the secrets that change at the same time:

    secretStoreBytes ≥ 600 B × (Σ chunks of the node's secrets + Σ chunks of those that change at once)

| Secrets on the node | Chunks | Store | All rotating at once | Default (16 MiB, 27,594 chunks) |
|---|---|---|---|---|
| 100 × 1 KiB | 800 | 0.5 MiB | 0.9 MiB | fits |
| 10 × 64 KiB | 4,360 | 2.5 MiB | 5 MiB | fits |
| 2 × 1 MiB | 14,737 | 8.5 MiB | 17 MiB | fits, but rotating both at once does not: set 24Mi |

A secret that doesn't fit is left out until there is room (its placeholder goes out unchanged), logged, and counted in `kloak_secret_store_refused_entries{reason="full"}`; `kloak_secret_store_used_chunks` against `kloak_secret_store_capacity_chunks` shows how full the store is.

**tc ledger** (`controller.ebpf.ledgerBytes`, default 16 MiB, allocated as used). It holds about 256 bytes for each TLS record that carries part of a placeholder, from the moment it leaves until the peer acknowledges it (one round trip; 25 s at most), so that a retransmission is patched too. A request whose secret is *L* bytes holds ⌈*L* / *R*⌉ records, *R* being the TLS library's record size: 16 KiB for OpenSSL and BoringSSL, and for Go once a connection has sent 128 KiB (smaller records before); 4 KiB for Go's HTTP/1.1 client, which writes its headers 4 KiB at a time. The default (65,536 records) holds, in flight at once, some 65,000 requests with a 1 KiB secret, 4,000 to 16,000 with a 64 KiB one, or 256 to 1,000 with a 1 MiB one. A record that finds the ledger full goes out unpatched, counted in the `ledger_refused_full` event: raise `ledgerBytes` on a node that sends many long secrets at once.

**Pending writes** (`controller.ebpf.ledgerPendingWrites`, default 16,384 writes, 10 MiB preallocated: about 650 bytes each, a write's place in tc's pool and in the map its references are staged in until its send, which the same number sizes). A write carrying part of a placeholder waits here from the moment the application hands it to its socket until tc sees its first packet: usually microseconds, but a socket holds back what its congestion window, its send buffer or the peer's receive window keep from leaving, and a long secret written in small writes is many writes (Go's HTTP/1.1 client writes headers 4 KiB at a time; most clients write a request at once, or a frame at a time). A request whose secret is *L* bytes, written *W* bytes at a time, holds up to ⌈*L* / *W*⌉ of them: the default holds, waiting at once, 64 requests with a 1 MiB secret in 4 KiB writes, 1,000 with a 64 KiB one, or 16,000 short ones. A write that finds the pool full is not rewritten: its placeholder goes out as the application wrote it, whole (the rest of a placeholder cut at its end is refused in the next write too), counted in the `ledger_pending_full` and `ledger_pending_cont` events; one that finds the staging map full, in `xor_pending_full`. Raise it with `ledgerBytes` on a node that sends many long secrets at once.

## Performance

What kloak adds to a request carrying a secret, by the secret's length (measured on a 4-vCPU arm64 VM on Apple silicon, Linux 7.2, a Go `crypto/tls` client sending the secret and a 100-byte one for another host in one write over a kept-alive connection to an echo on the same node, clean network; `TestEBPFPerformance` in `test/e2e`, with `E2E_PERF=1`):

| Secret | Round trip p50 (without kloak) | p99 (without) | TLS write uprobe | tcp_sendmsg kprobes | tc | CPU per GB rewritten |
|---|---|---|---|---|---|---|
| 1 KiB | 68 µs (24 µs) | 117 µs (116 µs) | 2.6 µs | 3.4 µs | 9.4 µs | 15 s |
| 16 KiB | 197 µs (76 µs) | 318 µs (591 µs) | 10.6 µs | 4.1 µs | 101 µs | 7.1 s |
| 64 KiB | 555 µs (175 µs) | 896 µs (3.7 ms) | 31 µs | 6.3 µs | 393 µs | 6.6 s |
| 256 KiB | 2.1 ms (0.6 ms) | 6.6 ms (8.2 ms) | 112 µs | 13 µs | 1.5 ms | 6.4 s |
| 1 MiB | 8.6 ms (2.4 ms) | 14.2 ms (8.6 ms) | 0.52 ms | 34 µs | 6.2 ms | 6.5 s |

The program columns are kernel time per request, from the kernel's BPF statistics (`kernel.bpf_stats_enabled`, read with `bpftool prog show`): the uprobe's dispatch program (which runs the placeholder's verification against the secret store, 256 bytes per step, and stages it), both `tcp_sendmsg` kprobes, and the tc program on the pod's veth (which follows the connection's TLS records and, for each record that carries part of a placeholder, patches it and computes its new GCM tag). Past a few KiB, tc costs about 6 µs per KiB of secret, most of it the tag: about 82 µs for a whole 16 KiB record (`BenchmarkTCGhashStage` in `pkg/ebpf`, `BPF_PROG_TEST_RUN`). The uprobe costs about 0.5 µs per KiB of the write. A send without a secret still runs the kprobes (0.1 to 0.7 µs each here). The p99s without kloak are as noisy as the VM; From 16 KiB up, kloak adds roughly its program time to each request (the client and the echo run on the same 4 vCPUs). At 1 KiB it adds more (44 µs, against 15 µs of program time), which these statistics don't break down: they leave out the uprobe's own trap into the kernel and back. Older kernels were not measured (the 6.1 and 6.6 VMs available were emulated, whose timings say nothing).

## Development

```bash
make build          # Build the kloak binary
make test           # Run all tests
make docker-build   # Build Docker image
```

eBPF development requires Linux. On macOS, Kloak uses Lima VMs:

```bash
make lima-start      # Start Lima VM
make generate-ebpf   # Generate eBPF Go bindings
make test-linux      # Run tests in Linux VM
make lima-shell      # Shell into VM
```

## License

AGPL-3.0
