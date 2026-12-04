"""
Demo: host filtering with raw TLS sockets (non-HTTP).

Tests that Kloak's eBPF host filtering works at the TCP level with raw TLS
sockets — no HTTP library involved.

Architecture:
  1. A TLS echo server runs in its own pod (port 8443, self-signed cert)
  2. The client resolves the K8s Service name via DNS: kloak hands it the
     name's virtual IP
  3. The client connects to it (kloak redirects the connect to the Service
     IP) and sends raw TLS data with secrets
  4. The echo server returns the data — if eBPF rewrote it, the echo shows real values

The allowed secret (hosts=<service-name>) should be rewritten because the
connection was made to the Service name's virtual IP.
The blocked secret (hosts=example.com) should NOT be rewritten.
"""

import os
import socket
import ssl
import sys
import time

LISTEN_PORT = 8443
# Seconds a request may take (connect, handshake, echo). Without a timeout a
# connect to an address that went away (a Service recreated with another
# ClusterIP, still in DNS caches until its TTL runs out) blocks for the
# kernel's SYN retries, about two minutes, and so does the whole loop.
REQUEST_TIMEOUT = 5


def load_secret(env_var, default):
    """Load a secret from a file path specified by an environment variable."""
    path = os.getenv(env_var)
    if path and os.path.exists(path):
        with open(path) as f:
            value = f.read().strip()
        print(f"Loaded secret from {path}")
        return value
    return default


def send_and_echo(host, server_name, secret_allowed, secret_blocked):
    """Connect to echo server via DNS name, send secrets, return echo.

    server_name is the TLS SNI. It is normally the host itself; the e2e
    suite overrides it to check that kloak refuses to rewrite a host-scoped
    secret on a connection whose SNI names another host.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    # Resolve the service name via DNS, then connect: the lookup returns the
    # name's virtual IP, and the socket that connects to it carries the host
    # for host-based filtering.
    with socket.create_connection((host, LISTEN_PORT), timeout=REQUEST_TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=server_name) as tls:
            payload = f"ALLOWED={secret_allowed}\nBLOCKED={secret_blocked}\n"
            data = payload.encode()
            tls.sendall(data)
            # The whole echo: as many bytes as were sent (a rewrite keeps
            # every value's length). A payload larger than a TLS record
            # (16 KiB) comes back in several records, and one recv returns
            # one record at most.
            echo = b""
            while len(echo) < len(data):
                chunk = tls.recv(65536)
                if not chunk:
                    break
                echo += chunk
            return echo.decode()


def main():
    key_allowed = load_secret("SECRET_ALLOWED_FILE", "allowed-default-key")
    key_blocked = load_secret("SECRET_BLOCKED_FILE", "blocked-default-key")
    target_host = os.environ.get("TARGET_HOST", "tls")
    server_name = os.environ.get("TLS_SERVER_NAME") or target_host
    interval = int(os.getenv("REQUEST_INTERVAL", "5"))

    print("=" * 60)
    print("Kloak Demo: Raw TLS Echo (Host Filtering)")
    print("=" * 60)
    print(f"OpenSSL: {ssl.OPENSSL_VERSION}")
    print(f"Target: {target_host}:{LISTEN_PORT}")
    print(f"TLS SNI: {server_name}")
    print(f"Secret Allowed: {key_allowed[:30]}...")
    print(f"Secret Blocked: {key_blocked[:30]}...")
    print("=" * 60)
    sys.stdout.flush()

    # Wait for the echo server to start (cert generation + listen)
    print("Waiting for echo server to be ready...")
    sys.stdout.flush()
    for attempt in range(30):
        try:
            import socket
            s = socket.create_connection((target_host, LISTEN_PORT), timeout=1)
            s.close()
            print("Echo server is ready.")
            sys.stdout.flush()
            break
        except (ConnectionRefusedError, OSError):
            time.sleep(1)

    count = 0
    while True:
        count += 1
        try:
            echo = send_and_echo(target_host, server_name, key_allowed, key_blocked)
            print(f"\n--- Request #{count} (target={target_host}, sni={server_name}) ---")
            print(f"Echo: {echo.strip()}")
            sys.stdout.flush()
        except Exception as e:
            print(f"\n--- Request #{count} ---")
            print(f"Error: {e}")
            sys.stdout.flush()
        time.sleep(interval)


if __name__ == "__main__":
    main()
