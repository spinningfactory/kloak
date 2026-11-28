"""Minimal TLS echo server. Returns whatever it receives."""

import socket
import ssl
import sys
import threading

# Cert is pre-generated at Docker build time by the Dockerfile so there is no
# runtime subprocess dependency and no interaction with LD_LIBRARY_PATH.
CERT_PATH = "/app/cert.pem"
KEY_PATH = "/app/key.pem"
LISTEN_PORT = 8443


# A stream echo: every chunk received is sent straight back, so each client
# gets its echo as soon as its bytes are in, whatever it waits for: one recv
# of a line it sent (the e2e virtual IP probes, demo-bun), or every record
# of a message larger than one (16 KiB of plaintext; app.py reads as many
# bytes as it sent). The server closes the connection once the client
# closes, QUIET seconds after data that ends a line if nothing follows (the
# end of the client's message: clients that read until the server closes,
# such as demo-boringssl, are answered then, and a message's records come
# back to back), or READ_TIMEOUT seconds after anything else. Each
# connection has its own thread, so an idle one holds up no other client.
MAX_BYTES = 4 << 20
READ_TIMEOUT = 5
QUIET = 0.25


def serve(ctx, conn):
    try:
        conn.settimeout(READ_TIMEOUT)
        tls_conn = ctx.wrap_socket(conn, server_side=True)
        total = 0
        try:
            while total < MAX_BYTES:
                data = tls_conn.recv(65536)
                if not data:
                    break
                tls_conn.sendall(data)
                total += len(data)
                tls_conn.settimeout(QUIET if data.endswith(b"\n") else READ_TIMEOUT)
        except socket.timeout:
            pass
        tls_conn.close()
    except Exception:
        # A probe's bare TCP connect, a reset, or a failed handshake.
        try:
            conn.close()
        except Exception:
            pass


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_PATH, KEY_PATH)

    # IPv4 and IPv6 (dual-stack clusters), or IPv4 alone where the pod has
    # no IPv6.
    if socket.has_dualstack_ipv6():
        try:
            srv = socket.create_server(("", LISTEN_PORT), family=socket.AF_INET6,
                                       backlog=5, reuse_port=False, dualstack_ipv6=True)
        except OSError:
            srv = socket.create_server(("0.0.0.0", LISTEN_PORT), backlog=5)
    else:
        srv = socket.create_server(("0.0.0.0", LISTEN_PORT), backlog=5)
    print(f"TLS echo server listening on :{LISTEN_PORT}", flush=True)

    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve, args=(ctx, conn), daemon=True).start()


if __name__ == "__main__":
    main()
