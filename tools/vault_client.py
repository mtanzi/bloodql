"""Runs the tests of the Vault client that need variables of Vault, certificates and tokens made only for this run.

Needs Docker. It starts the lab's Vault and its database if they are not up, and leaves them up.
"""
import contextlib
import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time

import lab

# Only the stand-ins know these.
TOKEN, SPACE = "stand-in-token", "team/shop"


class StandIn(http.server.BaseHTTPRequestHandler):
    """Answers like a KV secret of Vault, to whoever sends the right token and namespace to the right path."""

    def do_GET(self):
        right = (self.path == "/v1/secret/data/shop" and self.headers["X-Vault-Token"] == TOKEN
                 and self.headers["X-Vault-Namespace"] == SPACE)
        said = json.dumps({"data": {"data": {"username": "stand-in", "password": "stand-in-password"}}} if right
                          else {"errors": ["permission denied"]}).encode()
        self.send_response(200 if right else 403)
        self.send_header("Content-Length", str(len(said)))
        self.end_headers()
        self.wfile.write(said)

    def log_message(self, *arguments):
        pass


class Dripping(StandIn):
    """A header every few seconds, so that no single read waits for long, and never an end to them."""

    def do_GET(self):
        try:
            self.wfile.write(b"HTTP/1.1 200 OK\r\n")
            for _ in range(20):
                time.sleep(2)
                self.wfile.write(b"X-More: yes\r\n")
        except OSError:
            pass


class Quiet(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # A client that does not trust the certificate hangs up, which is what is wanted.
        pass


@contextlib.contextmanager
def serving(handler, certificate=None):
    server = Quiet(("127.0.0.1", 0), handler)
    if certificate:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*(os.path.join(lab.CERTIFICATES, f"{certificate}.{kind}") for kind in ("crt", "key")))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"{'https' if certificate else 'http'}://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def written(home, name, text):
    path = os.path.join(home, name)
    with open(path, "w") as f:
        f.write(text)
    return path


def lab_tokens(home):
    """A token that has run out, and one whose policy lets it read nothing."""
    lab.vault_write("sys/policies/acl/bloodql-nothing", {"policy": 'path "sys/health" { capabilities = ["read"] }'}, method="PUT")
    limited = lab.vault_write("auth/token/create", {"policies": ["bloodql-nothing"], "ttl": "10m"})["auth"]["client_token"]
    expired = lab.vault_write("auth/token/create", {"ttl": "1s"})["auth"]["client_token"]
    time.sleep(2.5)
    return written(home, "expired", expired), written(home, "limited", limited)


def main():
    # Starting a Vault that is up sets it up again, which would change the static password under the other tests.
    if not lab.running(lab.VAULT):
        subprocess.run([sys.executable, lab.__file__, "up", lab.VAULT], check=True, capture_output=True)
    lab.make_certificates()
    with tempfile.TemporaryDirectory(prefix="bloodql-") as home, serving(StandIn, "good") as good, \
            serving(StandIn, "unknown") as unknown, serving(StandIn, "wrong-name") as wrong_name, serving(Dripping) as dripping:
        expired, limited = lab_tokens(home)
        environment = {name: value for name, value in os.environ.items() if not name.startswith("VAULT_")}
        environment.update({
            "VAULT_ADDR": good, "VAULT_CACERT": os.path.join(lab.CERTIFICATES, "ca.crt"), "VAULT_NAMESPACE": SPACE,
            "BLOODQL_VAULT_TOKEN_FILE": written(home, "token", TOKEN + "\n"), "BLOODQL_VAULT_EXPIRED": expired,
            "BLOODQL_VAULT_LIMITED": limited, "BLOODQL_VAULT_UNKNOWN": unknown, "BLOODQL_VAULT_WRONG_NAME": wrong_name,
            "BLOODQL_VAULT_DRIPPING": dripping,
        })
        ran = subprocess.run(["sh", "-c", ". bin/env && blood test app/vault_env_tests.blood --timeout=120"],
                             cwd=lab.ROOT, env=environment, capture_output=True, text=True)
    print(ran.stdout, end="")
    print(ran.stderr, end="", file=sys.stderr)
    return ran.returncode


if __name__ == "__main__":
    sys.exit(main())
