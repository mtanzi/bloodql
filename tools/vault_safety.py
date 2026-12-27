"""Looks where the Vault token goes and what becomes of a login that is slow to come, through the program itself.

The stand-ins behave as no real Vault can be told to, and write down every request. Needs a built app and nothing else.
"""
import concurrent.futures
import contextlib
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

import files
import lab

TOKEN = "a-token-of-this-check"


class StandIn(http.server.BaseHTTPRequestHandler):
    """Answers by the last part of the path. `slow` sends a login bit by bit, so that no read of it takes too long but all
    of it does. `silent` never answers. Anything else is refused."""

    def answer(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.server.seen.append(("GET", self.path, self.headers.get("X-Vault-Token")))
        if self.path.endswith("/slow"):
            body = json.dumps({"lease_id": "database/creds/slow/1", "lease_duration": 3600, "renewable": True,
                               "data": {"username": "v-slow", "password": "stand-in-password"}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            piece = len(body) // 5 + 1
            for at in range(0, len(body), piece):
                time.sleep(4.4)
                self.wfile.write(body[at:at + piece])
                self.wfile.flush()
        elif self.path.endswith("/keys"):
            # A role that gives something else than a login, with a lease all the same.
            self.answer(200, json.dumps({"lease_id": "database/creds/keys/1", "lease_duration": 3600, "renewable": True,
                                         "data": {"certificate": "a certificate"}}).encode())
        elif self.path.endswith("/silent"):
            time.sleep(15)
        else:
            self.answer(403, b'{"errors":["permission denied"]}')

    def do_PUT(self):
        said = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append(("PUT", self.path, said))
        self.answer(204)

    def log_message(self, *arguments):
        pass


class Quiet(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class Quiet6(Quiet):
    address_family = socket.AF_INET6


@contextlib.contextmanager
def serving(kind=Quiet, host="127.0.0.1", port=0):
    server = kind((host, port), StandIn)
    server.seen = []
    server.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def connection(name, path, address, token_file):
    """One whose database is never reached, since no login comes."""
    return (f'[[connection]]\nid = "{name}"\nname = "{name}"\nengine = "postgres"\nlabel = "local"\nchanges = "never"\n'
            'agents = "read"\nterminal = true\nhost = "127.0.0.1"\nport = "1"\ndatabase = "shop"\nencryption = "off"\n'
            f'sign_in = "vault"\nvault_path = "{path}"\nvault_token_file = "{token_file}"\n'
            + (f'vault_address = "{address}"\n' if address else "") + "\n")


def two_listeners():
    """A port that is free on both loopback addresses, with a listener on each."""
    for _ in range(20):
        with socket.socket(socket.AF_INET6) as free:
            free.bind(("::1", 0))
            port = free.getsockname()[1]
        with contextlib.suppress(OSError), socket.socket() as free:
            free.bind(("127.0.0.1", port))
            return port
    raise OSError("No port is free on both loopback addresses.")


def main():
    with tempfile.TemporaryDirectory(prefix="bloodql-") as home, serving() as stand_in:
        token = f"{home}/token"
        with open(token, "w") as f:
            f.write(TOKEN)
        env = {name: value for name, value in os.environ.items() if not name.startswith("VAULT_")}
        env.update(BLOODQL_HOME=f"{home}/config", XDG_CONFIG_HOME=f"{home}/xdg", HOME=home)
        os.makedirs(f"{home}/config/queries")
        with open(f"{home}/config/queries/Who.sql", "w") as f:
            f.write("select current_user")
        address = f"http://127.0.0.1:{stand_in.port}"
        both, only = two_listeners(), two_listeners()

        def save(*connections):
            with open(f"{home}/config/connections.toml", "w") as f:
                f.write("".join(connections))

        def program(*arguments, say=None, **more):
            return subprocess.run([f"{lab.ROOT}/build/bloodql", *arguments], env={**env, **more}, input=say,
                                  capture_output=True, text=True, timeout=90)

        # The address is in the environment alone, as an agent program could put it there.
        save(connection("unwritten", "database/creds/shop", "", token))
        calls = [("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "vault", "version": "1"}, "capabilities": {}})]
        calls += [("tools/call", {"name": tool, "arguments": {"connection": "unwritten", "reason": "A check", **more}})
                  for tool, more in (("run_query", {"sql": "select 1"}), ("test_connection", {}))]
        said = program("mcp", say="".join(json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": params}) + "\n"
                                          for n, (method, params) in enumerate(calls, 1)),
                       VAULT_ADDR=address, VAULT_AGENT_ADDR=address)
        answers = [json.loads(line) for line in said.stdout.splitlines() if line.startswith("{")]
        texts = [one.get("result", {}).get("content", [{}])[0].get("text", "") for one in answers[1:]]
        files.check("VAULT-52", "The MCP server takes no address of Vault from the environment and says where to write it",
                    len(texts) == 2 and all("has to be written in the connection" in one for one in texts) and not stand_in.seen,
                    (texts, stand_in.seen, said.stderr))
        typed = program("query", "Who", "--on", "unwritten", VAULT_ADDR=address)
        files.check("VAULT-52", "A command the person types still takes the address from the environment",
                    [(method, sent) for method, _, sent in stand_in.seen] == [("GET", TOKEN)], (stand_in.seen, typed.stderr))

        with serving(Quiet6, "::1", both) as other, serving(Quiet, "127.0.0.1", both) as meant, serving(Quiet6, "::1", only) as alone:
            save(connection("both", "database/creds/shop", f"http://localhost:{both}", token),
                 connection("alone", "database/creds/shop", f"http://localhost:{only}", token))
            program("query", "Who", "--on", "both")
            left = program("query", "Who", "--on", "alone")
            files.check("VAULT-54", "Over plain HTTP localhost is 127.0.0.1, and nothing goes to another listener",
                        len(meant.seen) == 1 and not other.seen and not alone.seen and left.returncode != 0,
                        (meant.seen, other.seen, alone.seen, left.stderr))

        save(connection("keys", "database/creds/keys", address, token))
        stand_in.seen.clear()
        keys = program("query", "Who", "--on", "keys")
        ended = [body["lease_id"] for method, path, body in stand_in.seen if path == "/v1/sys/leases/revoke"]
        files.check("VAULT-71", "A lease that comes without a user and a password is given back",
                    keys.returncode != 0 and ended == ["database/creds/keys/1"], (keys.stderr, stand_in.seen))

        save(connection("slow", "database/creds/slow", address, token), connection("silent", "database/creds/silent", address, token))
        stand_in.seen.clear()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            slow, silent = pool.map(lambda name: program("query", "Who", "--on", name), ("slow", "silent"))
        ended = [body["lease_id"] for method, path, body in stand_in.seen if path == "/v1/sys/leases/revoke"]
        files.check("VAULT-56", "A login that comes after the app gave up is ended before the program is over",
                    "took too long" in slow.stderr and ended == ["database/creds/slow/1"], (slow.stderr, stand_in.seen))
        files.check("VAULT-56", "When Vault never answers, the message says that a database user may remain",
                    silent.returncode != 0 and "A database user may remain until its time runs out." in silent.stderr,
                    (silent.returncode, silent.stderr))
    return 1 if files.failed else 0


if __name__ == "__main__":
    sys.exit(main())
