"""Looks where the Vault token goes and what becomes of a login that is slow to come, through the program itself.

The stand-ins behave as no real Vault can be told to, and write down every request. Needs a built app and nothing else.
"""
import concurrent.futures
import contextlib
import fcntl
import http.server
import json
import os
import resource
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

import files
import gate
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
        if self.path.endswith("/lookup-self"):
            self.answer(403, b'{"errors":["permission denied"]}')
            return
        self.server.seen.append(("GET", self.path, self.headers.get("X-Vault-Token")))
        self.server.hosts.append(self.headers.get("Host"))
        self.server.spaces.append(self.headers.get("X-Vault-Namespace"))
        if self.path.endswith("/endless"):
            # Header lines as fast as they go, and never a last one.
            self.wfile.write(b"HTTP/1.1 200 OK\r\n")
            with contextlib.suppress(OSError):
                while True:
                    self.wfile.write(b"X-More: yes\r\n" * 100)
            return
        if self.path.endswith("/drip"):
            # A header line every half second, so that no single read waits long. Writes down when the client hung up.
            began = time.monotonic()
            with contextlib.suppress(OSError):
                self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                while time.monotonic() - began < 45:
                    time.sleep(0.5)
                    self.wfile.write(b"X-More: yes\r\n")
                    if select.select([self.connection], [], [], 0)[0] and not self.connection.recv(1, socket.MSG_PEEK):
                        break
            self.server.held.append(time.monotonic() - began)
            return
        if self.path.endswith(("/ok", "/gated")):
            name = self.path.rsplit("/", 1)[1]
            self.answer(200, json.dumps({"lease_id": f"database/creds/{name}/1", "lease_duration": 3600, "renewable": True,
                                         "data": {"username": "v-held", "password": "stand-in-password"}}).encode())
        elif self.path.endswith("/slow"):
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
        if said.get("lease_id") == "database/creds/gated/1":
            # Takes as long as removing a user can, and then looks whether anybody still waits to hear of it.
            time.sleep(3)
            gone = select.select([self.connection], [], [], 0)[0] and not self.connection.recv(1, socket.MSG_PEEK)
            self.server.waited.append(not gone)
            if gone:
                return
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
    server.seen, server.hosts, server.waited, server.spaces, server.held = [], [], [], [], []
    server.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def connection(name, path, address, token_file, port=1, more=""):
    """One whose database is never reached, since nothing answers there."""
    return (f'[[connection]]\nid = "{name}"\nname = "{name}"\nengine = "postgres"\nlabel = "local"\nchanges = "never"\n'
            f'agents = "read"\nterminal = true\nhost = "127.0.0.1"\nport = "{port}"\ndatabase = "shop"\nencryption = "off"\n{more}'
            f'sign_in = "vault"\nvault_path = "{path}"\nvault_token_file = "{token_file}"\n'
            + (f'vault_address = "{address}"\n' if address else "") + "\n")


ENDINGS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def heard_again():
    """A test runner may have been started with some of these ignored, which a program leaves as it is."""
    for one in ENDINGS:
        signal.signal(one, signal.SIG_DFL)


def calls(*tools):
    said = [("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "vault", "version": "1"}, "capabilities": {}})]
    said += [("tools/call", {"name": name, "arguments": arguments}) for name, arguments in tools]
    return "".join(json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": params}) + "\n" for n, (method, params) in enumerate(said, 1))


def revoked(stand_in, lease):
    return [body["lease_id"] for method, path, body in stand_in.seen if path == "/v1/sys/leases/revoke"] == [lease]


def signals(home, env, stand_in, save, address, token):
    """Each way of asking a command to end, while it holds a login."""
    with socket.socket() as silent:
        # A database that takes the connection and never says a word.
        silent.bind(("127.0.0.1", 0))
        silent.listen(16)
        save(connection("held", "database/creds/ok", address, token),
             connection("hanging", "database/creds/ok", address, token, port=silent.getsockname()[1]))
        with open(f"{home}/config/schedules.toml", "w") as f:
            f.write('[[schedule]]\nid = "s1"\nquery = "Who"\nconnection = "hanging"\ncron = "0 9 * * *"\nthen = "keep"\nform = "csv"\n')
        for which in ENDINGS:
            for command in (["mcp"], ["query", "Who", "--on", "hanging"], ["run", "s1"]):
                stand_in.seen.clear()
                run = subprocess.Popen([f"{lab.ROOT}/build/bloodql", *command], env=env, preexec_fn=heard_again, text=True,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                try:
                    if command == ["mcp"]:
                        run.stdin.write(calls(("run_query", {"connection": "held", "sql": "select 1", "reason": "A check"})))
                        run.stdin.flush()
                        run.stdout.readline(), run.stdout.readline()
                    else:
                        gate.until(lambda: stand_in.seen, 20)
                        time.sleep(0.5)
                    run.send_signal(which)
                    code = run.wait(30)
                finally:
                    run.kill()
                    run.wait()
                files.check("VAULT-76", f"{command[0]} ended by {which.name} gives back its login first",
                            revoked(stand_in, "database/creds/ok/1") and code == -which, (code, stand_in.seen))


def gated(home, env, stand_in, save, address, token):
    """An agent over HTTP that leaves, while ending its lease takes Vault some seconds."""
    save(connection("gated", "database/creds/gated", address, token))
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    server = subprocess.Popen([f"{lab.ROOT}/build/bloodql", "mcp", "--http", "--port", str(port)], env=env,
                              stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True)
    try:
        server.stderr.readline()
        with open(f"{home}/config/agents.token") as f:
            caller = gate.Caller(port, f.read().strip())
        caller.begin()
        caller.tool("run_query", connection="gated", sql="select 1", reason="A check")
        caller.send(None, method="DELETE")
        gate.until(lambda: stand_in.waited, 20)
        files.check("VAULT-77", "An agent over HTTP that leaves is given the time to end its lease", stand_in.waited == [True], stand_in.waited)
    finally:
        server.kill()
        server.wait()


def dumps(home, env, stand_in, save, address, token):
    """The command of a tunnel runs after the login is there, so it sees what the program allows by then."""
    save(connection("tunnel", "database/creds/ok", address, token, more=f'proxy_command = "ulimit -c > {home}/core; exit {{port}}"\n'))
    hard = resource.getrlimit(resource.RLIMIT_CORE)[1]
    subprocess.run([f"{lab.ROOT}/build/bloodql", "query", "Who", "--on", "tunnel"], env=env, capture_output=True, timeout=60,
                   preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE, (hard, hard)))
    with open(f"{home}/core") as f:
        limit = f.read().strip()
    files.check("VAULT-78", "A command that uses Vault writes no core dump", hard != 0 and limit == "0", (hard, limit))


def shipped():
    """The engine that answers a session with the user and the password is for tests. Its words tell whether it is there."""
    with open(f"{lab.ROOT}/build/bloodql", "rb") as f:
        program = f.read()
    files.check("VAULT-80", "The program has no way to ask Vault and answer with the password",
                b"The question for Vault was not complete." not in program and b"Vault would not renew the login" in program)


def environment(home, env, stand_in, save, address, token, program):
    """What an agent program can set, which says neither the namespace nor whose certificate to trust."""
    save(connection("spaced", "database/creds/shop", address, token))
    more = {"VAULT_NAMESPACE": "team/elsewhere", "VAULT_CACERT": f"{home}/no-such-ca"}
    stand_in.seen.clear()
    stand_in.spaces.clear()
    said = program("mcp", say=calls(("run_query", {"connection": "spaced", "sql": "select 1", "reason": "A check"})), **more)
    files.check("VAULT-93", "The MCP server takes no namespace and no CA file of Vault from the environment",
                [method for method, _, _ in stand_in.seen] == ["GET"] and stand_in.spaces == [None], (stand_in.seen, stand_in.spaces, said.stdout))
    stand_in.seen.clear()
    typed = program("query", "Who", "--on", "spaced", **more)
    files.check("VAULT-93", "A command the person types still takes them from the environment",
                not stand_in.seen and "VAULT_CACERT" in typed.stderr, (stand_in.seen, typed.stderr))


def asked(home, env, save):
    """What an agent asks a person to allow is in a file, which is only for its owner."""
    save()
    folder = f"{home}/config"
    with open(f"{folder}/window", "a") as window:
        fcntl.flock(window, fcntl.LOCK_SH)
        run = subprocess.Popen([f"{lab.ROOT}/build/bloodql", "mcp"], env=env, text=True, stdin=subprocess.PIPE,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, preexec_fn=lambda: os.umask(0o022))
        try:
            run.stdin.write(calls(("add_connection", {"link": "postgres://ana@db.example.com/shop", "reason": "A check"})))
            run.stdin.flush()
            waiting = lambda: [one for one in os.listdir(f"{folder}/requests") if one.endswith(".toml")] if os.path.isdir(f"{folder}/requests") else []
            gate.until(waiting, 20)
            modes = [oct(os.stat(f"{folder}/requests/{one}").st_mode & 0o777) for one in waiting()]
            files.check("VAULT-94", "A question of an agent is in a file only its owner may read", modes == ["0o600"], modes)
        finally:
            run.kill()
            run.wait()


def endless(home, env, stand_in, save, address, token, program):
    """A Vault that never ends its headers holds no thread for good."""
    save(connection("endless", "database/creds/endless", address, token))
    began = time.monotonic()
    said = program("query", "Who", "--on", "endless")
    took = time.monotonic() - began
    files.check("VAULT-95", "Headers without an end are given up on at once", said.returncode != 0 and took < 10, (took, said.stderr))
    save(connection("drip", "database/creds/drip", address, token))
    run = subprocess.Popen([f"{lab.ROOT}/build/bloodql", "mcp"], env=env, text=True, stdin=subprocess.PIPE,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        run.stdin.write(calls(("run_query", {"connection": "drip", "sql": "select 1", "reason": "A check"})))
        run.stdin.flush()
        # The program stays, so only the deadline of the thread closes the connection.
        gate.until(lambda: stand_in.held, 40)
        files.check("VAULT-95", "A Vault that sends a little now and then is hung up on", bool(stand_in.held) and stand_in.held[0] < 35, stand_in.held)
    finally:
        run.kill()
        run.wait()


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
    shipped()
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

        with serving(Quiet6, "::1") as six:
            save(connection("six", "database/creds/shop", f"http://[::1]:{six.port}", token))
            program("query", "Who", "--on", "six")
            files.check("VAULT-74", "A Vault at an IPv6 address is asked, with its address in brackets",
                        [sent for _, _, sent in six.seen] == [TOKEN] and six.hosts == [f"[::1]:{six.port}"], (six.seen, six.hosts))

        environment(home, env, stand_in, save, address, token, program)
        asked(home, env, save)
        endless(home, env, stand_in, save, address, token, program)
        signals(home, env, stand_in, save, address, token)
        gated(home, env, stand_in, save, address, token)
        dumps(home, env, stand_in, save, address, token)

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
