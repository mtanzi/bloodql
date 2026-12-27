"""Runs the tests of the logins from Vault that are held, and looks at what they leave behind. With `shares` it runs
the tests of who owns a held login instead.

The stand-ins behave as no real Vault can be told to, and write down every request. Needs Docker. It starts the lab's
Vault and its database if they are not up, and leaves them up.
"""
import contextlib
import http.server
import itertools
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import files
import lab

TESTS = "app/vault_lease_tests.blood"
# Who owns a held login.
SHARES = "app/vault_share_tests.blood"
# Databases of the tests, the first of which only its owner may connect to.
SHUT, HALF = "vault_share_shut_test", "vault_share_half_test"
# What KV version 2 says beside the values.
VERSION = {"version": 1, "created_time": "2026-01-01T00:00:00Z"}


class StandIn(http.server.BaseHTTPRequestHandler):
    """Gives a new fake login at every read, with a lease of an hour for a dynamic role. What it says to renewing and to
    ending a lease is up to the server."""

    def answer(self, status, said=None):
        body = b"" if said is None else json.dumps(said).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/v1/auth/token/lookup-self":
            return self.look_up()
        self.server.seen.append(("GET", self.path, None))
        time.sleep(self.server.delay)
        n = next(self.server.numbers)
        login = {"username": f"v-fake-{n}", "password": f"stand-in-password-{n}"}
        if self.path == "/v1/database/creds/fake":
            self.answer(200, {"lease_id": f"database/creds/fake/{n}", "lease_duration": 3600, "renewable": True, "data": login})
        elif self.path == "/v1/database/creds/turns":
            # Two users that the lab's ClickHouse has, one after the other.
            user = "reader" if n == 1 else "default"
            self.answer(200, {"lease_id": f"database/creds/turns/{n}", "lease_duration": 3600, "renewable": False,
                              "data": {"username": user, "password": "lab-reader" if n == 1 else lab.PASSWORD}})
        elif self.path == "/v1/database/static-creds/fake":
            self.answer(200, {"lease_id": "", "lease_duration": 0, "renewable": False, "data": login})
        elif self.path == "/v1/secret/data/fake":
            self.answer(200, {"lease_id": "", "lease_duration": 0, "renewable": False, "data": {"data": login, "metadata": VERSION}})
        else:
            self.answer(404, {"errors": []})

    def look_up(self):
        """A token that says `short` ends in 5 minutes. One that says `waning` has 20 minutes at the first question and
        less than 9 at the next. Any other stands for good."""
        token = self.headers.get("X-Vault-Token", "")
        ttl = 300 if "short" in token else 0
        if "waning" in token:
            ttl = 1200 if next(self.server.looks) == 1 else 500
        self.answer(200, {"data": {"ttl": ttl}})

    def do_PUT(self):
        said = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append(("PUT", self.path, said))
        if self.path == "/v1/sys/leases/renew":
            if self.server.noted:
                with open(self.server.noted, "a") as f:
                    f.write(said["lease_id"] + "\n")
            self.answer(400, {"errors": ["lease is not renewable"]})
        elif self.server.ends == "never":
            time.sleep(15)
        elif self.server.ends == "no":
            self.answer(403, {"errors": ["permission denied"]})
        else:
            self.answer(204)

    def log_message(self, *arguments):
        pass


class Quiet(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class Slow(http.server.BaseHTTPRequestHandler):
    """Passes on to the lab's Vault. A login is written down by its user once Vault has made it, and answered a while
    later, so that a test can leave in between."""

    def pass_on(self):
        body = self.rfile.read(int(self.headers["Content-Length"] or 0)) if self.command != "GET" else None
        headers = {name: value for name, value in self.headers.items() if name.lower().startswith("x-vault-")}
        request = urllib.request.Request(f"http://127.0.0.1:{lab.VAULT_PORT}{self.path}", body, headers, method=self.command)
        try:
            with urllib.request.urlopen(request, timeout=20) as reply:
                status, said = reply.status, reply.read()
        except urllib.error.HTTPError as error:
            status, said = error.code, error.read()
        if self.command == "GET" and "/creds/" in self.path and status == 200 and self.server.noted:
            with open(self.server.noted, "a") as f:
                f.write(json.loads(said)["data"]["username"] + "\n")
            time.sleep(1.5)
        self.send_response(status)
        self.send_header("Content-Length", str(len(said)))
        self.end_headers()
        self.wfile.write(said)

    do_GET = do_PUT = pass_on

    def log_message(self, *arguments):
        pass


class Unrenewed(Slow):
    """Passes on to the lab's Vault at once, and renews nothing."""

    def do_GET(self):
        self.pass_on()

    def do_PUT(self):
        if self.path != "/v1/sys/leases/renew":
            return self.pass_on()
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(400)
        self.send_header("Content-Length", "0")
        self.end_headers()


@contextlib.contextmanager
def serving(ends="yes", handler=StandIn, delay=0):
    server = Quiet(("127.0.0.1", 0), handler)
    server.seen, server.ends, server.numbers, server.looks = [], ends, itertools.count(1), itertools.count(1)
    server.delay, server.noted = delay, None
    server.address = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def started():
    """Starting a Vault that is up sets it up again, so that only happens when it lacks one of the roles or the last of
    the secrets."""
    if lab.running(lab.VAULT) and all(lab.vault_request("GET", path)[0] == 200
                                      for path in ("database/roles/shop-brief", "database/roles/shop-maker", "kv1/shop-named")):
        return
    subprocess.run([sys.executable, lab.__file__, "up", lab.VAULT], check=True, capture_output=True)


def tests(environment, *arguments, path=TESTS):
    # What a test saw the last time says nothing about the lab now.
    ran = subprocess.run(["sh", "-c", '. bin/env && exec blood test "$@" --timeout=120', "sh", path, *arguments],
                         cwd=lab.ROOT, env=environment, capture_output=True, text=True)
    print(ran.stdout, end="")
    print(ran.stderr, end="", file=sys.stderr)
    return ran


def users(name):
    """How many users of this name the lab's PostgreSQL has."""
    return lab.psql(lab.VAULT_DATABASE, "-qAtc", f"select count(*) from pg_roles where rolname = '{name}'").stdout.strip()


def databases(make):
    """The databases of the tests are dropped, and the shut one is made again for a run."""
    for name in (SHUT, HALF):
        lab.psql(lab.VAULT_DATABASE, "-qc", f"drop database if exists {name} with (force)", check=make)
    if make:
        lab.psql(lab.VAULT_DATABASE, "-qc", f"create database {SHUT}")
        lab.psql(lab.VAULT_DATABASE, "-qc", f"revoke connect on database {SHUT} from public")


def made_users():
    """How many users that Vault made the lab's PostgreSQL has now."""
    return int(lab.psql(lab.VAULT_DATABASE, "-qAtc", "select count(*) from pg_roles where rolname like 'v-%'").stdout.strip())


def shares():
    """The tests of who owns a held login."""
    started()
    subprocess.run([sys.executable, lab.__file__, "up", "ch26"], check=True, capture_output=True)
    before = made_users()
    with tempfile.TemporaryDirectory(prefix="bloodql-") as home, serving(handler=Unrenewed) as unrenewed, serving() as turns, serving(delay=1.5) as slow:
        token = os.path.join(home, "token")
        with open(token, "w") as f:
            f.write(lab.VAULT_TOKEN)
        environment = {name: value for name, value in os.environ.items() if not name.startswith("VAULT_")}
        environment.update({"BLOOD_NO_VERDICT_CACHE": "1", "BLOODQL_LEASE_TOKEN": token, "BLOODQL_SHARE_UNRENEWED": unrenewed.address,
                            "BLOODQL_SHARE_TURNS": turns.address, "BLOODQL_SHARE_SLOW_PLAIN": slow.address})
        databases(True)
        try:
            ran = tests(environment, *sys.argv[2:], path=SHARES)
        finally:
            databases(False)
    files.check("VAULT-57", "The tests of the shares leave no more database users than there were", made_users() <= before, (before, made_users()))
    return 1 if files.failed or ran.returncode else 0


def inside(folder):
    """Every file under a folder with what is in it."""
    for where, _, names in os.walk(folder):
        for name in names:
            path = os.path.join(where, name)
            with open(path, "rb") as f:
                yield path, f.read()


def main():
    if sys.argv[1:2] == ["shares"]:
        return shares()
    started()
    with tempfile.TemporaryDirectory(prefix="bloodql-") as home, serving() as plain, serving() as refusing, \
            serving("no") as failing, serving("never") as stuck, serving(handler=Slow) as slow, serving() as unrenewable:
        folder = os.path.join(home, "settings")
        os.mkdir(folder, 0o700)
        token, secrets, left, slow.noted, unrenewable.noted = (os.path.join(home, name) for name in ("token", "secrets", "left", "noted", "renewals"))
        with open(token, "w") as f:
            f.write(lab.VAULT_TOKEN)
        environment = {name: value for name, value in os.environ.items() if not name.startswith("VAULT_")}
        environment.update({
            "BLOOD_NO_VERDICT_CACHE": "1", "BLOODQL_LEASE_TOKEN": token, "BLOODQL_LEASE_FOLDER": folder,
            "BLOODQL_LEASE_SECRETS": secrets, "BLOODQL_LEASE_LEFT": left, "BLOODQL_LEASE_PLAIN": plain.address,
            "BLOODQL_LEASE_REFUSING": refusing.address, "BLOODQL_LEASE_FAILING": failing.address,
            "BLOODQL_LEASE_UNRENEWABLE": unrenewable.address, "BLOODQL_LEASE_RENEWALS": unrenewable.noted,
            "BLOODQL_LEASE_HOME": home, "BLOODQL_LEASE_STUCK": stuck.address, "BLOODQL_LEASE_SLOW": slow.address, "BLOODQL_LEASE_ASKED": slow.noted,
        })
        whole = tests(environment)

        asked = [(method, path) for method, path, _ in plain.seen]
        wrong = [one for one in asked if one[0] != "GET" or one[1].startswith("/v1/sys/")]
        files.check("VAULT-16", "Static and KV logins are never renewed or ended", asked and not wrong, wrong or asked)
        ended = [said["lease_id"] for method, path, said in refusing.seen if path == "/v1/sys/leases/revoke"]
        renewed = [said for method, path, said in refusing.seen if path == "/v1/sys/leases/renew"]
        files.check("VAULT-18", "A refused renewal asks for the role's time, and the old lease is ended",
                    renewed == [{"lease_id": "database/creds/fake/1", "increment": 3600}]
                    and sorted(ended) == ["database/creds/fake/1", "database/creds/fake/2"], (renewed, ended))

        # A process of its own, which ends while it holds a login.
        if os.path.exists(left):
            os.remove(left)
        alone = tests(environment, "-k", "VAULT-21")
        name = open(left).read() if os.path.exists(left) else ""
        gone = bool(name) and users(name) == "0"
        files.check("VAULT-21", "The database user of a login held at the end of the process is gone", gone, name)

        given = [line.split("\t") for line in open(secrets).read().splitlines()] if os.path.exists(secrets) else []
        hidden = [lab.VAULT_TOKEN.encode()] + [password.encode() for _, password in given if password]
        saved = list(inside(folder))
        said = (whole.stdout + whole.stderr + alone.stdout + alone.stderr).encode()
        found = [path for path, text in [*saved, ("what the run printed", said)] if any(one in text for one in hidden)]
        names = sorted(os.path.basename(path) for path, _ in saved)
        files.check("VAULT-22", "No token and no password is in a saved file or in what was printed",
                    len(hidden) > 1 and "connections.toml" in names and "settings.toml" in names and not found, (names, found))
    return 1 if files.failed or whole.returncode or alone.returncode else 0


if __name__ == "__main__":
    sys.exit(main())
