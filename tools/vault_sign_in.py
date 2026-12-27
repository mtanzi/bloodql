"""Runs the tests of connections that sign in with Vault, and searches what they leave behind.

Needs Docker. It starts the lab's Vault, its database, a MySQL and a ClickHouse if they are not up, and leaves them up.
The last tests run while the lab's Vault is cut off, and it is fixed again after them.
"""
import contextlib
import os
import socketserver
import subprocess
import sys
import tempfile
import threading

import files
import lab
import vault_client
import vault_lease
import vault_secrets

TESTS = "app/vault_sign_in_tests.blood"
CLOSED = "vault_refused_test"


def closed_database(must=True):
    lab.psql(lab.VAULT_DATABASE, "-qc", f"drop database if exists {CLOSED} with (force)", check=must)


def started():
    vault_lease.started()
    subprocess.run([sys.executable, lab.__file__, "up", "my9", "ch26"], check=True, capture_output=True)
    # The lab's reader, written down as a secret. MySQL and ClickHouse have this user too.
    lab.vault_write("secret/data/reader", {"data": {"username": "reader", "password": "lab-reader"}})
    lab.vault_write("secret/data/nologin", {"data": {"user": "reader"}})
    # Passwords that a service file cannot carry, each of a user of its own.
    for name, password in (("line", "lab-unfit\nline"), ("blank", "lab-unfit "), ("long", "lab-unfit" + "x" * 900)):
        lab.psql(lab.VAULT_DATABASE, "-qc", f"drop role if exists vault_unfit_{name}")
        lab.psql(lab.VAULT_DATABASE, "-qc", f"create role vault_unfit_{name} login password '{password}'")
        lab.vault_write(f"secret/data/unfit-{name}", {"data": {"username": f"vault_unfit_{name}", "password": password}})
    # Logins that the databases refuse.
    for name, user in (("wrong-password", "vault_kv"), ("no-such-user", "nobody_here"), ("reader-wrong", "reader")):
        lab.vault_write(f"secret/data/{name}", {"data": {"username": user, "password": "lab-not-its-password"}})
    # A database that only its owner may connect to.
    closed_database(False)
    lab.psql(lab.VAULT_DATABASE, "-qc", f"create database {CLOSED}")
    lab.psql(lab.VAULT_DATABASE, "-qc", f"revoke connect on database {CLOSED} from public")
    lab.make_certificates()


@contextlib.contextmanager
def noting(path):
    """Stands where a database would, writes a line for whoever comes and hangs up."""

    class Noted(socketserver.BaseRequestHandler):
        def handle(self):
            with open(path, "a") as f:
                f.write("asked\n")

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Noted) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield str(server.server_address[1])
        finally:
            server.shutdown()


def tested(environment, tags):
    ran = subprocess.run(["sh", "-c", f'. bin/env && exec blood test {TESTS} {tags} --timeout=120'],
                         cwd=lab.ROOT, env=environment, capture_output=True, text=True)
    print(ran.stdout, end="")
    print(ran.stderr, end="", file=sys.stderr)
    return ran


def main():
    started()
    with tempfile.TemporaryDirectory(prefix="bloodql-") as home, vault_secrets.serving() as vault, \
            vault_client.serving(vault_client.StandIn, "unknown") as untrusted, noting(os.path.join(home, "asked")) as port, \
            vault_client.tls_front(home) as (front, front_ca):
        folder = os.path.join(home, "settings")
        os.mkdir(folder, 0o700)
        token, wrong, secrets, told = (os.path.join(home, name) for name in ("token", "wrong", "secrets", "told"))
        for path, text in ((token, lab.VAULT_TOKEN), (wrong, "not-the-token")):
            with open(path, "w") as f:
                f.write(text)
        environment = {name: value for name, value in os.environ.items() if not name.startswith("VAULT_")}
        expired, limited = vault_client.lab_tokens(home)
        environment.update({"BLOODQL_SIGN_EXPIRED": expired, "BLOODQL_SIGN_LIMITED": limited, "BLOODQL_SIGN_UNTRUSTED": untrusted,
                            "BLOODQL_SIGN_PORT": port, "BLOODQL_SIGN_ASKED": os.path.join(home, "asked"),
                            "BLOODQL_SIGN_TLS": front, "BLOODQL_SIGN_TLS_CA": front_ca})
        environment.update({"BLOOD_NO_VERDICT_CACHE": "1", "BLOODQL_SIGN_TOKEN": token, "BLOODQL_SIGN_WRONG": wrong,
                            "BLOODQL_SIGN_FOLDER": folder, "BLOODQL_SIGN_SECRETS": secrets,
                            "BLOODQL_SIGN_PROXY": vault.address, "BLOODQL_SIGN_SAID": told})
        ran = tested(environment, "--skip-tag cut")
        subprocess.run([sys.executable, lab.__file__, "break", lab.VAULT, "cut"], check=True, capture_output=True)
        try:
            cut = tested(environment, "--tag cut")
        finally:
            subprocess.run([sys.executable, lab.__file__, "fix", lab.VAULT], check=True, capture_output=True)
            closed_database()

        given = open(secrets).read().split() if os.path.exists(secrets) else []
        hidden = [lab.VAULT_TOKEN.encode(), b"typed-password"] + [password.encode() for password in given]
        saved = list(vault_lease.inside(folder))
        said = (ran.stdout + ran.stderr + cut.stdout + cut.stderr).encode()
        found = [path for path, text in [*saved, ("what the run printed", said)] if any(one in text for one in hidden)]
        names = sorted(os.path.basename(path) for path, _ in saved)
        files.check("VAULT-24", "No token and no password is in a saved file or in what was printed",
                    bool(given) and "connections.toml" in names and not found, (names, found))
        messages = open(told, "rb").read() if os.path.exists(told) else b""
        hidden += [password.encode() for password in vault.passwords]
        found = [path for path, text in [*saved, ("what the run printed", said), ("the messages", messages)] if any(one in text for one in hidden)]
        files.check("VAULT-32", "No token and no password is in a message of the window, a saved file or what was printed",
                    b"vault-" in messages and len(vault.passwords) >= 4 and not found, (len(messages), len(vault.passwords), found))
    return 1 if files.failed or ran.returncode or cut.returncode else 0


if __name__ == "__main__":
    sys.exit(main())
