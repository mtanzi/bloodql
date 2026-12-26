"""Runs the tests of connections that sign in with Vault, and searches what they leave behind.

Needs Docker. It starts the lab's Vault, its database, a MySQL and a ClickHouse if they are not up, and leaves them up.
"""
import os
import subprocess
import sys
import tempfile

import files
import lab
import vault_lease
import vault_secrets

TESTS = "app/vault_sign_in_tests.blood"


def started():
    vault_lease.started()
    subprocess.run([sys.executable, lab.__file__, "up", "my9", "ch26"], check=True, capture_output=True)
    # The lab's reader, written down as a secret. MySQL and ClickHouse have this user too.
    lab.vault_write("secret/data/reader", {"data": {"username": "reader", "password": "lab-reader"}})


def main():
    started()
    with tempfile.TemporaryDirectory(prefix="bloodql-") as home, vault_secrets.serving() as vault:
        folder = os.path.join(home, "settings")
        os.mkdir(folder, 0o700)
        token, wrong, secrets, told = (os.path.join(home, name) for name in ("token", "wrong", "secrets", "told"))
        for path, text in ((token, lab.VAULT_TOKEN), (wrong, "not-the-token")):
            with open(path, "w") as f:
                f.write(text)
        environment = {name: value for name, value in os.environ.items() if not name.startswith("VAULT_")}
        environment.update({"BLOOD_NO_VERDICT_CACHE": "1", "BLOODQL_SIGN_TOKEN": token, "BLOODQL_SIGN_WRONG": wrong,
                            "BLOODQL_SIGN_FOLDER": folder, "BLOODQL_SIGN_SECRETS": secrets,
                            "BLOODQL_SIGN_PROXY": vault.address, "BLOODQL_SIGN_SAID": told})
        ran = subprocess.run(["sh", "-c", f'. bin/env && exec blood test {TESTS} --timeout=120'],
                             cwd=lab.ROOT, env=environment, capture_output=True, text=True)
        print(ran.stdout, end="")
        print(ran.stderr, end="", file=sys.stderr)

        given = open(secrets).read().split() if os.path.exists(secrets) else []
        hidden = [lab.VAULT_TOKEN.encode(), b"typed-password"] + [password.encode() for password in given]
        saved = list(vault_lease.inside(folder))
        said = (ran.stdout + ran.stderr).encode()
        found = [path for path, text in [*saved, ("what the run printed", said)] if any(one in text for one in hidden)]
        names = sorted(os.path.basename(path) for path, _ in saved)
        files.check("VAULT-24", "No token and no password is in a saved file or in what was printed",
                    bool(given) and "connections.toml" in names and not found, (names, found))
        messages = open(told, "rb").read() if os.path.exists(told) else b""
        hidden += [password.encode() for password in vault.passwords]
        found = [path for path, text in [*saved, ("what the run printed", said), ("the messages", messages)] if any(one in text for one in hidden)]
        files.check("VAULT-32", "No token and no password is in a message of the window, a saved file or what was printed",
                    b"vault-" in messages and len(vault.passwords) >= 4 and not found, (len(messages), len(vault.passwords), found))
    return 1 if files.failed or ran.returncode else 0


if __name__ == "__main__":
    sys.exit(main())
