"""Runs the commands that open no window, through the program itself, with a connection that signs in with Vault.

Needs Docker and a built app. It starts the lab's Vault and its database if they are not up, and leaves them up.
"""
import json
import os
import subprocess
import sys
import tempfile
import time

import files
import lab
import vault_lease

ASKED = "select current_user from orders limit 1"


def gone(user):
    """Whether it was a user that Vault made, and the database no longer has it."""
    for _ in range(50):
        if user.startswith("v-") and vault_lease.users(user) == "0":
            return True
        time.sleep(0.1)
    return False


def main():
    vault_lease.started()
    with tempfile.TemporaryDirectory(prefix="bloodql-") as home, tempfile.TemporaryDirectory(prefix="bloodql-") as away:
        token = f"{away}/token"
        with open(token, "w") as f:
            f.write(lab.VAULT_TOKEN)
        env = {name: value for name, value in os.environ.items() if not name.startswith("VAULT_")}
        env.update(BLOODQL_HOME=f"{home}/config", XDG_CONFIG_HOME=f"{home}/xdg", HOME=home)
        os.makedirs(f"{home}/config/queries")
        with open(f"{home}/config/queries/Who.sql", "w") as f:
            f.write(ASKED)
        with open(f"{home}/config/connections.toml", "w") as f:
            f.write('[[connection]]\nid = "vaulted"\nname = "vaulted"\nengine = "postgres"\nlabel = "local"\nchanges = "never"\n'
                    'agents = "read"\nterminal = true\nhost = "127.0.0.1"\nport = "56417"\ndatabase = "shop"\nencryption = "off"\n'
                    f'sign_in = "vault"\nvault_path = "database/creds/shop-reader"\nvault_address = "{lab.link(lab.VAULT)}"\n'
                    f'vault_token_file = "{token}"\n')
        with open(f"{home}/config/schedules.toml", "w") as f:
            f.write('[[schedule]]\nid = "who"\nquery = "Who"\nconnection = "vaulted"\ncron = "0 9 * * *"\ntell = "always"\n'
                    'then = "keep"\nform = "csv"\n')
        with open(f"{home}/config/connections.toml") as f:
            before = f.read()
        printed = []

        def program(*arguments, say=None):
            done = subprocess.run([f"{lab.ROOT}/build/bloodql", *arguments], env=env, input=say, capture_output=True, text=True, timeout=60)
            printed.append(done.stdout + done.stderr)
            return done

        def last(text):
            return text.split()[-1] if text.split() else ""

        asked = [program("query", "Who") for _ in range(2)]
        users = [last(one.stdout) for one in asked]
        files.check("VAULT-28", "A query from a terminal signs in from Vault, and its user is gone afterwards",
                    all(one.returncode == 0 for one in asked) and users[0] != users[1] and all(gone(user) for user in users),
                    [(one.returncode, one.stdout, one.stderr) for one in asked])

        ran = program("run", "who")
        kept = f"{home}/config/runs/who.last"
        user = last(open(kept).read()) if os.path.exists(kept) else ""
        files.check("VAULT-28", "A schedule signs in from Vault, and its user is gone afterwards",
                    ran.returncode == 0 and gone(user), (ran.returncode, ran.stdout, ran.stderr, user))

        calls = [("initialize", {"protocolVersion": "2025-06-18", "clientInfo": {"name": "vault", "version": "1"}, "capabilities": {}}),
                 ("tools/call", {"name": "run_query", "arguments": {"connection": "vaulted", "sql": ASKED}})]
        said = program("mcp", say="".join(json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": params}) + "\n"
                                          for n, (method, params) in enumerate(calls, 1)))
        answered = [json.loads(line) for line in said.stdout.splitlines() if line.startswith("{")]
        text = answered[-1].get("result", {}).get("content", [{}])[0].get("text", "") if answered else ""
        names = [word.strip('"[]{},') for word in text.replace("\\n", " ").replace('["', " ").split()]
        user = next((word for word in names if word.startswith("v-")), "")
        files.check("VAULT-28", "An agent's session signs in from Vault, and its user is gone when the program ends",
                    said.returncode == 0 and gone(user), (said.returncode, text, said.stderr, user))

        with open(f"{home}/config/connections.toml") as f:
            after = f.read()
        hidden = lab.VAULT_TOKEN.encode()
        found = [path for path, what in [*vault_lease.inside(home), ("what was printed", "".join(printed).encode())] if hidden in what]
        files.check("VAULT-28", "The commands save no user and no token", after == before and "user =" not in after and not found, found)
    return 1 if files.failed else 0


if __name__ == "__main__":
    sys.exit(main())
