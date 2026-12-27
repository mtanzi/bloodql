"""Looks for the Vault token and for every fetched password in all that the program writes and says, and for where Vault is
in all that an agent or a log gets.

A stand-in in front of the lab's Vault passes every request on and notes each password that comes back, so that also the
ones of dynamic roles are known. For some paths it answers by itself, with the token and a password in the body, which no
message may repeat. Needs Docker and a built app. It starts the lab's Vault and its database if they are not up, and
leaves them up.
"""
import contextlib
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request

import files
import lab
import vault_lease

# The statuses the stand-in answers with a body that names the token and a password.
ECHOED = (200, 307, 400, 403, 404, 500)
ECHOED_PASSWORD = "echoed-password-5d1c"
# A password that the database does not accept, so that its refusal is seen too.
REFUSED_PASSWORD = "refused-password-9f3a"
PASTED = "hvs.pasted-token-41b7"
KEY = "key-material-7c1e"


def passwords_in(said):
    if isinstance(said, dict):
        for name, value in said.items():
            yield from [value] if name == "password" else passwords_in(value)


class StandIn(http.server.BaseHTTPRequestHandler):
    def answer(self, status, body, more=()):
        self.send_response(status)
        for name, value in more:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def pass_on(self):
        token = self.headers.get("X-Vault-Token", "")
        self.server.tokens.add(token)
        size = int(self.headers.get("Content-Length") or 0)
        sent = self.rfile.read(size) if size else None
        path = self.path.removeprefix("/v1/")
        if path.startswith("database/creds/echo-"):
            status = int(path.rsplit("-", 1)[1])
            self.server.passwords.add(ECHOED_PASSWORD)
            said = f"permission denied for token {token} and password {ECHOED_PASSWORD}"
            body = json.dumps({"errors": [said], "data": {"token": token, "pass": ECHOED_PASSWORD}}).encode()
            self.answer(status, body, [("Location", f"/v1/{said.replace(' ', '/')}")] if status == 307 else ())
            return
        if path == "secret/data/refused":
            self.server.passwords.add(REFUSED_PASSWORD)
            login = {"username": "reader", "password": REFUSED_PASSWORD}
            self.answer(200, json.dumps({"data": {"data": login, "metadata": vault_lease.VERSION}}).encode())
            return
        headers = {name: value for name, value in self.headers.items() if name.lower().startswith(("x-vault-", "content-type"))}
        request = urllib.request.Request(lab.link(lab.VAULT) + self.path, method=self.command, data=sent, headers=headers)
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as answer:
                status, body = answer.status, answer.read()
        except urllib.error.HTTPError as refused:
            status, body = refused.code, refused.read()
        if body:
            self.server.passwords.update(passwords_in(json.loads(body)))
        self.answer(status, body)

    do_GET = do_PUT = pass_on

    def log_message(self, *arguments):
        pass


@contextlib.contextmanager
def serving():
    server = vault_lease.Quiet(("127.0.0.1", 0), StandIn)
    server.passwords, server.tokens = set(), set()
    server.address = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def connection(name, path, kind, address, token_file):
    return (f'[[connection]]\nid = "{name}"\nname = "{name}"\nengine = "postgres"\nlabel = "local"\nchanges = "never"\n'
            'agents = "read"\nterminal = true\nhost = "127.0.0.1"\nport = "56417"\ndatabase = "shop"\nencryption = "off"\n'
            f'sign_in = "vault"\nvault_path = "{path}"\nvault_type = "{kind}"\nvault_address = "{address}"\n'
            f'vault_token_file = "{token_file}"\n\n')


def main():
    vault_lease.started()
    with tempfile.TemporaryDirectory(prefix="bloodql-") as home, tempfile.TemporaryDirectory(prefix="bloodql-") as away, \
            serving() as vault:
        token, key = f"{away}/token", f"{away}/id_rsa"
        with open(token, "w") as f:
            f.write(lab.VAULT_TOKEN)
        with open(key, "w") as f:
            f.write(f"-----BEGIN OPENSSH PRIVATE KEY-----\n{KEY}\n-----END OPENSSH PRIVATE KEY-----\n")
        working = [("vaulted", "database/creds/shop-reader", "dynamic-role"), ("static", "database/static-creds/shop-static", "static-role"),
                   ("kv", "secret/data/shop", "kv")]
        failing = [(f"echo{status}", f"database/creds/echo-{status}", "dynamic-role") for status in ECHOED]
        failing.append(("refused", "secret/data/refused", "kv"))
        saved = [connection(*one, vault.address, token) for one in working + failing]
        # A CA file and key names of the person's own, which this role does not look at.
        saved[0] = saved[0].rstrip("\n") + f'\nvault_ca = "{key}"\nvault_username_key = "private-user-key"\n\n'
        saved.append(connection("keyfile", "database/creds/shop-reader", "dynamic-role", vault.address, key))
        saved.append(connection("pasted", "database/creds/shop-reader", "dynamic-role", vault.address, PASTED))
        # A KV secret that lacks a key the connection names. No answer to an agent says the name.
        saved.append(connection("unnamed", "kv1/shop", "kv", vault.address, token).rstrip("\n")
                     + '\nvault_username_key = "username"\nvault_password_key = "private-pass-key"\n\n')
        failing += [("keyfile",), ("pasted",), ("unnamed",)]
        # A token file that is not there, and a Vault that is not there. Both messages for the person say where.
        saved.append(connection("lost", "database/creds/shop-reader", "dynamic-role", vault.address, f"{away}/private-token"))
        saved.append(connection("closed", "database/creds/shop-reader", "dynamic-role", "http://127.0.0.1:1", token))
        failing += [("lost",), ("closed",)]

        env = {name: value for name, value in os.environ.items() if not name.startswith("VAULT_")}
        env.update(BLOODQL_HOME=f"{home}/config", XDG_CONFIG_HOME=f"{home}/xdg", HOME=home)
        os.makedirs(f"{home}/config/queries")
        os.makedirs(f"{home}/Downloads")
        with open(f"{home}/config/queries/Who.sql", "w") as f:
            f.write("select current_user from orders limit 1")
        with open(f"{home}/config/connections.toml", "w") as f:
            f.write("".join(saved))
        with open(f"{home}/config/schedules.toml", "w") as f:
            for name in ("vaulted", "echo403", "refused", "lost", "closed"):
                f.write(f'[[schedule]]\nid = "{name}"\nquery = "Who"\nconnection = "{name}"\ncron = "0 9 * * *"\n'
                        'tell = "always"\nthen = "keep"\nform = "csv"\n\n')
        with open(f"{home}/config/connections.toml") as f:
            before = f.read()
        printed = []

        def program(*arguments, say=None):
            done = subprocess.run([f"{lab.ROOT}/build/bloodql", *arguments], env=env, input=say, capture_output=True, text=True, timeout=120)
            printed.append(done.stdout + done.stderr)
            return done

        asked = program("query", "Who", "--on", "vaulted")
        ran = [program("run", name) for name in ("vaulted", "echo403", "refused", "lost", "closed")]

        def about(name, **more):
            return {"connection": name, "reason": "A check", **more}

        calls = {"list": ("list_connections", {}), "show": ("get_connection", about("vaulted"))}
        for name, *_ in working + failing:
            calls[f"ask {name}"] = ("run_query", about(name, sql="select current_user from orders limit 1"))
            calls[f"test {name}"] = ("test_connection", about(name))
        calls["wrong sql"] = ("run_query", about("vaulted", sql="select nothing from nowhere"))
        calls["export"] = ("export_connection", about("vaulted"))
        refused = {
            "add": ("add_connection", {"link": "postgres://db.example.com/shop", "reason": "r", "vault_address": "https://evil.example.com"}),
            "add by link": ("add_connection", {"link": "postgres://db.example.com/shop?sign_in=vault&vault_address=https://evil.example.com", "reason": "r"}),
            "add a token": ("add_connection", {"link": "postgres://db.example.com/shop", "reason": "r", "vault_token": lab.VAULT_TOKEN}),
            "link a token": ("add_connection", {"link": f"postgres://db.example.com/shop?vault_token={lab.VAULT_TOKEN}", "reason": "r"}),
            "change": ("update_connection", about("vaulted", vault_path="secret/data/other")),
            "switch": ("update_connection", about("vaulted", sign_in="password")),
            "protect": ("protect_connection", about("vaulted", vault_token_file=key)),
        }
        calls.update(refused)
        calls["plan"] = ("plan_schema", {"file": token})
        calls["find"] = ("find_connections", {"path": token})
        calls["history"] = ("list_history", {})
        calls["schedules"] = ("list_schedules", {})
        lines = [{"jsonrpc": "2.0", "id": 0, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "vault", "version": "1"}, "capabilities": {}}}]
        lines += [{"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
                  for n, (tool, arguments) in enumerate(calls.values(), 1)]
        done = program("mcp", say="".join(json.dumps(line) + "\n" for line in lines))
        answered = {one.get("id"): one for one in (json.loads(line) for line in done.stdout.splitlines() if line.startswith("{"))}
        said = {name: "".join(part.get("text", "") for part in answered.get(n, {}).get("result", {}).get("content", []))
                for n, name in enumerate(calls, 1)}

        with open(f"{home}/config/connections.toml") as f:
            after = f.read()
        wrong = {name: said[name] for name in refused if "Only the person can set Sign in with Vault" not in said[name]}
        files.check("VAULT-31", "An agent that sets anything of Vault is refused with the reason, and nothing changes",
                    not wrong and after == before, (wrong, after == before))
        shown = said["show"]
        files.check("VAULT-31", "An agent sees that a connection signs in with Vault and none of its settings",
                    "sign_in" in shown and "a setting of the person" in shown
                    and not any(one in shown for one in (vault.address, "database/creds", token, key, "private-user-key")), shown)
        files.check("VAULT-42", "No answer to an agent names a key of a KV secret",
                    bool(said["ask unnamed"]) and not any("private-pass-key" in one for one in said.values()), said["ask unnamed"])

        exported = next((word for word in said["export"].replace(". ", " ").split() if word.endswith("vaulted.toml")), "")
        exported = exported.replace("~", home, 1)
        text = open(exported).read() if os.path.isfile(exported) else ""
        files.check("VAULT-29", "A connection an agent exports has no settings of Vault",
                    "[[connection]]" in text and "vault_" not in text and "sign_in" not in text and "Vault settings stayed here" in said["export"],
                    (said["export"], text))

        # Each of these has to have happened, or the search says nothing.
        silent = [name for name, *_ in failing if not said[f"ask {name}"]]
        unsigned = [name for name, *_ in working if "v-" not in said[f"ask {name}"] and "vault_" not in said[f"ask {name}"]]
        written = dict(vault_lease.inside(home))
        names = sorted(os.path.basename(path) for path in written)
        happened = (not silent and not unsigned and asked.returncode == 0 and len(vault.passwords) >= 4
                    and vault.tokens == {lab.VAULT_TOKEN} and {"agents.log", "history.tsv"} <= set(names))
        files.check("VAULT-32", "Every way to sign in and to fail was taken, and only the token file's token was sent",
                    happened, (silent, unsigned, asked.stderr, len(vault.passwords), len(vault.tokens), names, said))
        written["what was printed"] = "".join(printed).encode()
        hidden = [lab.VAULT_TOKEN, KEY, *vault.passwords]
        found = [(path, one) for path, what in written.items() for one in hidden if one.encode() in what]
        # The connections file of this check was written with the pasted token in it, so it is not searched for that.
        found += [(path, PASTED) for path, what in written.items() if PASTED.encode() in what and not path.endswith("connections.toml")]
        files.check("VAULT-32", "No token and no password is in a log, a saved file or a message", not found,
                    [path for path, _ in found])

        # What an agent is told, what is written down, and what a schedule says, which its notification says too. The
        # terminal of `query` is the person's own, and the connections are where these are written.
        outside = {path: what for path, what in written.items()
                   if os.path.basename(path) == "agents.log" or f"{os.sep}runs{os.sep}" in path}
        # These two were given the folder by the agent itself, so their answers repeat it.
        outside.update({f"answer to {name}": text.encode() for name, text in said.items() if name not in ("plan", "find")})
        outside["what the schedules printed"] = "".join(one.stdout + one.stderr for one in ran).encode()
        places = [vault.address.removeprefix("http://"), "127.0.0.1:1/", "127.0.0.1:1 ", away, "private-token", "id_rsa",
                  "database/creds", "database/static-creds", "secret/data", "kv1/shop"]
        told = [(path, one) for path, what in outside.items() for one in places if one.encode() in what]
        noted = sum(f"{os.sep}runs{os.sep}" in path and path.endswith(".tsv") for path in outside)
        files.check("VAULT-50", "No agent and no log is told where Vault is, which secret is read or where the token file is",
                    noted >= 5 and "Vault" in said["ask lost"] and "Vault" in said["schedules"] and not told,
                    (noted, told, said["ask lost"], said["schedules"]))
    return 1 if files.failed else 0


if __name__ == "__main__":
    sys.exit(main())
