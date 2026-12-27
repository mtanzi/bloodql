#!/usr/bin/env python3
"""Checks the lab's Vault: it starts, each of its logins signs in to the database, and it can be broken and fixed.

Needs Docker. It starts Vault and its database if they are not up, and leaves them up.
"""
import os
import subprocess
import sys

import files
import lab

ROLE, STATIC, SECRET = "database/creds/shop-reader", "database/static-creds/shop-static", "secret/data/shop"


def command(*arguments):
    return subprocess.run([sys.executable, lab.__file__, *arguments], capture_output=True, text=True)


def read(path):
    status, said = lab.vault_request("GET", path)
    return said["data"] if status == 200 else {}


def signs_in(user, password):
    """What the user reads in the shop, or nothing if the database refuses. Asked by the container's own name,
    since the database lets in whoever comes from 127.0.0.1 without looking at the password."""
    full = lab.ours(lab.VAULT_DATABASE)
    got = lab.docker("exec", "-e", f"PGPASSWORD={password}", full, "psql", "-X", "-h", full, "-U", user, "-d", "shop",
                     "-qAtc", "select current_user, count(*) from orders", check=False)
    return got.stdout.strip() if got.returncode == 0 else ""


def reads_the_shop(login):
    return bool(login) and signs_in(login["username"], login["password"]) == f"{login['username']}|{lab.ORDERS}"


def listed():
    return next((line for line in command("status").stdout.splitlines() if line.startswith(f"{lab.VAULT} ")), "")


def starts():
    first, again = command("up", lab.VAULT), command("up", lab.VAULT)
    published = lab.docker("port", lab.ours(lab.VAULT), check=False).stdout.split()
    good = (first.returncode == 0 and again.returncode == 0 and listed().split() == [lab.VAULT, "up", lab.link(lab.VAULT)]
            and published[-1:] == [f"127.0.0.1:{lab.VAULT_PORT}"])
    files.check("VAULT-01", "Vault starts with the lab, on this computer only, and shows in its list", good,
                (first.stdout, first.stderr, again.stderr, listed(), published))


def logins():
    one, two = lab.vault_request("GET", ROLE)[1], lab.vault_request("GET", ROLE)[1]
    users = [got.get("data", {}).get("username") for got in (one, two)]
    static, secret = read(STATIC), read(SECRET).get("data", {})
    wrong = []
    if not (users[0] and users[1] and users[0] != users[1]):
        wrong.append(f"two reads gave {users}")
    elif not (reads_the_shop(one["data"]) and reads_the_shop(two["data"])):
        wrong.append("a new user could not read the shop")
    elif one["lease_duration"] != 60:
        wrong.append(f"the lease lasts {one['lease_duration']} seconds")
    elif signs_in(users[0], "not-the-password"):
        wrong.append("the database let in a wrong password, so signing in proves nothing")
    else:
        lab.vault_write("sys/leases/revoke", {"lease_id": one["lease_id"], "sync": True}, method="PUT")
        if signs_in(users[0], one["data"]["password"]):
            wrong.append("a user whose lease was revoked could still sign in")
    if static.get("username") != "vault_static" or not reads_the_shop(static):
        wrong.append("the static user could not read the shop")
    if secret.get("username") != "vault_kv" or not reads_the_shop(secret):
        wrong.append("the login in the secret could not read the shop")
    files.check("VAULT-02", "Each kind of secret gives a login that works", not wrong, wrong)


def refusals():
    answers = {path: lab.vault_request("GET", path) for path in
               ("database/creds/no-such-role", "database/static-creds/no-such-role", "secret/data/nothing", "nowhere/creds/shop-reader")}
    answers["a wrong token"] = lab.vault_request("GET", ROLE, token="not-the-token")
    wrong = {path: (status, said) for path, (status, said) in answers.items()
             if status not in (400, 403, 404) or "data" in said or "errors" not in said}
    # What Vault says about a role or an engine that is not there names it.
    for path, word in (("database/creds/no-such-role", "no-such-role"), ("nowhere/creds/shop-reader", "nowhere"), ("a wrong token", "permission denied")):
        if word not in " ".join(answers[path][1].get("errors", [])):
            wrong[path] = answers[path]
    files.check("VAULT-03", "A wrong path or token is refused, and gives no login", not wrong, wrong)


def breaks():
    wrong = {}
    for how in ("cut", "stop", "slow"):
        broken = command("break", lab.VAULT, how)
        if broken.returncode or (how != "slow" and listed().split() != [lab.VAULT, "down"]):
            wrong[how] = (broken.stderr, listed())
        fixed = command("fix", lab.VAULT)
        if fixed.returncode or not reads_the_shop(read(ROLE)) or not reads_the_shop(read(STATIC)):
            wrong[f"fix after {how}"] = fixed.stderr
    refused = command("break", lab.VAULT, "expire-cert")
    if not refused.returncode or "no certificate" not in refused.stderr:
        wrong["expire-cert"] = (refused.stdout, refused.stderr)
    files.check("VAULT-04", "A Vault that was cut off, stopped or slowed works again once fixed", not wrong, wrong)


def kv_secrets():
    wrong = {}
    for path, keys in (("kv1/shop", ("username", "password")), ("secret/data/shop-named", ("db_user", "db_pass")),
                       ("kv1/shop-named", ("db_user", "db_pass"))):
        said = read(path)
        said = said.get("data", {}) if path.startswith("secret/") else said
        if not all(key in said for key in keys) or not reads_the_shop({"username": said[keys[0]], "password": said[keys[1]]}):
            wrong[path] = sorted(said)
    files.check("VAULT-37", "The KV secrets of both versions and with other key names hold a login that works", not wrong, wrong)


def help_policy():
    """The policy that the help shows, with the lab's role in it, on a token that has nothing else but `default`."""
    with open(os.path.join(lab.ROOT, "docs", "help", "02-connect.md")) as f:
        blocks = f.read().split("The token needs a policy.")[-1].split("```")
    policy = blocks[1].replace('database/creds/shop"', 'database/creds/shop-reader"').replace('database/static-creds/shop"', 'database/static-creds/shop-static"') if len(blocks) > 2 else ""
    name, got = "bloodql-lab-help", {}
    if policy:
        lab.vault_write(f"sys/policies/acl/{name}", {"policy": policy}, method="PUT")
        token = lab.vault_write("auth/token/create", {"policies": [name], "ttl": "10m"})["auth"]["client_token"]
        try:
            login = lab.vault_request("GET", "database/creds/shop-reader", token=token)[1]
            for path in ("database/static-creds/shop-static", "secret/data/shop", "auth/token/lookup-self"):
                got[path] = lab.vault_request("GET", path, token=token)[0]
            lease = login.get("lease_id", "")
            got["renew"] = lab.vault_request("PUT", "sys/leases/renew", {"lease_id": lease, "increment": 60}, token=token)[0]
            got["revoke"] = lab.vault_request("PUT", "sys/leases/revoke", {"lease_id": lease, "sync": True}, token=token)[0]
        finally:
            lab.vault_request("POST", "auth/token/revoke", {"token": token})
            lab.vault_request("DELETE", f"sys/policies/acl/{name}")
    files.check("VAULT-81", "The sample policy of the help lets a token do what BloodQL needs",
                list(got.values()) == [200, 200, 200, 200, 204], got or "the help has no policy")


def main():
    starts()
    logins()
    kv_secrets()
    help_policy()
    refusals()
    breaks()
    return 1 if files.failed else 0


if __name__ == "__main__":
    sys.exit(main())
