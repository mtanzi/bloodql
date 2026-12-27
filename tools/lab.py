"""The test databases. Everything here runs in containers this file starts and labels itself.

    bin/lab up [NAME ...]        start all test servers, or the named ones, with data in them
    bin/lab down [NAME ...]      stop and remove them
    bin/lab status               list them
    bin/lab link NAME            print the link to connect to one
    bin/lab psql NAME [ARG ...]  open the server's own psql, which our client is checked against
    bin/lab break NAME HOW       cut, slow, stop, or expire-cert
    bin/lab fix NAME             undo every break

The server called vault is a HashiCorp Vault in dev mode at http://127.0.0.1:56420, connected to pg17.
It keeps everything in memory and its token, VAULT_TOKEN below, is only good for this lab.

    database/creds/shop-reader        makes a new user that may read the shop, for 1 minute, renewable up to 5
    database/creds/shop-brief         the same for 6 seconds, renewable up to 16, to see a lease run out
    database/static-creds/shop-static the password of the user vault_static, which Vault chooses
    secret/data/shop                  a KV version 2 secret with the user vault_kv and its password
    kv1/shop                          the same as a KV version 1 secret
    secret/data/shop-named, kv1/shop-named
                                      the same under the keys db_user and db_pass

It can be broken with cut, slow or stop. It speaks plain HTTP, so it has no certificate to expire.
"""

import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERTIFICATES = os.path.join(ROOT, "build", "lab", "certificates")
# The image that has tc in it.
HELPER = "bloodql-lab-helper"
LABEL = "co.bloodql.lab"
PASSWORD = "lab-only"
ORDERS = 10_000

# Fixed versions, so a failure is never caused by a server that changed by itself.
SERVERS = {
    "pg14": (56414, "postgres:14-alpine@sha256:e7d9e6aac7fe3232f7661da103aebc0ce38b04105b46af5e9edd5ef6bc343f20"),
    "pg15": (56415, "postgres:15-alpine@sha256:9b8a3e9df409af98166c2faa940273f65a7a09fe4d5639c12027106aaaf3f8c1"),
    "pg16": (56416, "postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"),
    "pg17": (56417, "postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"),
    "pg18": (56418, "postgres:18-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5"),
    "pg19": (56419, "postgres:19-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8"),
    "my80": (56480, "mysql:8.0@sha256:7dcddc01f13bab2f15cde676d44d01f61fc9f99fe7785e86196dfc07d358ae2b"),
    "my84": (56484, "mysql:8.4@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea"),
    "my9": (56490, "mysql:9@sha256:5f4a2cb7e07ec00c119d129fea05b4f6013017ff1967eec9754c33dbb076be96"),
    "ch24": (56424, "clickhouse/clickhouse-server:24.8@sha256:1ffa82edee000a42c09313bd9f1293d94c570aee74babc1b3ca9983a35fa597b"),
    "ch26": (56426, "clickhouse/clickhouse-server@sha256:30aaf1793584875cc525690af0bb7c8efe96523fc1346e03a29fd9345e1a292d"),
}

# Not one of SERVERS, which are the databases. It comes with them and is connected to one of them.
VAULT = "vault"
VAULT_PORT = 56420
VAULT_DATABASE = "pg17"
VAULT_NETWORK = "bloodql-lab-vault"
VAULT_TOKEN = "bloodql-lab-only-token"
VAULT_IMAGE = "hashicorp/vault:2.2.3@sha256:df86384e9c87a4b5fdabfd7440a2f00ca5689cbc78742278d53900dec781bf0f"


class Refused(Exception):
    pass


def docker(*arguments, check=True, **options):
    done = subprocess.run(["docker", *arguments], capture_output=True, text=True, **options)
    if check and done.returncode:
        raise Refused(done.stderr.strip() or done.stdout.strip())
    return done


def container(name):
    if name not in SERVERS and name != VAULT:
        raise Refused(f"{name} is not a lab server. They are {', '.join([*SERVERS, VAULT])}.")
    return f"bloodql-lab-{name}"


def ours(name):
    """The container, but only if this lab made it. Nothing else is ever stopped, changed or removed."""
    full = container(name)
    label = docker("inspect", "-f", '{{index .Config.Labels "' + LABEL + '"}}', full, check=False)
    if label.returncode:
        return None
    if label.stdout.strip() != name:
        raise Refused(f"A container called {full} exists, but the lab did not start it, so it is left alone.")
    return full


def running(name):
    full = ours(name)
    return bool(full) and docker("inspect", "-f", "{{.State.Running}} {{.State.Paused}}", full).stdout.split() == ["true", "false"]


def is_mysql(name):
    return name.startswith("my")


def is_clickhouse(name):
    return name.startswith("ch")


def link(name, database="shop", user=None, password=PASSWORD):
    container(name)
    if name == VAULT:
        return f"http://127.0.0.1:{VAULT_PORT}"
    if is_mysql(name):
        return f"mysql://{user or 'root'}:{password}@127.0.0.1:{SERVERS[name][0]}/{database}"
    if is_clickhouse(name):
        return f"clickhouse://{user or 'default'}:{password}@127.0.0.1:{SERVERS[name][0]}/{database}"
    user = user or "postgres"
    return f"postgres://{user}:{password}@127.0.0.1:{SERVERS[name][0]}/{database}"


def psql(name, *arguments, database="shop", **options):
    full = ours(name)
    if not full:
        raise Refused(f"{name} is not running. Start it with bin/lab up {name}")
    interactive = ["-i"] if "input" in options else []
    return docker("exec", *interactive, "-e", "PGTZ=UTC", full, "psql", "-X", "-U", "postgres", "-d", database, *arguments, **options)


def mysql(name, *arguments, database="shop", **options):
    full = ours(name)
    if not full:
        raise Refused(f"{name} is not running. Start it with bin/lab up {name}")
    interactive = ["-i"] if "input" in options else []
    return docker("exec", *interactive, "-e", f"MYSQL_PWD={PASSWORD}", full, "mysql", "--default-character-set=utf8mb4", "-uroot", *([database] if database else []), *arguments, **options)


def clickhouse(name, *arguments, database="shop", **options):
    full = ours(name)
    if not full:
        raise Refused(f"{name} is not running. Start it with bin/lab up {name}")
    interactive = ["-i"] if "input" in options else []
    return docker("exec", *interactive, full, "clickhouse-client", "--password", PASSWORD, "--database", database, *arguments, **options)


def openssl(*arguments):
    subprocess.run(["openssl", *arguments], check=True, capture_output=True, cwd=CERTIFICATES)


def make_certificates():
    """A private authority, one good certificate, and one for each way a certificate can be wrong."""
    if os.path.exists(os.path.join(CERTIFICATES, "done")):
        return
    os.makedirs(CERTIFICATES, exist_ok=True)

    def authority(name):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650",
                "-subj", f"/CN=BloodQL lab {name}", "-keyout", f"{name}.key", "-out", f"{name}.crt",
                "-addext", "basicConstraints=critical,CA:TRUE")

    def certificate(name, signer, names, *dates):
        with open(os.path.join(CERTIFICATES, f"{name}.ext"), "w") as f:
            f.write(f"subjectAltName={names}\nbasicConstraints=CA:FALSE\n")
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
        openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{signer}.crt", "-CAkey", f"{signer}.key",
                "-CAcreateserial", "-extfile", f"{name}.ext", "-out", f"{name}.crt", *(dates or ("-days", "3650")))

    here = "DNS:localhost,IP:127.0.0.1"
    authority("ca")
    authority("unknown-ca")
    certificate("good", "ca", here)
    certificate("expired", "ca", here, "-not_before", "20240101000000Z", "-not_after", "20240201000000Z")
    certificate("wrong-name", "ca", "DNS:other.example.com")
    certificate("unknown", "unknown-ca", here)
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3650",
            "-subj", "/CN=localhost", "-addext", f"subjectAltName={here}", "-keyout", "self-signed.key", "-out", "self-signed.crt")
    open(os.path.join(CERTIFICATES, "done"), "w").close()


last_swap = 0


def use_certificate(name, which):
    """Gives a running server another certificate, without restarting it."""
    full = ours(name)
    if is_clickhouse(name):
        # It looks at the time of the file in whole seconds, so two swaps within one of them must not have the same.
        global last_swap
        last_swap = max(int(time.time()), last_swap + 1)
        for kind in ("crt", "key"):
            # The newest image has no shell inside. These keys are worth nothing, so everyone in there may read them.
            with tempfile.NamedTemporaryFile("w") as copy:
                with open(os.path.join(CERTIFICATES, f"{which}.{kind}")) as f:
                    copy.write(f.read())
                copy.flush()
                os.chmod(copy.name, 0o644)
                os.utime(copy.name, (last_swap, last_swap))
                docker("cp", copy.name, f"{full}:/etc/clickhouse-server/lab.{kind}")
        if running(name):
            clickhouse(name, "--query", "system reload config", database="default")
        return
    if is_mysql(name):
        for kind in ("crt", "key"):
            with open(os.path.join(CERTIFICATES, f"{which}.{kind}")) as f:
                docker("exec", "-i", "-u", "mysql", full, "sh", "-c", f"umask 077; cat > /var/lib/mysql/lab.{kind}", input=f.read())
        # Newer versions refuse a certificate whose authority they do not have.
        authority = {"unknown": "unknown-ca", "self-signed": "self-signed"}.get(which, "ca")
        with open(os.path.join(CERTIFICATES, f"{authority}.crt")) as f:
            docker("exec", "-i", "-u", "mysql", full, "sh", "-c", "cat > /var/lib/mysql/lab-ca.crt", input=f.read())
        mysql(name, "-e", "set persist ssl_ca = '/var/lib/mysql/lab-ca.crt'; set persist ssl_cert = '/var/lib/mysql/lab.crt'; set persist ssl_key = '/var/lib/mysql/lab.key'; alter instance reload tls")
        return
    for kind in ("crt", "key"):
        with open(os.path.join(CERTIFICATES, f"{which}.{kind}")) as f:
            place = f"/var/lib/postgresql/lab.{kind}"
            docker("exec", "-i", "-u", "postgres", full, "sh", "-c", f"umask 077; cat > {place}", input=f.read())
    for setting in ("ssl_cert_file = '/var/lib/postgresql/lab.crt'", "ssl_key_file = '/var/lib/postgresql/lab.key'", "ssl = on"):
        docker("exec", full, "psql", "-X", "-U", "postgres", "-qc", f"alter system set {setting}")
    docker("exec", full, "psql", "-X", "-U", "postgres", "-qAtc", "select pg_reload_conf()")


def wait_until_ready(name):
    full = ours(name)
    # The image starts a private server first to set itself up. Only the real one listens on TCP.
    if is_clickhouse(name):
        for _ in range(600):
            # The private server the image sets itself up with does not listen where the health page is asked for.
            if docker("exec", full, "clickhouse-client", "--host", "127.0.0.1", "--password", PASSWORD, "--query", "select 1", check=False).returncode == 0:
                return
            time.sleep(0.1)
        raise Refused(f"{name} did not start. See docker logs {full}")
    if is_mysql(name):
        for _ in range(900):
            if docker("exec", "-e", f"MYSQL_PWD={PASSWORD}", full, "mysql", "-h127.0.0.1", "-uroot", "-e", "select 1", check=False).returncode == 0:
                return
            time.sleep(0.1)
        raise Refused(f"{name} did not start. See docker logs {full}")
    for _ in range(300):
        if docker("exec", full, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres", check=False).returncode == 0:
            return
        time.sleep(0.1)
    raise Refused(f"{name} did not start. See docker logs {full}")


def vault_request(method, path, body=None, token=VAULT_TOKEN):
    """One request to the lab's Vault. Returns the status and what it said."""
    request = urllib.request.Request(f"{link(VAULT)}/v1/{path}", method=method, headers={"X-Vault-Token": token},
                                     data=None if body is None else json.dumps(body).encode())
    # Never through a proxy of the computer's own.
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as answer:
            status, said = answer.status, answer.read()
    except urllib.error.HTTPError as answer:
        status, said = answer.code, answer.read()
    return status, json.loads(said) if said.strip() else {}


def vault_write(path, body=None, method="POST"):
    status, said = vault_request(method, path, body)
    if status >= 300:
        raise Refused(f"Vault refused {path}. {'; '.join(said.get('errors', []))}")
    return said


def wait_for_vault():
    for _ in range(300):
        try:
            if vault_request("GET", "sys/health")[0] == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise Refused(f"{VAULT} did not start. See docker logs {container(VAULT)}")


def vault_network():
    """The network on which Vault finds its database, but only if this lab made it."""
    found = docker("network", "inspect", "-f", '{{index .Labels "' + LABEL + '"}}', VAULT_NETWORK, check=False)
    if found.returncode:
        return None
    if found.stdout.strip() != VAULT:
        raise Refused(f"A network called {VAULT_NETWORK} exists, but the lab did not make it, so it is left alone.")
    return VAULT_NETWORK


def on_vault_network(full):
    return VAULT_NETWORK in docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", full).stdout


def configure_vault():
    """Everything Vault holds is in memory, so this is done after every start. Running it twice changes nothing
    but the password of the static user."""
    database = ours(VAULT_DATABASE)
    if not on_vault_network(database):
        docker("network", "connect", VAULT_NETWORK, database)
    with open(os.path.join(ROOT, "lab", "vault.sql")) as f:
        psql(VAULT_DATABASE, "-q", "-f", "-", input=f.read())
    if "database/" not in vault_write("sys/mounts", method="GET")["data"]:
        vault_write("sys/mounts/database", {"type": "database"})
    vault_write("database/config/shop", {
        "plugin_name": "postgresql-database-plugin", "allowed_roles": "shop-reader,shop-brief,shop-maker,shop-static",
        "connection_url": f"postgresql://{{{{username}}}}:{{{{password}}}}@{database}:5432/shop?sslmode=disable",
        "username": "vault_admin", "password": PASSWORD})
    vault_write("database/roles/shop-reader", {
        "db_name": "shop", "default_ttl": "1m", "max_ttl": "5m",
        "creation_statements": ["create role \"{{name}}\" login password '{{password}}' valid until '{{expiration}}' in role shop_reading"],
        "revocation_statements": ["drop role if exists \"{{name}}\""]})
    # The same user for a few seconds only, so that a test can see a lease renewed and run out.
    vault_write("database/roles/shop-brief", {
        "db_name": "shop", "default_ttl": "6s", "max_ttl": "16s",
        "creation_statements": ["create role \"{{name}}\" login password '{{password}}' valid until '{{expiration}}' in role shop_reading"],
        "revocation_statements": ["drop role if exists \"{{name}}\""]})
    # One that may make databases, for a restore. Vault takes over what a user owns before it drops them.
    vault_write("database/roles/shop-maker", {
        "db_name": "shop", "default_ttl": "1m", "max_ttl": "10m",
        "creation_statements": ["create role \"{{name}}\" login createdb password '{{password}}' valid until '{{expiration}}' in role shop_reading",
                                "grant \"{{name}}\" to vault_admin with inherit true, set true"],
        "revocation_statements": ["reassign owned by \"{{name}}\" to vault_admin", "drop owned by \"{{name}}\"", "drop role if exists \"{{name}}\""]})
    # Made anew, so that Vault's password is the one in the database even after the database was made again.
    vault_write("database/static-roles/shop-static", method="DELETE")
    vault_write("database/static-roles/shop-static", {"db_name": "shop", "username": "vault_static", "rotation_period": "24h"})
    # The dev server comes with version 2 at `secret/`. Version 1 has to be mounted.
    if "kv1/" not in vault_write("sys/mounts", method="GET")["data"]:
        vault_write("sys/mounts/kv1", {"type": "kv", "options": {"version": "1"}})
    usual, named = {"username": "vault_kv", "password": "lab-only-kv"}, {"db_user": "vault_kv", "db_pass": "lab-only-kv"}
    vault_write("secret/data/shop", {"data": usual})
    vault_write("secret/data/shop-named", {"data": named})
    vault_write("kv1/shop", usual)
    vault_write("kv1/shop-named", named)


def up_vault():
    up(VAULT_DATABASE)
    was = running(VAULT)
    full = ours(VAULT)
    if full and not was:
        fix(VAULT)
        return f"{VAULT} is up again"
    if not full:
        if not vault_network():
            docker("network", "create", "--label", f"{LABEL}={VAULT}", VAULT_NETWORK)
        docker("run", "-d", "--name", container(VAULT), "--label", f"{LABEL}={VAULT}", "--network", VAULT_NETWORK,
               "-p", f"127.0.0.1:{VAULT_PORT}:8200", "--cap-add", "IPC_LOCK", "-e", f"VAULT_DEV_ROOT_TOKEN_ID={VAULT_TOKEN}", VAULT_IMAGE)
    wait_for_vault()
    configure_vault()
    return f"{VAULT} is already up" if was else f"{VAULT} is up at {link(VAULT)}"


def add_objects(name):
    """A second database with one of every kind of thing in it. Made once, then only read."""
    if is_clickhouse(name):
        if clickhouse(name, "--query", "exists database objects", database="default").stdout.strip() != "1":
            with open(os.path.join(ROOT, "lab", "objects.clickhouse.sql")) as f:
                clickhouse(name, "--multiquery", "--allow_experimental_projection_optimization", "1", database="default", input=f.read())
        return
    if is_mysql(name):
        if not mysql(name, "-Ne", "show databases like 'objects'").stdout.strip():
            with open(os.path.join(ROOT, "lab", "objects.mysql.sql")) as f:
                mysql(name, database=None, input=f.read())
        return
    if psql(name, "-qAtc", "select 1 from pg_database where datname = 'objects'").stdout.strip():
        return
    psql(name, "-qc", "create database objects")
    with open(os.path.join(ROOT, "lab", "objects.sql")) as f:
        psql(name, "-q", "-f", "-", database="objects", input=f.read())


def up(name):
    if name == VAULT:
        return up_vault()
    if running(name):
        add_objects(name)
        return f"{name} is already up"
    full = ours(name)
    if full:
        fix(name)
        return f"{name} is up again"
    port, image = SERVERS[name]
    if is_clickhouse(name):
        docker("create", "--name", container(name), "--label", f"{LABEL}={name}", "-p", f"127.0.0.1:{port}:8123", "-p", f"127.0.0.1:{port + 20}:8443",
               "--ulimit", "nofile=262144:262144", "-e", f"CLICKHOUSE_PASSWORD={PASSWORD}", "-e", "CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1", image)
        docker("cp", os.path.join(ROOT, "lab", "clickhouse.xml"), f"{container(name)}:/etc/clickhouse-server/config.d/lab.xml")
        docker("cp", os.path.join(ROOT, "lab", "clickhouse-users.xml"), f"{container(name)}:/etc/clickhouse-server/users.d/lab.xml")
        use_certificate(name, "good")
        docker("start", container(name))
        wait_until_ready(name)
        clickhouse(name, "--query", "create database shop", database="default")
        with open(os.path.join(ROOT, "lab", "shop.clickhouse.sql")) as f:
            clickhouse(name, "--multiquery", input=f.read().replace("{orders}", str(ORDERS)))
        add_objects(name)
        return f"{name} is up at {link(name)}"
    if is_mysql(name):
        old = ["--mysql-native-password=ON"] if name == "my84" else []
        docker("run", "-d", "--name", container(name), "--label", f"{LABEL}={name}", "-p", f"127.0.0.1:{port}:3306",
               "-e", f"MYSQL_ROOT_PASSWORD={PASSWORD}", "-e", "MYSQL_DATABASE=shop", image,
               "--innodb-flush-log-at-trx-commit=0", "--skip-log-bin", *old)
        wait_until_ready(name)
        use_certificate(name, "good")
        with open(os.path.join(ROOT, "lab", "shop.mysql.sql")) as f:
            mysql(name, input=f"set @orders = {ORDERS};\n" + f.read())
        if name != "my9":
            mysql(name, "-e", "create user old_way identified with mysql_native_password by 'lab-old'; grant select on shop.* to old_way")
        add_objects(name)
        return f"{name} is up at {link(name)}"
    docker("run", "-d", "--name", container(name), "--label", f"{LABEL}={name}", "-p", f"127.0.0.1:{port}:5432",
           "-e", f"POSTGRES_PASSWORD={PASSWORD}", "-e", "POSTGRES_DB=shop", image,
           "-c", "fsync=off", "-c", "shared_preload_libraries=pg_stat_statements")
    wait_until_ready(name)
    use_certificate(name, "good")
    with open(os.path.join(ROOT, "lab", "shop.sql")) as f:
        psql(name, "-q", "-v", f"orders={ORDERS}", "-f", "-", input=f.read())
    add_objects(name)
    return f"{name} is up at {link(name)}"


def down(name):
    full = ours(name)
    if name == VAULT:
        if full:
            docker("rm", "-f", "-v", full)
        if vault_network():
            database = ours(VAULT_DATABASE)
            if database and on_vault_network(database):
                docker("network", "disconnect", VAULT_NETWORK, database)
            docker("network", "rm", VAULT_NETWORK)
        return f"{name} is gone" if full else f"{name} was not running"
    if not full:
        return f"{name} was not running"
    docker("rm", "-f", "-v", full)
    return f"{name} is gone"


def network(name, *arguments, check=True):
    """Runs tc inside the server's own network, so nothing outside this one container slows down."""
    # Made once and with a good line, because over the slow one it would take minutes to get tc.
    if docker("image", "inspect", HELPER, check=False).returncode:
        docker("build", "-q", "-t", HELPER, "--label", f"{LABEL}=helper", "-", input=f"FROM {SERVERS['pg18'][1]}\nRUN apk add -q --no-cache iproute2-tc\n")
    return docker("run", "--rm", "--label", f"{LABEL}=helper", "--network", f"container:{ours(name)}", "--cap-add", "NET_ADMIN",
                  "--entrypoint", "tc", HELPER, *[word for part in arguments for word in part.split()], check=check)


def break_it(name, how):
    full = ours(name)
    if not full:
        raise Refused(f"{name} is not running. Start it with bin/lab up {name}")
    if how == "cut":
        docker("pause", full)
        return f"{name} no longer answers, though its connections still look open"
    if how == "slow":
        network(name, "qdisc replace dev eth0 root netem delay 2000ms loss 5%")
        return f"{name} answers two seconds late and loses 5% of its packets"
    if how == "stop":
        docker("stop", "-t", "0", full)
        return f"{name} is stopped"
    if how == "expire-cert" and name == VAULT:
        raise Refused(f"{VAULT} has no certificate. It can be broken with cut, slow or stop.")
    if how == "expire-cert":
        use_certificate(name, "expired")
        return f"{name} now has an expired certificate"
    raise Refused("It can be broken with cut, slow, stop or expire-cert.")


def fix(name):
    full = ours(name)
    if not full:
        raise Refused(f"{name} is not running. Start it with bin/lab up {name}")
    docker("unpause", full, check=False)
    # Vault's database has to be there before it can be connected to again.
    if name == VAULT:
        up(VAULT_DATABASE)
    docker("start", full)
    if name == VAULT:
        wait_for_vault()
    else:
        wait_until_ready(name)
    if "netem" in network(name, "qdisc show dev eth0").stdout:
        network(name, "qdisc del dev eth0 root")
    if name == VAULT:
        configure_vault()
    else:
        use_certificate(name, "good")
    return f"{name} is fixed"


def every(action, names):
    """Runs `action` for several servers at once and prints each result."""
    with concurrent.futures.ThreadPoolExecutor() as pool:
        for line in pool.map(action, names):
            print(line, flush=True)


def databases_first(action, names):
    """Vault is connected to a database, so it is left until the databases are done."""
    every(action, [name for name in names if name != VAULT])
    every(action, [name for name in names if name == VAULT])


def main(arguments):
    command, rest = (arguments[0], arguments[1:]) if arguments else ("help", [])
    if command == "up":
        [container(name) for name in rest]
        make_certificates()
        databases_first(up, rest or [*SERVERS, VAULT])
    elif command == "down":
        [container(name) for name in rest]
        databases_first(down, rest or [*SERVERS, VAULT])
    elif command == "status":
        for name in [*SERVERS, VAULT]:
            print(f"{name}  {'up  ' + link(name) if running(name) else 'down'}")
    elif command == "link" and len(rest) == 1:
        print(link(*rest))
    elif command == "psql" and rest:
        done = psql(*rest)
        sys.stdout.write(done.stdout)
        sys.stderr.write(done.stderr)
    elif command == "break" and len(rest) == 2:
        print(break_it(*rest))
    elif command == "fix" and len(rest) == 1:
        print(fix(*rest))
    else:
        print(__doc__.strip())
        return 0 if command == "help" else 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Refused as why:
        print(why, file=sys.stderr)
        sys.exit(1)
