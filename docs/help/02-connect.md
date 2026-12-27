# Connect to a database

Choose Add a database from the list at the top of the sidebar. Paste an address such as `postgres://ana@db.example.com/shop`, or fill in the fields. Test tries it and says which step failed and what to do about it.

## Bring your connections along

Search for Import from another app. BloodQL reads the connections of DBeaver, DataGrip, DBX, pgAdmin and TablePlus, with their folders and tunnels.

## Servers that are out of reach

The Network page of a connection goes through SSH, with one or more servers on the way, a SOCKS or HTTP proxy, or a command of your own that makes the tunnel. Write several jump servers with commas between them, first the one you reach first. Your OpenSSH settings and keys work as they are, and an SSH agent that listens somewhere else, such as the one of 1Password, only needs the path of its socket. With a jump server on the way, BloodQL asks for the SSH password every time and keeps none. A SQLite file on another computer opens over SSH too, and all it needs there is Python 3.

## Passwords

They stay in the keyring of your computer and are never written to a file. If there is no keyring, BloodQL asks when it connects. On Linux it reaches the keyring through `secret-tool`, which Ubuntu and Debian leave out, and `sudo apt install libsecret-tools` brings it. A password can also come from a command, which fits 1Password, Bitwarden and AWS. Vault has a way of its own, below.

## Sign in with Vault

BloodQL can ask HashiCorp Vault for the login each time it connects, so there is no password to keep. Run `vault login` in a terminal first. Then choose Vault under Sign in with, and give the secret path and its type.

- **Dynamic role** makes a user that lasts a while, from a path such as `database/creds/shop`
- **Static role** gives the current password of one fixed user, from a path such as `database/static-creds/shop`
- **KV** reads a user and a password that are stored there, from `secret/data/shop` with version 2 of KV, or from `kv/shop` with version 1

With version 2 the path has `data` after the name of the mount, which `vault kv get` leaves out. A KV secret holds the login as `username` and `password`, unless you name other keys. The address, namespace, CA file and token file are the ones the Vault CLI uses, unless you fill them in. An agent only uses an address that is written in the connection.

The token needs a policy. This one covers all three types, so keep the lines you need.

```
path "database/creds/shop" {
  capabilities = ["read"]
}
path "database/static-creds/shop" {
  capabilities = ["read"]
}
path "secret/data/shop" {
  capabilities = ["read"]
}
path "sys/leases/renew" {
  capabilities = ["update"]
}
path "sys/leases/revoke" {
  capabilities = ["update"]
}
```

The last two let BloodQL keep the user of a dynamic role while you work, and remove it afterwards. The `default` policy of Vault lets a token look itself up, which is how BloodQL warns you before the token ends.

BloodQL does not support these settings of the Vault CLI.

- `VAULT_CAPATH`, so give one CA file instead
- Client certificates, so a Vault that asks for one cannot be used
- `VAULT_TLS_SERVER_NAME`
- `VAULT_SKIP_VERIFY`, since the certificate is always checked
- A proxy
- A Vault Agent that listens on a socket (`unix://`)

## Certificates

The Certificates page says how strict to be. The strictest choice checks who the server is, and a connection that is refused says why.

## For every session

A connection can run SQL right after connecting, such as `set search_path = sales`. It can stop reading after a time you choose, disconnect when nobody uses it, and get by with a single session where a server allows no more.

## Keep them apart

A name, a label, a colour, a folder and even a theme of its own make it plain which database is open. Copy link in its menu gives you the address without the password, and Export the connections writes all of them to a file, also without passwords.
