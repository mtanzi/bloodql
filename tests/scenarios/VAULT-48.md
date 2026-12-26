# VAULT-48 A refused login from Vault is said as that

**Steps.** Sign in with Vault where the database refuses the login, with a wrong password, a user that is not there and a missing grant to connect, on PostgreSQL, MySQL and ClickHouse. Click Test connection for each, and for a connection with a wrong typed password and one from a command.

**Expected.** With Vault the message says that the database refused the login Vault gave, and to check that the database connection of the Vault role points at this server and that its creation statements grant login and connect. No password is in it. With a typed password or a command the hint is still to check the user and the password.

**Why it exists.** Nobody typed a login that came from Vault, so asking to check the user and the password sends a person to the wrong place.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`, and `app/reach.blood` for the hint
