# VAULT-25 A failure of Vault has its name, and nothing asks for a password

**Steps.** Open Vault connections with a server that is not there, without a token file, with a token that is refused and with a path that has nothing. Let a database refuse a login.

**Expected.** Each failure has its name and a short message without the token. No password prompt appears for a Vault connection.

**Why it exists.** There is nothing a person could type, and the reason has to say what to fix.

**Checked by.** `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`
