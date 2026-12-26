# VAULT-28 The commands sign in from Vault

**Steps.** Run `bloodql query` twice, `bloodql run` of a schedule and a query over `bloodql mcp` with a Vault connection.

**Expected.** Each signs in as a user from Vault, the two queries as different ones, and each user is gone when the command ends. No user and no token is saved or printed.

**Why it exists.** Nobody is there to sign in for them, and they must not leave users behind.

**Checked by.** `tools/vault_commands.py`
