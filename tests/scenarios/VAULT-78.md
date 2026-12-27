# VAULT-78 A process that uses Vault writes no core dump

**Steps.** Start a command with core dumps allowed on a Vault connection with a tunnel command that notes the limit.

**Expected.** The limit is zero.

**Why it exists.** A core dump would hold the token and the logins.

**Checked by.** `tools/vault_safety.py`
