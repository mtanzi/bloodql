# VAULT-95 An answer of Vault without an end is given up on

**Steps.** Answer a sign-in with header lines without end, once as fast as they go and once every half second.

**Expected.** The first fails at once. The second connection is closed within 35 seconds although the program stays.

**Why it exists.** The thread that asks kept reading, with the token in memory, for as long as Vault liked.

**Checked by.** `tools/vault_safety.py`
