# VAULT-77 An agent over HTTP is given time to end its lease

**Steps.** Let an agent of `mcp --http` leave while Vault takes 3 seconds to end its lease.

**Expected.** The process of the agent still waits for the answer.

**Why it exists.** It was ended after 2 seconds, while ending leases may take 4.

**Checked by.** `tools/vault_safety.py`
