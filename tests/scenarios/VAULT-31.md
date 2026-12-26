# VAULT-31 An agent cannot set or read the settings of Vault

**Steps.** Over MCP, add, change and protect connections with a Vault setting, a Vault token or a link that names one. Look at a Vault connection.

**Expected.** Each is refused with the reason and nothing changes. The connection says that it signs in with Vault, and its settings read a setting of the person.

**Why it exists.** An agent that could name the address of Vault could have the token of the person sent to it.

**Checked by.** `app/agents_more.blood` and `tools/vault_secrets.py`
