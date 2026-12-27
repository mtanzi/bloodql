# VAULT-93 The MCP server takes no namespace or CA file from the environment

**Steps.** Start `bloodql mcp` with `VAULT_NAMESPACE` and `VAULT_CACERT` set, and run a statement. Do the same with `query`.

**Expected.** `mcp` asks Vault without a namespace and trusts no CA from the environment. `query` uses both.

**Why it exists.** An agent program could choose whose certificate is trusted with the Vault token.

**Checked by.** `tools/vault_safety.py`
