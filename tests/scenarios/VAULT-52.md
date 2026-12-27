# VAULT-52 The MCP server takes no address of Vault from the environment

**Steps.** Give `bloodql mcp` a Vault connection without an address, with `VAULT_ADDR` and `VAULT_AGENT_ADDR` set to a listener. Then run `bloodql query` with the same connection and `VAULT_ADDR`.

**Expected.** The agent is told that the address has to be written in the connection, and the listener gets nothing. The command still asks the address of the environment.

**Why it exists.** The environment of `bloodql mcp` is set by the agent program, which could have the token of the person sent anywhere.

**Checked by.** `tools/vault_safety.py`
