# VAULT-50 An agent and a log are not told where Vault is

**Steps.** Make Vault sign-ins fail in every way, for agents over MCP, for the assistant and for schedules.

**Expected.** Each gets one sentence for the kind of failure. No answer to an agent or the assistant, no line of `agents.log`, no note of a run and no notification has the address, the secret path, the path of the token file or a user from Vault. The window says it all to the person.

**Why it exists.** The messages of the Vault client named the host, the path and the token file, and they reached the provider of the model.

**Checked by.** `app/agents_more.blood`, `app/talking.blood` and `tools/vault_secrets.py`
