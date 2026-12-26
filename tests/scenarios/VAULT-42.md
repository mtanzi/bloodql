# VAULT-42 The CA certificate and the key names are Vault settings

**Steps.** Share a connection that has them as a file and as a link, open a file from somebody else that has them, let an agent set, read and use them, and write a token where one of them goes.

**Expected.** They are not in a shared file or link and are not taken from one. An agent is refused when it sets them, is told none of them when it reads the connection or when a key is missing, and a token written there is not saved.

**Why it exists.** They belong to the person, like the other settings of Vault (C33).

**Checked by.** `app/sharing.blood`, `app/agents_more.blood`, `app/form.blood` and `tools/vault_secrets.py`
