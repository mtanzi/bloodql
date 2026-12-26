# VAULT-29 A shared connection has no settings of Vault

**Steps.** Share a Vault connection to a file, copy its link, and let an agent export it.

**Expected.** No address, path, namespace, token file or type of Vault is in the file or the link, and BloodQL says that the Vault settings stayed here.

**Why it exists.** Whoever opens a shared file must not send their Vault token where the sender says.

**Checked by.** `app/sharing.blood` and `tools/vault_secrets.py`
