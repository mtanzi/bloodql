# VAULT-85 One failure of Vault is told to all who waited for it

**Steps.** With nothing held, open six tabs of one connection at once against a stand-in that never answers.

**Expected.** All six fail after one wait, with the same name of the failure.

**Why it exists.** The sixth tab waited six times as long as the first.

**Checked by.** `tools/vault_held.py`, which needs no lab
