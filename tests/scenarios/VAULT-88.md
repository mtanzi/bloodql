# VAULT-88 A renewal that cannot be asked leaves the held login in use

**Steps.** Let renewing fail because Vault cannot be asked, then let the lease run out. Then let Vault refuse a renewal.

**Expected.** The held login is used while it lasts and a new one is read after that. A refusal is said once and a new login is read.

**Why it exists.** A Vault that was away for a moment was waited for twice, once to renew and once to read.

**Checked by.** `tools/vault_held.py`, which needs no lab
