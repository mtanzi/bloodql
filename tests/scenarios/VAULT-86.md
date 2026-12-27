# VAULT-86 A lease is ended once, after its last share

**Steps.** Open two tabs of one connection and one of another. Close them one by one, disconnect one connection while a tab of it is open, and quit.

**Expected.** A lease stays while a tab has a share, is ended once after the last one, and none is ended twice.

**Why it exists.** Nothing without the lab tried who ends a lease, so a change could break it unnoticed.

**Checked by.** `tools/vault_held.py`, which needs no lab
