# VAULT-21 A login that is still held when the app ends is taken back

**Steps.** Hold a login in a process of its own and let it end.

**Expected.** The database user is gone once the process is.

**Why it exists.** Somebody who quits without disconnecting leaves no user behind.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
