# VAULT-20 A lease that cannot be ended holds nothing up

**Steps.** Disconnect from a stand-in that refuses to end the lease, and from one that never answers. Quit.

**Expected.** Disconnecting takes no time. A few words say what happened, without a token, password or lease id. Quitting waits for at most a few seconds.

**Why it exists.** A Vault that is down must not keep the app from closing.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
