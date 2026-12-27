# VAULT-16 A fresh login is reused, and static and KV logins are never held

**Steps.** With the lab up, ask twice for one connection and once for another. Ask twice for a static role and a KV secret at a stand-in that writes down every request. Disconnect.

**Expected.** The same user and lease both times, and another user for the other connection. Static and KV answers have no lease, so they are read every time and the stand-in is never asked to renew or end one. The dynamic users are gone afterwards.

**Why it exists.** Every read of a dynamic role makes another database user.

**Checked by.** `app/vault_lease_tests.blood` through `tools/vault_lease.py`
