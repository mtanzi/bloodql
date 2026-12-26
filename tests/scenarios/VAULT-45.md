# VAULT-45 The CA certificate of a connection is what Vault is checked against

**Steps.** Put HTTPS with a certificate made for the run in front of the lab's Vault. Connect without the field, with it, with it while `VAULT_CACERT` names another CA, and with a file that is not there, a folder and a file that is no certificate.

**Expected.** Without the field the certificate is not trusted. With it every step passes, also over a wrong `VAULT_CACERT`. A file that cannot be read is a certificate failure. No key or certificate of the run is kept.

**Why it exists.** A company with its own CA cannot set a variable for an app that is started from the dock.

**Checked by.** `app/vault_tests.blood`, `app/vault_env_tests.blood` through `tools/vault_client.py`, `app/vault_sign_in_tests.blood` through `tools/vault_sign_in.py`, and `app/reach.blood` for the hint
