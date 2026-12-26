# VAULT-10 The variables of Vault are followed and certificates are checked

**Steps.** Set `VAULT_ADDR`, `VAULT_CACERT` and `VAULT_NAMESPACE` for a stand-in over HTTPS and ask with all three left empty. Ask stand-ins whose certificate is from an unknown issuer or for another name.

**Expected.** The first gives its login, with the namespace sent. The others are `vault-certificate`.

**Why it exists.** A token sent to whoever answers is a token given away.

**Checked by.** `app/vault_env_tests.blood` through `tools/vault_client.py`
