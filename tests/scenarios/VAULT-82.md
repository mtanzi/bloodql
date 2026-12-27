# VAULT-82 Every setting of Vault is saved, hidden and taken out together

**Steps.** Give a connection a value for every setting of Vault. Save and load it, ask for it the way an agent does, and take its Vault settings out.

**Expected.** Loading gives the same settings. An agent sees that it signs in with Vault and none of what is written there. Taking them out leaves none.

**Why it exists.** Each setting was listed by hand in about ten places, and a forgotten one leaked to agents or to a shared file without anybody noticing.

**Checked by.** `app/connection.blood`
