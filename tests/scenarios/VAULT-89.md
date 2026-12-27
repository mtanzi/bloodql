# VAULT-89 A token file that hangs holds up nobody

**Steps.** Make looking at the token file take seconds while a login is held, and ask the holder what there is to say.

**Expected.** The answer comes at once.

**Why it exists.** The window could freeze with a home folder on a network drive that hangs.

**Checked by.** `tools/vault_held.py`, which needs no lab
