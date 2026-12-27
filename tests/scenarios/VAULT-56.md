# VAULT-56 A login that is too slow is ended, or said to remain

**Steps.** Ask a stand-in that sends a dynamic login too slowly for the 20 seconds, and one that never answers.

**Expected.** The slow login is revoked before the program is over. For the silent one the message says that a database user may remain until its time runs out.

**Why it exists.** The database user of a login that the app had given up on stayed until it ran out, without a word.

**Checked by.** `tools/vault_safety.py`
