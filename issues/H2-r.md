---
id: H2-r
status: closed
---

SA query snapshots memcpy'd full cipher/auth keys and were
plain-`kfree`d — fixed (_5376281_): frees switched to `kfree_sensitive`,
fill slice zeroed. Closes H2 fully.
