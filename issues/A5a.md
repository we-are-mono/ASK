---
id: A5a
status: closed
---

qbman dpa_alloc_new kmalloc'd GFP_KERNEL under spin_lock_irq —
patch 090 preallocates all list nodes before the lock, frees leftovers after.
