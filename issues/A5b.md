---
id: A5b
status: closed
---

dpa_get_channel held a spinlock over qman_alloc_pool (sleeps) —
patch 091 swaps it for a mutex; the only caller is probe-time process context.
