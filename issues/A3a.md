---
id: A3a
status: closed
---

IPR init leaked bpools/kthread/FQs on failure — fixed (_b5a7bf8_ +
_78ac2af_): nested unwind cascade; deinit tears down FQs via ipr_fqs[].
