---
id: A3d
status: closed
---

abm_init leaked earlier subsystems on later init failure — goto
cascade runs each matching _fini/_exit in reverse order.
