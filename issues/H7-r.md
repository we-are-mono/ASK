---
id: H7-r
status: closed
---

`rtnl_lock()` under `spin_lock_bh(&abm_lock)` on the abm drain —
fixed: `bridge_list_rtevent` spliced to a local list under the lock, notify
after unlock (`test_abm_port_flap.py`).
