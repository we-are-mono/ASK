---
id: A3e-r
status: closed
---

`dpa_add_eth_if` cascade leaked the netdev ref + stats slot, eth
removal leaked `last_stats`/`priv->ifinfo` — fixed (_dffbbd6_): guarded
`dev_put`, `err_stats` unwind, eth arm in `free_stats`. Closes A3; N8/N9 filed.
