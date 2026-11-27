---
id: A5c
status: closed
---

A shared lockdep class made FmPcdLockTryLockAll's inner locks look
recursive — patch 092 adds a SINGLE_DEPTH_NESTING try-lock variant.
