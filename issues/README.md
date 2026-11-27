# Issues

ASK's issue log, one file per issue: `issues/A327.md` holds A327. Until 2026-11 it was the
single `ISSUES.md`, where every fix branch edited the top of one list, so branches
conflicted, and two could take the same number unseen (A9, A69, A70 and A141 each named two
entries at some point). A file per issue merges cleanly, and two branches that take the same
number now collide as an add/add conflict instead of shipping a duplicate.

## An issue file

A front matter header, a blank line, then the body:

```
---
id: A<n>
status: open
title: what is wrong, in one line.
---

**Where:** the code path and files.

**Why it matters:** what breaks, for whom, how likely.

**Next:** the fix direction, and what to measure first.
```

- `id` is the file's name. `A<n>` numbers every issue, a series the first security
  review's architectural themes began; that review's other series (C, H, M and L by
  severity, critical to low; G gating; X corrections; N, found after it; and one Bonus)
  are all closed. A part takes a letter (A1a, C9b), a residue `-r` (H2-r).
- `status`: `open`; `closed` (fixed, or settled with nothing to change); `wontfix` (not a
  bug, or decided against).
- `title`: one line, what is or was wrong. Every open entry and every entry from A364 on has
  one; older closed entries carry their summary in the body's first line.
- `label`, older entries only: the label the single file gave an entry where it was not
  just its id. A280 / A287 and A50/A51 are two numbers filed as one entry (`show A287`
  finds A280.md); H7 (partial) or A363 (wontfix, upstream) carry an annotation. Three
  numbers were used twice: A69 and A70 (filed twice on 2026-08-18) and A9 (whose decap half
  was split off the TX-encap issue); each later entry is filed as `A69-2`, `A70-2`, `A9-2`,
  its label keeping the number as written.
- A value YAML would not read back as plain text (a leading backtick, a `: ` inside) is
  double-quoted, with JSON's escapes. `tools/issues.py check` says when one needs it.

The body:

- **Open:** the full actionable body, **Where:** / **Why it matters:** / **Next:** (or a fix
  direction), as long as it needs to be.
- **Closed and wontfix:** at most two lines under the title, the verdict and the commit ref
  `(_:/^<subject prefix>/_)`: the start of the subject of the commit that closed it, as
  `git rev-parse ':/^…'` finds it. Mechanism, proof and validation detail live in that
  commit's message; if a close seems to need a third line, that goes there. The entries
  `LONG_CLOSED` in `tools/issues.py` names were closed with longer bodies before the split.

## Working with it

- **File an issue:** `tools/issues.py next` gives its number; write `issues/A<n>.md` with
  `status: open`. A number is never reused, a wontfix one's included.
- **Close it in the fix's own commit:** `status: closed` (or `wontfix`) and the body cut to
  the verdict and the ref, which names that commit's subject.
- `tools/issues.py list` lists the open issues (`--closed`, `--all`: one line each, id,
  status, title), `show A327` prints one, `next` gives the next number, and `check`
  validates the log. The host suite runs the same checks (`tools/host_tests/issues_index.py`).
- `check` proves: every file parses and its `id` is its name; the status is one of the three;
  titles where they are required; the closed cap; every ref names a commit in HEAD's history
  (a file changed in the working tree may name the commit being made, so its refs wait for
  that commit); and every issue number cited in code, docs and tests has a file.
- Cite an issue by its number (A327), or by its file (`issues/A327.md`) where a path helps.
  `ISSUES.md` only points here, and never changes.

## History

`ISSUES.md` held the whole log up to 54cd3e4a. What it held besides the entries is kept
below as it stood, its headings two levels down. Its checkboxes became
`status`: `[ ]` open, `[x]` closed, `[-]` wontfix (`[~]`, in progress, had no entries). Its
sections followed when an entry was filed or closed more than what it was about, except
Feature enablement (deferred features, not defects) and the first review's severities
(Critical, High, Medium, Low / Hardening); under each section are the entries it held.

### ASK Kernel-Module Security & Memory-Safety Issues

Working list from the security review of `cdx/`, `fci/`, and `auto_bridge/`.
Entries are short by design — each fix's reasoning lives in the commit
referenced as `Fixed: <hash>`. Read the commit message for context.

Closed items are collapsed to one-liners under **[Archive](#archive)**;
the full reasoning for each lives in its referenced commit and in this
file's git history. The **Open** section below is the live work list.

**Status legend:** `[ ]` todo · `[~]` in progress · `[x]` done · `[-]` wontfix/not-a-bug

An adversarial re-audit (2026-08-09, 12 grouped correctness passes over all
89 closed items) confirmed 74 closures on repo evidence and reopened the
items below. Every reopening is static-conclusive — none needs on-DUT
verification. Bookkeeping corrections from that audit (wrong commit hashes,
stale line refs) are folded into the archive one-liners.

#### A135–A136 targeted validation — 2026-09-14

The A135–A136 fixes passed 43 host tests (including ASan/UBSan) and 13
DUT tests on a newly built, staged and TFTP-booted KASAN image. Zero failures
or skips in the final runs. The tunnel HM harness also passed under ARM64
QEMU with interface statistics enabled and disabled; the SDK header patch
sequence applies cleanly and reproduces the compiled header.

The old image delivered 300 6o4 echoes while tunnel RX increased by only 1,
failing the new accounting regression. With the fix, 300 echoes produced
300 tunnel RX packets and 12 software ingress packets. The 4o6 window
counted 300 tunnel RX packets and 13 software ingress packets. TX reached
9.13 Gbit/s with 39 software RX packets out of 6,489,126 ingress packets
and 20.00 bytes/packet encapsulation overhead. All ten edge goldens remained
unchanged when read through software-only counters.

Loaded kernel/CDX build IDs and userspace hashes matched the build. No
KASAN/UBSAN/BUG/WARN/lockdep findings; the DUT remains on the tested image.
This was targeted validation, not a rerun of the full suite below. The build
reported six existing forced-task/build-path notices and no compiler warnings.
Artifacts: `/tmp/ask-a135-a136/` on `vision` (report, XML, build/boot logs,
source manifest and image identity). Image SHA-256:
`8dc5959edbf7747a42e0cb3a584f6da2d36d3455e5b63bc06f9df1d9e82addd0`.

#### Latest full validation — 2026-09-13

Release `mono-1.0.7` contains the production source tested at commit
`3d412fe39c6497b1201a32de8aa962b94487bb0c`; the release bookkeeping changes
only this ledger. Built with `KASAN=1 make ask-image`, staged with
`make stage-image`, and booted explicitly over TFTP.

| Suite | Passed | Duration |
| --- | ---: | ---: |
| Main: 33 host + 377 DUT tests | 410 | 79m 28s |
| Startup rollback: 15 checkpoints and normal unload | 1 | 11m 02s |
| Route recovery and SA teardown | 10 | 1m 12s |
| **Total** | **421** | **91m 41s** |

Zero failures, errors or skips. KASAN (generic), kmemleak, lockdep and
FAILSLAB were enabled; no KASAN/UBSAN/kernel BUG/WARN/lockdep findings.
Every startup checkpoint restored MURAM and port state, followed by normal
CDX initialization and unload. The leak scan found no unexpected objects
after excluding 12,798 known DPAA boot-pool objects under the existing policy.

Kernel/CDX build IDs and dpa_app/CMM/FMC hashes matched the build before and
after runtime testing. Main and route suites ran in the same normal boot.
Normal CMM was restored, test shims removed, fault controls disarmed, and
the DUT and WAN agents were healthy. The DUT remains on the tested image.

Image SHA-256: `03696b8ca2b5945562aa49e51bdbdd05162856ee96feaab26cbac79b3f8dc727`.
Kernel build ID: `406562256ec79675a08c3bfef8260c28b13157ed`.
CDX build ID: `6e5014fea8f0e26dec7b4e95613a9a6fd665d5fe`.

Build notices comprised three existing forced-task markers and three
embedded-build-path QA warnings. Pytest reported two JUnit property-format
warnings. The PPPoE traffic/offload test passed, but its optional CPU-usage
sample could not be parsed.

Artifacts on `vision`: `/tmp/ask-full-20260913-124324/` contains `report.md`,
`build-manifest.json`, all three suite XML/logs, per-test captures, initial
and final image identities, kernel diagnostics and `validation.json`.

#### Teardown follow-up validation — 2026-09-13

Validated A133–A134 with 33 host ASan/UBSan tests (8.54s), all passing.
ARM64 compile checks for `cdx_main.c`, `control_qm.c` and SDK `fm_port.c`
passed with `-Werror` and no warnings. Each regression fails against its
previous implementation. The regenerated SDK patch applies to the pinned
vendor base and reproduces the tested source. The full image and DUT
validation above subsequently covered these changes.

Artifacts on `vision`: `/tmp/ask-teardown-followup-pt93edh9/` contains
`host.xml`, compiler commands/logs, patch verification and negative checks.

#### Review follow-up validation — 2026-09-13

Validated A120–A132 on KASAN image commit `7636537`.
All 53 tests passed with zero failures, errors or skips:

| Suite | Passed | Duration |
| --- | ---: | ---: |
| Host ASan/UBSan | 32 | 8.53s |
| DUT startup rollback and unload | 1 | 11m 03s |
| Targeted runtime and ABI | 20 | 1m 55s |

Every one of the 15 startup failure checkpoints restored baseline MURAM
and port state, followed by successful normal load/unload in the same boot.
The leak scan found no unexpected objects after excluding 12,798 known DPAA
boot-pool objects. Runtime checks included 128 scheme lifecycle cycles,
all 128 QoS queues and forwarding offload. Kernel/CDX build IDs and userspace
hashes matched the build; final KASAN/UBSAN/BUG/WARN/lockdep checks were clean.
Native/compat ioctl wrappers and compat conversion also compile with active
kernel FORTIFY and `-Werror`, with KASAN disabled for those compiler checks.

Image SHA-256: `0831c0ee7920850b6aa6e90a61e8a5bb17931038260ec032c2de79aad1fc0f88`.
Artifacts on `vision`: `/tmp/ask-review-eytntij1/` (`validation.json`,
`build-manifest.json`, compiler logs, suite XML and per-test captures).
The full-suite record below describes the earlier September 12 image.

#### Previous full validation — 2026-09-12

Built commit `12f7318b37395513de434d91ed37913bdbecbcc7` with
`KASAN=1 make ask-image`, staged it with `make stage-image`, and booted the
DUT over TFTP. KASAN (generic), kmemleak, lockdep and FAILSLAB were enabled.
Kernel/CDX build IDs and dpa_app/CMM hashes matched the build before and
after testing. Image SHA-256:
`144bbe9f2a53868b9e3fce40832c0ed9bd7c3496895a803f3fa9e06cb18ebd98`.

| Suite | Passed | Duration |
| --- | ---: | ---: |
| Main: 30 host + 377 DUT tests | 407 | 78m 57s |
| Dedicated startup rollback: 15 injected checkpoints | 1 | 10m 43s |
| Dedicated route recovery and SA teardown | 10 | 1m 17s |
| **Total** | **418** | **90m 57s** |

Zero failures, errors or skips. No KASAN, UBSAN, kernel BUG/WARN or lockdep
findings were reported; the final kernel log scan was clean. Startup rollback
restored baseline MURAM at all 15 checkpoints and allowed normal CDX loading
in the same boot. Its leak scan found no unexpected objects after the existing
test policy excluded 12,783 known DPAA boot-pool objects.

After startup testing, the DUT was rebooted normally. The main and route
suites then passed without another reboot; normal CMM was restored, fault
controls were disarmed, and DUT/WAN agents were healthy. The build completed
with three existing BitBake warnings for previously forced CDX, CMM and
dpa_app compile tasks.

Bench artifacts on `vision`: `/tmp/ask-full-20260912-205415/` contains
`report.md`, `build-manifest.json`, the three `*-suite.xml` reports and logs,
per-test captures, and `validation.json`. This dated record preserves the
result independently of those temporary files.

---

#### Open

Held: A500, A498, A497, A496, A499, A491, A490, A485, A484, A483, A482, A481, A480, A479, A478, A477, A476,
A310, A474, A473, A472, A471, A470, A469, A468, A467, A466, A465, A464, A463, A462, A461, A460, A459, A458,
A457, A456, A455, A454, A453, A452, A451, A450, A449, A448, A447, A446, A445, A444, A442, A441, A440, A439,
A438, A437, A436, A435, A434, A433, A432, A427, A431, A430, A429, A428, A426, A425, A424, A423, A422, A421,
A420, A419, A418, A417, A416, A415, A414, A413, A412, A411, A410, A409, A408, A407, A406, A405, A404, A403,
A402, A401, A400, A399, A397, A396, A395, A398, A394, A393, A392, A391, A390, A389, A388, A387, A386, A385,
A384, A383, A382, A381, A380, A379, A378, A377, A376, A375, A374, A373, A372, A371, A370, A361, A369, A368,
A367, A366, A365, A364, A362, A360, A359, A358, A357, A356, A355, A354, A353, A352, A351, A350, A348, A349,
A289, A290, A291, A292, A293, A294, A295, A296, A297, A298, A299, A300, A301, A302, A303, A304, A139, A305,
A307, A314, A306, A313, A316, A318, A319, A320, A322, A323, A325, A324, A321, A317, A315, A308, A309, A311,
A312, A327, A330, A328, A333, A334, A335, A337, A340, A341, A338, A339, A346, A343, A344, A347, A345, A342,
A336, A332, A329, A331, A276.

#### Feature enablement (not bugs)

Held: A38, A39, A103, A150.

Config-gated capabilities that are OFF in the current product — not defects.
Each path either never executes in this deployment or fails cleanly if invoked
(no corruption), so there is nothing to fix; each becomes a work item only when
the product decides to enable that feature. The enabling recipe is kept with
each so the open bug list stays honest.

---

### Archive

Closed items, one line each. Detail lives in the referenced commit and in this
file's git history.

#### Gating

Held: A279, A283, A281, A284, A285, A282, A286, A280, A288, A275, A273, A274, A236, A235, A234, A233, A232,
A231, A230, A229, A228, A227, A226, A225, A224, A223, A222, A221, A220, A194, A254, A261, A272, A271, A270,
A269, A268, A267, A266, A265, A264, A263, A262, A188, A191, A196, A260, A259, A258, A255, A243, A257, A256,
A253, A252, A251, A249, A250, A248, A247, A246, A245, A244, A242, A241, A240, A239, A238, A237, A219, A218,
A217, A216, A202, A215, A214, A213, A193, A212, A201, A211, A210, A209, A208, A207, A200, A192, A186, A206,
A205, A204, A203, A181, A187, A197, A199, A198, A195, A190, A158, A189, A140, A141, A178, A177, A33, A185,
A184, A183, A182, A176, A173, A167, A159, A165, A175, A174, A172, A166, A164, A171, A170, A169, A168, A163,
A162, A161, A160, A157, G1, N1, G2.

#### Critical

Held: C1, C2, C3, C4, C5, C6, C7, Bonus, C8, C9, C9b, C10.

#### High

Held: H1, H3, H4, H5, H6, H8, H9, H10, H7, H7-r, H2, H11, N3, H2-r, N5, N8.

#### Medium

Held: M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15, N2, M15-r, N4, N9, N11, N12, N13, N14,
N15, N19, N18, N17, N10.

#### Low / Hardening

Held: L1, L2, L3, L4, L5, L6, L7, L8, N6, N16.

#### Corrections to the original review (wontfix / not-a-bug)

Held: A363, A326, A142, A79, A156, A155, N20, X1, X2, X3, A9, A12, A15, N7.

#### Architectural themes

Held: A1, A1a, A1b, A1c, A1d, A1e, A2, A3a, A3b, A3c, A3d, A3e-r, A4, A5, A5a, A5b, A5c, A5d, A6, A7, A8,
A9-2, A10, A11, A13, A14, A16, A17, A18, A19, A20, A21, A22, A23, A24, A25, A26, A27, A28, A29, A30, A31, A32,
A34, A35, A36, A37, A40, A41, A44, A45, A42, A46, A47, A52, A43, A48, A49, A50, A53, A54, A55, A56, A57, A58,
A59, A60, A61, A62, A63, A64, A65, A67, A68, A69-2, A70-2, A71, A72, A73, A74, A75, A76, A77, A78, A81, A82,
A83, A86, A87, A88, A89, A91, A92, A93, A69, A70, A90, A94, A85, A80, A95, A98, A96, A100, A101, A102, A104,
A105, A99, A97, A106, A66, A107, A108, A109, A110, A111, A112, A113, A114, A115, A116, A119, A117, A118, A120,
A121, A122, A123, A124, A125, A126, A127, A128, A129, A130, A131, A132, A133, A134, A135, A136, A143, A144,
A145, A147, A146, A153, A152, A151, A149, A148.
