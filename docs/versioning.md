# ASK Versioning and Branching

How ASK is versioned, released and maintained across Linux kernel lines.

## One trunk, every line

ASK is coupled to its kernel: the patch series and the interface between cdx
and the kernel hooks follow the kernel line. Rather than a branch per line, one
trunk carries every supported line side by side, the way OpenWrt carries its
targets' kernels:

```text
patches/kernel/6.12/   patches/kernel/6.18/      the series, one per line
sdk/linux/                                       ASK's copy of the NXP SDK drivers
meta-ask/recipes-kernel/linux/
    linux-ask_6.12.bb  linux-ask_6.18.bb         kernel pin and series order
    linux-ask.inc                                what the lines share
```

The SDK copy is NXP's code with ASK's changes made in place; the
`vendor/nxp-sdk` branch keeps NXP's code unmodified, so a newer NXP release
merges in three-way (`sdk/README.md`).

Everything else -- the SDK copy, cdx, ask_flowtable, the flowtable daemon, the
tests -- is one copy that builds for every line. What differs between kernel
releases is kept in `LINUX_VERSION_CODE` guards (`cdx/compat.h` for cdx), keyed
on the release that changed it, so the sources are written once, in the newest
line's terms.

A build picks its line: `make ask-image LINE=6.12` (the default is the newest).
Each line builds in its own `meta-ask/build/tmp-<line>`, and the test targets
take the same `LINE`.

`master` is the trunk and stays releasable. Work happens on short-lived branches
off `master`, is tested, and merges back.

## Versions and tags

There is one ASK version across lines, and one tag per release: the release
commit is tagged once, annotated, `mono-<version>` (`mono-1.4.0`). Every line
is built from that same commit, so the line is not part of the name; a
consumer's own kernel picks the series it applies (OpenWrt reads its
`KERNEL_PATCHVER`).

What the tag does carry is which lines the release is released for -- tested
with the full rig suite and supported. The release commit declares them in
`RELEASED_LINES`, one per line, and the tag message repeats them:

```text
$ cat RELEASED_LINES
6.12
6.18
$ git tag -a mono-1.4.0 -m "ASK 1.4.0 (lines: 6.12, 6.18)"
```

Consumers refuse a release whose `RELEASED_LINES` lacks their kernel's line:
the OpenWrt sync and the `ask-version` pin both check it. `make release-status
LINE=<line>` reports whether the line's release matrix qualifies and whether
the line is listed.

The version follows ASK's own changes, not the kernel's: porting to a new line
changes no functionality, so it is no major bump. A pushed tag never moves.

Tags from before the trunk (`mono-1.0.0` to `mono-1.3.1`) are 6.12 releases
and stay as they are. The `mt-6.12.y` branch stays where it is; no new `mt-*`
branches are made.

## How many lines

At most two lines are released at once.

- **A new line** (7.x, once NXP publishes an SDK for it and the fleet's OpenWrt
  targets that kernel) is ported on a topic branch: copy the newest line's series
  and recipe, port them, and adapt `cdx/compat.h`. It merges into `master` once
  it builds warning-free and its host suite is green, and joins
  `RELEASED_LINES` at parity -- its full rig suite green; releases cover it
  from then on.
- **The older line** takes critical fixes only once the fleet's OpenWrt has left
  its kernel, and is removed after: it leaves `RELEASED_LINES`, then its
  series, pin and recipe go, with the `compat.h` branches only it needed.

## Fixes and backports

A fix lands on the newest line first, then on the other line where it applies.
A backport keeps its link to the original change: it is cherry-picked, and
adapted by hand only where the pick does not apply -- toward the same intent,
never a different fix on one line.

- **Shared code** (cdx, ask_flowtable, the daemon, the tests) has nothing to
  backport: it is one commit for every line. A kernel interface that differs
  goes behind `cdx/compat.h`, keyed on the release that changed it.
- **A kernel patch** is a file in each line's series, so it is changed in a git
  history generated from that series. The work repository
  (`meta-ask/build/kernel-series`) holds every line's branches side by side:

  ```sh
  make kernel-series-prepare LINE=6.18   # base-6.18, and series-6.18 on top of it
  make kernel-series-prepare LINE=6.12
  # In meta-ask/build/kernel-series: commit the fix on series-6.18 as a
  # fixup of the patch that owns its concern (git commit --fixup=<commit>),
  # then carry the same commit to the other line:
  git checkout series-6.12 && git cherry-pick -x <fixup commit>
  # Resolve conflicts where the kernels differ, then on each branch:
  git rebase -i --autosquash base-<line>
  make kernel-series-regen LINE=<line>   # writes back only the patches that changed
  make kernel-series-check LINE=<line>   # the files reproduce the branch on a fresh base
  ```

  The two copies of a patch may differ only where the kernels do.
- **An upstream fix** a line lacks comes, by preference, with a stable bump
  that carries it (below). If none does, it is carried on the line's series
  as a patch of its own, in the stable tree's form -- upstream author and
  subject, a `commit <sha> upstream.` line, the upstream message, a
  `[ Backport to <line>: ... ]` note of anything adapted and of when it goes,
  a low number ahead of ASK's own patches and its `SRC_URI` entry -- and it
  goes again with the bump that brings it. `make kernel-cve-triage` counts a
  fix as carried by that line (or a `[ Upstream commit <sha> ]` one).

The regression test travels with the fix: the host suite runs against each
line's tree (`make test-host LINE=<line>`), so one test proves every copy.

A release covers the lines its `RELEASED_LINES` lists. A fix for one line
only is a release like any other; the other line's consumers can stay on the
version they have.

## Testing

| When | What |
|---|---|
| Every change | host suite on every line; scoped rig tests on the newest line and on the line the change targets |
| Every stable bump | the range's CVEs triaged; the upstream commits between the old and the new stable tag that touch files the line's patches touch, reviewed |
| Every release | the full suite on each line released |

## Stable bumps

A line follows its kernel's stable releases. A bump moves the line's
`KERNEL_SRCREV`, regenerates its series against the new base, and is reviewed
against the upstream changes to the files the series touches
(`make kernel-stable-review LINE=<line> TO=<tag>` lists them): stable
backports have changed behaviour the patches rely on before (the 6.18
flowtable's transmit path, its TCP close, nft's reading of PPPoE frames).

A bump that ships is qualified once, by the full release matrix on every line,
most of a day of rig time. The order below keeps a late finding from forcing a
rebuild after qualification. Only one finding does: a network-reachable CVE
whose fix is not in the tree being qualified, such as one fixed on another
stable branch and not yet on the line's. A CVE id assigned late to a fix the
tree already has changes nothing.

1. **Triage each line**, before anything is built:

   ```sh
   make kernel-cve-triage LINE=6.12 TO=v6.12.<n> \
       BUILD="<openwrt>/build_dir/target-aarch64_generic_musl/linux-layerscape_armv8_64b/linux-6.12.<m> \
              <armbian>/cache/sources/linux-kernel-worktree/6.12__<family>__arm64"
   make kernel-cve-triage LINE=6.18 TO=v6.18.<n> \
       BUILD="meta-ask/build/tmp-6.18/work/<machine>/linux-ask/<version>/build <VyOS kernel tree>"
   ```

   `tools/kernel_cve_triage.py` maps each commit from the line's pin (or
   `FROM`) to `TO` onto the kernel CNA's records (`vulns.git`), keeps the CVEs
   whose fix touches a `.c` file a `BUILD` compiled (and, to check, those
   naming a file no `BUILD`'s tree holds, renamed or split since), classes
   them by the fixed files' paths, and lists the missing fixes: CVEs whose
   records say `TO` is affected, fixed on another branch only. `BUILD` is
   every consumer build of the line available, as each compiles its own
   configuration and none is a superset of another: for 6.12, OpenWrt's and
   Armbian's kernel trees; for 6.18, VyOS's beside the Yocto build. Code any
   of them compiles applies (VyOS's 6.18 compiles GRE, seg6 and bridge
   conntrack, which the Yocto test image does not). Without `BUILD`, 6.12 is
   refused and 6.18 takes the Yocto build alone, the report saying so. The
   verdict:

   - **release now** (exit 10): an applicable candidate-remote CVE fixed in
     the range, an applicable entry in CISA's KEV catalogue, or an applicable
     candidate-remote missing fix published since `FROM`'s tag;
   - **batch** (exit 0): applicable CVEs, none of those; the next release
     carries them;
   - **skip** (exit 0): nothing applicable.

   Severity is no trigger: nearly every stable release fixes some CVE the CNA
   rates High or Critical, so a rule on it would fire every week. The path
   classes are a first pass: read each candidate-remote CVE's description and
   fix, and confirm it reaches a path the gateway runs. The CNA assigns a
   release's CVEs over about a week (`vulns.git` `cve/review/`), so a range
   triaged sooner is provisional; the report counts the commits that touch
   compiled code without a CVE yet. OpenWrt builds Wi-Fi from backports,
   outside the kernel tree and so outside this triage.

2. **Decide the backports**, now and not after the build. Each missing fix is
   carried or deferred. A carried fix is a temporary patch of its own in the
   line's series (Fixes and backports, above), dropped at the bump that brings
   it, as 144 went at v6.12.120; the triage reads the upstream commit the
   patch names and stops listing it.
3. **Freeze** the target tags and the backport set.
4. **Bump, rebase and backport**, newest line first, one commit per line:
   read `make kernel-stable-review LINE=<line> TO=<tag>` (each commit
   unrelated, interacting, or changing a patch), move the pin, then
   `kernel-series-prepare`, rebase and add the backports, `kernel-series-regen`,
   `kernel-series-check`; drop what upstream now carries. Build both lines,
   run `make test-host LINE=<line>` on both, have the bump reviewed, and run
   scoped rig tests on the areas the interacting commits touch.
5. **Triage again** on the frozen tags, just before qualification. The report
   names what the last run of the same range did not list. Only a new
   applicable candidate-remote missing fix reopens step 2, at the cost of a
   rebuild; anything else proceeds.
6. **Qualify** each line with the full release matrix (`docs/testing.md`,
   "Release qualification"). After every DUT boot, warm up before the entry:
   the LAN client's ping to the WAN host must answer. The LAN link can take
   about two minutes to relink after a DUT boot, and an entry started inside
   that window fails as if the code were broken.
7. **Run the OpenWrt WERROR gate** (below), then tag (Versions and tags,
   above).
8. **Track** the release: its image's SBOM and its kernel's VEX, the
   triage's verdicts per CVE, go to Dependency-Track
   (`docs/cve-tracking.md`), where findings the NVD reports between releases
   show up against what the release ships.

Consumers follow the release: OpenWrt's `LINUX_VERSION-6.12`
(`target/linux/generic/kernel-6.12`) moves to the new pin with it, since the
series is cut against the pin, and OpenWrt's generic patches may need
refreshing; the gate's apply step names them.

### The OpenWrt WERROR gate

OpenWrt builds the line it ships its own way: its kernel config sets
`CONFIG_WERROR=y`, its compiler is GCC 14.3, and it applies its own generic
patches before ASK's series. Yocto and the rig never compile that way, so a
tag waits on reproducing it: mono-1.3.0 shipped a header that broke OpenWrt's
build and forced 1.3.1. Work in `meta-ask/build/kernel-series`
(`make kernel-series-prepare` makes `base-<line>` and `series-<line>`), build
out of tree (`O=`), and use OpenWrt's:

- config: the `.config` of its kernel build
  (`build_dir/target-aarch64_generic_musl/linux-layerscape_armv8_64b/linux-6.12.<n>`),
  through `olddefconfig`, with `CONFIG_WERROR=y`;
- compiler: `staging_dir/toolchain-aarch64_generic_gcc-14.3.0_musl/bin/aarch64-openwrt-linux-`,
  with `STAGING_DIR` set to the target staging dir
  (`staging_dir/target-aarch64_generic_musl`): OpenWrt's GCC adds
  `-I$STAGING_DIR/usr/include`, and a missing one fails the build under
  `-Werror=missing-include-dirs`.

Three checks, each to rc 0; a failure the series causes blocks the tag:

1. **Base plus the full series:** `Image` and modules.
2. **OpenWrt's patches first:** on a tree at the base, apply every patch of
   OpenWrt's `target/linux/generic/` `backport-6.12`, `pending-6.12` and
   `hack-6.12` that touches a file ASK's series touches, as OpenWrt does
   (`patch -p1`, fuzz 2); then ASK's series in `SRC_URI` order at `-F0` (140
   and 148 may need fuzz 2, which OpenWrt allows); then compile `net/netfilter`
   and `net/ipv6` with `CONFIG_NETFILTER_XT_TARGET_FLOWOFFLOAD=m`. OpenWrt's
   `650-netfilter-add-xt_FLOWOFFLOAD-target.patch` calls
   `nf_flow_table_iterate()` and declares it in `nf_flow_table.h`, so a patch
   that changes its signature, or carries its lines as context, breaks
   OpenWrt.
3. **Headers alone:** for every `include/` header the series adds or changes,
   a translation unit that only includes it, compiled with `-Werror` on the
   base and on base plus the series. A header that fails only with the series
   blocks the tag; one that fails on the base too is upstream's
   (`net/netns/nftables.h` lacks `<linux/types.h>`). A header the series adds
   has no base: if it fails alone, it is the series'.
