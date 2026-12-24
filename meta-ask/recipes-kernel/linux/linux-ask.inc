SUMMARY = "Linux kernel for ASK LS1046A test target"
DESCRIPTION = "Stock mainline ${LINUX_VERSION} kernel with ASK's copy of the NXP \
DPAA/FMan/QBMan SDK drivers (sdk/linux) overlaid on top and the ASK patch \
series applied. This is the Yocto twin of the OpenWrt-first build \
(scripts/mono-sync-ask-kernel.sh): the same mainline base + SDK copy + ASK \
hooks, producing a bootable Image+initramfs for ASK testing."
LICENSE = "GPL-2.0-only"
LIC_FILES_CHKSUM = "file://COPYING;md5=6bc538ed5bd9a7fc9398086aedcd7e46"

# What every kernel line builds alike. Each line's recipe, linux-ask_<line>.bb,
# sets ASK_KERNEL_LINE and its kernel pin before requiring this file, and lists
# its patch series after it; ASK_LINE picks the line a build makes
# (conf/distro/ask.conf).

inherit kernel ask-provenance

DEPENDS += "bison-native flex-native bc-native dtc-native"

# This file arrives by `require`, outside SRC_URI. The series, SDK and board
# directories are recorded whole, so a file that would shadow one in SRC_URI
# counts too. The record reaches the image through the package every module
# depends on.
ASK_PROVENANCE_PATHS = "meta-ask/recipes-kernel/linux/linux-ask.inc \
                        patches/kernel/${ASK_KERNEL_LINE} \
                        sdk/linux dts"
ASK_PROVENANCE_OWNER = "${KERNEL_PACKAGE_NAME}-base"

# The config fragments are one set for every line (files/).
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
FILESEXTRAPATHS:prepend := "${ASK_SRCROOT}/patches/kernel/${ASK_KERNEL_LINE}:"
# The board device tree is the canonical Mono Gateway DK source owned by the
# ASK repo (dts/mono-gateway-dk.dts); consume it directly rather than keep a
# drifting copy under files/.
FILESEXTRAPATHS:prepend := "${ASK_SRCROOT}/dts:"
# ASK's copy of the NXP SDK drivers, one for every line (see do_overlay_sdk).
FILESEXTRAPATHS:prepend := "${ASK_SRCROOT}/sdk:"

PV = "${LINUX_VERSION}+git${SRCPV}"

# The mainline kernel base (kernel.org stable) is the one fetched tree. A
# line's KERNEL_SRCREV is the COMMIT its release tag points at, not the
# annotated tag object `git rev-parse v<version>` prints: it is
# `v<version>^{commit}`. bitbake's SRCREV must be a commit (checkout -B /
# branch --contains operate on commits), so pin the peeled commit.
KERNEL_SRC = "git://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git;protocol=https"

# The SDK drivers are not fetched: ASK carries NXP's code, with its own changes
# made in place, at sdk/linux, one copy every line builds (sdk/README.md names
# the NXP commit it came from; where kernel lines differ, the code says so with
# LINUX_VERSION_CODE). A local directory in SRC_URI is checksummed file by file,
# so an SDK edit re-runs the overlay. The line's recipe appends its patch
# series, in order, one patch per entry.
SRC_URI = "${KERNEL_SRC};branch=${KERNEL_BRANCH};name=kernel \
           file://linux;subdir=sdk \
           file://defconfig \
           file://ask.cfg \
           file://ask-kasan.cfg \
           file://ask-perf.cfg \
           file://mono-gateway-dk.dts \
          "

SRCREV_kernel = "${KERNEL_SRCREV}"
SRCREV_FORMAT = "kernel"

# ============================================================================
# The SDK copy onto stock mainline.
#
# What the copy (sdk/linux) holds, and the overlay replaces; a consumer's own
# sync (OpenWrt's SDK_PATHS in scripts/mono-sync-ask-kernel.sh) has to name
# the same paths. Two kinds of files:
#   - SDK-only trees (sdk_dpaa, sdk_fman, fsl_qbman, the
#     fsl_{bman,qman,usdpaa}.h headers, the *-portals-sdk / dpaa-eth dtsi):
#     absent on mainline, added fresh.
#   - Same-named DPAA device tree (fsl-ls1046a.dtsi, fsl-ls1046-post.dtsi,
#     qoriq-{q,b}man-portals.dtsi, qoriq-fman3-0*.dtsi): mainline ships these
#     with mainline FMan/DPAA bindings the NXP SDK drivers cannot probe, so the
#     overlay must OVERWRITE them. The dtsi include the RCPM binding header,
#     which mainline lacks.
# The copy holds exactly these paths (tools/host_tests/sdk_tree.py); files ASK
# adds outside them (e.g. include/linux/fsl_oh_port.h) arrive with the patch
# series.
# ============================================================================
NXP_SDK_PATHS = "\
    drivers/net/ethernet/freescale/sdk_dpaa \
    drivers/net/ethernet/freescale/sdk_fman \
    drivers/staging/fsl_qbman \
    include/linux/fsl_bman.h \
    include/linux/fsl_qman.h \
    include/linux/fsl_usdpaa.h \
    include/dt-bindings/soc/fsl,qoriq-rcpm.h \
    arch/arm64/boot/dts/freescale/qoriq-qman-portals-sdk.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-bman-portals-sdk.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-dpaa-eth.dtsi \
    arch/arm64/boot/dts/freescale/fsl-ls1046a.dtsi \
    arch/arm64/boot/dts/freescale/fsl-ls1046-post.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-qman-portals.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-bman-portals.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0-1g-0.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0-1g-1.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0-1g-2.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0-1g-3.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0-1g-4.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0-1g-5.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0-10g-0.dtsi \
    arch/arm64/boot/dts/freescale/qoriq-fman3-0-10g-1.dtsi \
"

# do_patch is a python task (default PATCHTOOL=quilt, which does NOT reset the
# tree), so a shell :prepend on it would not execute — the overlay has to be its
# own shell task. It must run AFTER kernel.bbclass's do_symlink_kernsrc (which
# moves ${WORKDIR}/git into STAGING_KERNEL_DIR and symlinks it back, so ${S}
# only resolves to the final kernel-source tree once that has run) and BEFORE
# do_patch (so the ASK series, whose patch 110 is the build glue the SDK needs
# in mainline's Kconfig and Makefiles, applies on top of the SDK copy).
do_overlay_sdk() {
    # The copy, unpacked from SRC_URI (file://linux;subdir=sdk). Fail loudly if
    # it is not there, or if it holds a file the overlay would not copy: such a
    # file would be in the checkout and the kernel record, yet in no kernel
    # tree.
    sdkroot="${UNPACKDIR}/sdk/linux"
    if [ ! -d "${sdkroot}/drivers/net/ethernet/freescale/sdk_dpaa" ]; then
        bbfatal "SDK overlay: ${sdkroot} is not the SDK copy (sdk/linux in ${ASK_SRCROOT})"
    fi
    # Kernel-tree paths hold no whitespace, so find's output splits safely.
    for f in $(cd "${sdkroot}" && find . -type f -o -type l | sed 's|^\./||'); do
        listed=0
        for p in ${NXP_SDK_PATHS}; do
            case "${f}" in
            "${p}"|"${p}"/*)
                listed=1
                break
                ;;
            esac
        done
        if [ "${listed}" != 1 ]; then
            bbfatal "SDK overlay: sdk/linux/${f} is outside NXP_SDK_PATHS"
        fi
    done
    bbnote "SDK overlay: copying sdk/linux into ${S}"
    for p in ${NXP_SDK_PATHS}; do
        src="${sdkroot}/${p}"
        dst="${S}/${p}"
        if [ ! -e "${src}" ]; then
            bbfatal "SDK overlay: '${p}' missing in sdk/linux (ASK-added files outside NXP_SDK_PATHS come from the patch series)"
        fi
        if [ -d "${src}" ]; then
            # Full replace so no stale mainline file lingers under an
            # overwritten directory (rsync --delete equivalent).
            rm -rf "${dst}"
            mkdir -p "${dst}"
            cp -a "${src}/." "${dst}/"
        else
            mkdir -p "$(dirname "${dst}")"
            cp -af "${src}" "${dst}"
        fi
    done
}
addtask overlay_sdk after do_symlink_kernsrc before do_patch

# Optional KASAN overlay — flipped on by the user with
# `KASAN=1 kas build .config.yaml`. The env var is propagated to
# bitbake via the kas `env:` block in .config.yaml, which injects it
# before parse (a local_conf_header assignment would be too late).
# Default builds skip ask-kasan.cfg entirely so
# the image stays fast (~13 MB smaller, ~60% faster suite).
KASAN ??= "0"

# Make KASAN's value part of do_configure's task hash. Without this,
# bitbake's signature for the configure step doesn't notice when KASAN
# flips between runs, and we get a stale (cached) .config from the
# previous mode — silently producing a non-instrumented kernel under
# `KASAN=1 kas build`. Listing it as a vardep forces a re-configure
# whenever the value changes.
do_configure[vardeps] += "KASAN"

# Optional throughput overlay, `PERF=1 kas build .config.yaml`: ask-perf.cfg
# drops the runtime-costly debug options ask.cfg turns on, so CPU-bound
# paths measure close to a production kernel. Off by default, KASAN builds
# included: the suite relies on kmemleak, failslab and the production DPAA
# timestamping config it turns off. Passed in and hashed as KASAN is.
PERF ??= "0"
do_configure[vardeps] += "PERF"

S = "${WORKDIR}/git"

# The ASK kernel patches are shared verbatim with the Armbian and OpenWrt
# builds and carry no Yocto Upstream-Status tag; silence the QA rather than
# add a Yocto-only header to shared patches.
ERROR_QA:remove = "patch-status"
WARN_QA:remove  = "patch-status"

do_configure:prepend() {
    cp ${UNPACKDIR}/defconfig ${B}/.config
    cp ${UNPACKDIR}/*.dts ${S}/arch/arm64/boot/dts/freescale/
    # U-Boot loads the device tree apart from this kernel, so the tree names
    # the kernel record of the build that compiled it; the test harness
    # refuses a tree from any other build (tools/ask_orch/manifest.py).
    digest=$(sha256sum ${ASK_PROVENANCE_DIR}/${PN}.json)
    printf '\n/ {\n\tmono,ask-provenance = "%s";\n};\n' "${digest%% *}" \
        >> ${S}/arch/arm64/boot/dts/freescale/mono-gateway-dk.dts
}

# Merge the ASK config fragment after the base defconfig is in place, then
# re-run olddefconfig so implicit dependencies resolve. ask-kasan.cfg is
# layered AFTER ask.cfg when KASAN=1 — its `CONFIG_KASAN=y` lines override
# the `# CONFIG_KASAN is not set` markers in the base fragment.
do_configure:append() {
    cat ${UNPACKDIR}/ask.cfg >> ${B}/.config
    if [ "${PERF}" = "1" ]; then
        cat ${UNPACKDIR}/ask-perf.cfg >> ${B}/.config
    fi
    if [ "${KASAN}" = "1" ]; then
        cat ${UNPACKDIR}/ask-kasan.cfg >> ${B}/.config
    fi
    oe_runmake -C ${S} O=${B} olddefconfig
    for option in FSL_SDK_DPAA_ETH FIXED_PHY SFP FSL_XGMAC_MDIO; do
        [ "$(${S}/scripts/config --file ${B}/.config --state "$option")" = y ] ||
            bbfatal "Gateway SFP carrier requires CONFIG_$option=y"
    done
}

python check_gateway_sfp() {
    import subprocess
    from pathlib import Path

    tree = Path(d.getVar("B")) / "arch/arm64/boot/dts" / d.getVar("KERNEL_DEVICETREE")

    def read(node, name, kind="u"):
        return subprocess.check_output(
            ["fdtget", "-t", kind, "-d", "", tree, node, name], text=True).split()

    fman = "/soc/fman@1a00000"
    gpio = "/soc/gpio@2320000"
    for mac, socket, bus, pin in (
        (fman + "/ethernet@f0000", "/sfp-xfi0", fman + "/mdio@f1000", "12"),
        (fman + "/ethernet@f2000", "/sfp-xfi1", fman + "/mdio@f3000", "10"),
    ):
        pcs = bus + "/ethernet-phy@0"
        for node in (mac, socket, gpio, bus, pcs):
            if read(node, "status", "s") not in ([], ["ok"], ["okay"]):
                bb.fatal(f"{node} is disabled")
        reference = read(mac, "sfp")
        if len(reference) != 1 or reference != read(socket, "phandle"):
            bb.fatal(f"{mac} must reference {socket}")
        if (read(mac, "fixed-link") != ["0", "1", "10000", "0", "0"] or
                read(mac, "phy-connection-type", "s") != ["xgmii"] or
                read(mac, "managed", "s") == ["in-band-status"]):
            bb.fatal(f"{mac} needs the Gateway fixed 10G link before bootloader fixups")
        detect = read(socket, "mod-def0-gpios")
        if len(detect) != 3 or detect != read(gpio, "phandle") + [pin, "1"]:
            bb.fatal(f"{socket} needs active-low MOD_DEF0 on GPIO2 pin {pin}")
        names = read(mac, "pcs-handle-names", "s")
        handles = read(mac, "pcs-handle")
        if names.count("xfi") != 1 or len(handles) != len(names):
            bb.fatal(f"{mac} needs a unique named xfi PCS")
        if [handles[names.index("xfi")]] != read(pcs, "phandle") or read(pcs, "reg") != ["0"]:
            bb.fatal(f"{mac} must use {pcs} for xfi")
}
do_compile[postfuncs] += "check_gateway_sfp"
