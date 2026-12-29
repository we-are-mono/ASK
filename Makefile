-include .ask-test.mk
include build/deploy.mk

# ============================================================================
#  ASK build + test entry points
#
#  The ASK image is built with Yocto/kas — see README.md for the full build
#  guide. This Makefile does NOT cross-compile the ASK components standalone;
#  the kas recipes under meta-ask/ (and the Armbian / OpenWrt package feeds)
#  are the authoritative builders. What remains here is host setup, the kas
#  image wrapper, and the test-harness orchestration.
#
#  Three-node test topology:
#    wan    — WAN-side host (runs orchestrator + pytest + the iperf3
#             server). Usually localhost.
#    target — the DUT (ls1046a-class gateway) under test.
#    lan    — LAN-side traffic generator (typically a libvirt VM) behind
#             the DUT's NAT, reached through QEMU guest-agent control.
#
#  One checkout builds every kernel line it has a recipe for
#  (meta-ask/recipes-kernel/linux/linux-ask_<line>.bb); LINE picks the one
#  the image, staging and test targets are about, the newest by default.
#
#  Workflow (per-run):
#    1. make ask-image     — build the Yocto test image (kas) for LINE.
#    2. make stage-image   — copy LINE's bundled Image.gz and device tree
#                            into TFTP_ROOT (default /srv/tftp) as
#                            Image-ask-<line>.gz and mono-gateway-dk-<line>.dtb,
#                            and point $(TFTP_IMAGE_NAME) and
#                            $(TFTP_DTB_NAME) at them.
#    3. <U-Boot>           — at the DUT's U-Boot prompt: run ask, which
#                            boots the line staged last (docs/testing.md,
#                            "Booting the image"). Board boots into the
#                            test image in ~15s; kernel recording starts
#                            via S70askd-agent.
#    4. make deploy-agents — install the WAN agent and runner dependencies.
#    5. make test          — run the test suite. Assumes agents are up;
#                            exits non-zero on failure.
# ============================================================================

# The kernel lines this checkout builds, and the one these targets are about.
# ASK_LINE (the harness's name for it) sets it too; meta-ask/.config.yaml and
# tools/ask_orch/kernel_line.py default to the same newest line.
LINES := $(sort $(patsubst linux-ask_%.bb,%,$(notdir $(wildcard $(CURDIR)/meta-ask/recipes-kernel/linux/linux-ask_*.bb))))
DEFAULT_LINE := 6.18
LINE ?= $(or $(ASK_LINE),$(DEFAULT_LINE))

define check-line
@case " $(LINES) " in *" $(LINE) "*) ;; *) echo "LINE=$(LINE) is not a kernel line of this checkout ($(LINES))" >&2; exit 1;; esac
endef

.PHONY: setup ask-image stage-image deploy-agent-wan deploy-agents ask-test test test-host test-dut test-startup test-release release-status test-env help
.PHONY: kernel-series-prepare kernel-series-regen kernel-series-check kernel-stable-review kernel-cve-triage
.PHONY: sbom-openwrt sbom-deb sbom-ask kernel-vex dtrack-upload dtrack-summary dtrack-findings

# Install the host tools the kas build needs: kas itself, BitBake's host
# dependencies, and the en_US.UTF-8 locale BitBake requires. Debian 13
# (trixie) amd64; needs sudo. One-time per machine.
setup:
	sudo apt-get update
	sudo apt-get install -y git kas build-essential chrpath diffstat gawk \
	    bzip2 lz4 rpcsvc-proto locales unifdef
	sudo sed -i 's/^# *en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen
	sudo locale-gen
	sudo update-locale LANG=en_US.UTF-8
	[ -f meta-ask/site.conf ] || cp meta-ask/site.conf.example meta-ask/site.conf
	@echo "==> host ready. Now EDIT meta-ask/site.conf: point DL_DIR and SSTATE_DIR at"
	@echo "    writable directories you create first, then run 'make ask-image'."

# Build the Yocto test image via kas, for LINE. Produces Image.gz with the
# ASK stack, python3, askd-agent, and the KASAN/lockdep/kmemleak-enabled
# kernel, under meta-ask/build/tmp-<line>.
ask-image:
	$(check-line)
	cd meta-ask && KASAN=1 ASK_LINE=$(LINE) kas build .config.yaml

# Drop LINE's bundled kernel+initramfs and device tree into the WAN host's
# TFTP root so U-Boot on the DUT can pull them. Copies rather than symlinks
# because tftpd (running as user `tftp`) cannot traverse into /home/<user>
# (mode 0700). Re-run after each ask-image rebuild.
IMAGE_DEPLOY_DIR := $(CURDIR)/meta-ask/build/tmp-$(LINE)/deploy/images/ask-ls1046a
IMAGE_BASENAME   := Image.gz-initramfs-ask-ls1046a.bin
IMAGE_ARTIFACT   := $(IMAGE_DEPLOY_DIR)/$(IMAGE_BASENAME)
IMAGE_DTB        := $(IMAGE_DEPLOY_DIR)/mono-gateway-dk.dtb
LINE_IMAGE_NAME  := Image-ask-$(LINE).gz
LINE_DTB_NAME    := mono-gateway-dk-$(LINE).dtb
stage-image:
	$(check-line)
	@test -f $(IMAGE_ARTIFACT) || { echo "no $(LINE) image — run 'make ask-image LINE=$(LINE)' first" >&2; exit 1; }
	@test -f $(IMAGE_DTB) || { echo "no $(LINE) device tree — run 'make ask-image LINE=$(LINE)' first" >&2; exit 1; }
	sudo install -d $(TFTP_ROOT)
	sudo install -m 0644 $(IMAGE_ARTIFACT) $(TFTP_ROOT)/$(LINE_IMAGE_NAME)
	sudo install -m 0644 $(IMAGE_DTB) $(TFTP_ROOT)/$(LINE_DTB_NAME)
	# The board's `run ask` fetches the unversioned names: point them at the
	# line just staged, so it boots that line without a saveenv. The Yocto
	# artifact name keeps a U-Boot env set to fetch the raw filename working.
	# Hard links avoid the double-copy cost.
	sudo ln -f $(TFTP_ROOT)/$(LINE_IMAGE_NAME) $(TFTP_ROOT)/$(TFTP_IMAGE_NAME)
	sudo ln -f $(TFTP_ROOT)/$(LINE_IMAGE_NAME) $(TFTP_ROOT)/$(IMAGE_BASENAME)
	sudo ln -f $(TFTP_ROOT)/$(LINE_DTB_NAME) $(TFTP_ROOT)/$(TFTP_DTB_NAME)
	@echo "==> staged Linux $(LINE): $(LINE_IMAGE_NAME) ($$(stat -Lc%s $(TFTP_ROOT)/$(LINE_IMAGE_NAME)) B) and $(LINE_DTB_NAME)"
	@echo "    also as $(TFTP_IMAGE_NAME), $(IMAGE_BASENAME) and $(TFTP_DTB_NAME): U-Boot's 'run ask' boots $(LINE)"
	@echo "    a staged line by name, after ask's bootargs and memory window (docs/testing.md):"
	@for line in $(LINES); do \
	    if [ -f $(TFTP_ROOT)/Image-ask-$$line.gz ] && [ -f $(TFTP_ROOT)/mono-gateway-dk-$$line.dtb ]; then \
	        echo "      tftpboot 0xc0000000 Image-ask-$$line.gz; tftpboot 0xe0000000 mono-gateway-dk-$$line.dtb; booti 0xc0000000 - 0xe0000000"; \
	    fi; \
	done

# Install askd-agent onto the local WAN host. The DUT copy ships in the
# Yocto image; the LAN client uses QEMU guest-agent control.

deploy-agent-wan:
	@echo "==> deploy-agent: wan (local)"
	sudo install -d $(WAN_PREFIX)
	sudo rsync -a --delete $(ASKD_AGENT_SRC)/ $(WAN_PREFIX)/askd_agent/
	sudo install -m0644 $(ASKD_SERVICE) /etc/systemd/system/askd-agent.service
	@if [ ! -x $(WAN_PREFIX)/venv/bin/python ]; then \
	    echo "==> wan: bootstrapping venv"; \
	    sudo python3 -m venv $(WAN_PREFIX)/venv; \
	fi
	sudo $(WAN_PREFIX)/venv/bin/pip install --quiet $(ASKD_REQUIREMENTS)
	sudo systemctl daemon-reload
	sudo systemctl enable --now askd-agent.service
	@echo "==> deploy-agent-wan: done. curl http://127.0.0.1:9110/health to verify."

deploy-agents: deploy-agent-wan

# Keep environment and make-command-line settings identical. The Python
# adapter forwards arguments through sudo without shell interpolation.
export $(filter ASK_%,$(.VARIABLES))
export DUT_IP WAN_IP WAN_AGENT_IP K ARGS RUN LINE

test:
	@"$(WAN_PREFIX)/venv/bin/python" "$(CURDIR)/tools/run_tests.py" all

ask-test: test

test-host:
	@"$(WAN_PREFIX)/venv/bin/python" "$(CURDIR)/tools/run_tests.py" host

test-dut:
	@"$(WAN_PREFIX)/venv/bin/python" "$(CURDIR)/tools/run_tests.py" dut

test-startup:
	@"$(WAN_PREFIX)/venv/bin/python" "$(CURDIR)/tools/run_tests.py" startup

test-release:
	@"$(WAN_PREFIX)/venv/bin/python" "$(CURDIR)/tools/run_tests.py" release

release-status:
	@"$(WAN_PREFIX)/venv/bin/python" "$(CURDIR)/tools/run_tests.py" status

test-env:
	sudo python3 -m venv "$(WAN_PREFIX)/venv"
	sudo "$(WAN_PREFIX)/venv/bin/pip" install -r "$(CURDIR)/tools/requirements.txt"

# A line's kernel series as a git branch to edit, and back (tools/kernel_series.py,
# work repository under meta-ask/build/kernel-series): prepare builds base-<line> and
# series-<line>; edit with fixup commits and autosquash; regen writes the series
# back; check proves the files reproduce the branch on a fresh base.
kernel-series-prepare kernel-series-regen kernel-series-check:
	$(check-line)
	python3 "$(CURDIR)/tools/kernel_series.py" $(@:kernel-series-%=%) --line $(LINE)

# The upstream commits a stable bump of LINE to TO brings to files its series touches.
kernel-stable-review:
	$(check-line)
	@test -n "$(TO)" || { echo "TO=<stable tag or commit> is required" >&2; exit 1; }
	python3 "$(CURDIR)/tools/kernel_series.py" stable-review --line $(LINE) --to $(TO)

# LINE's stable range FROM (default: its pin)..TO against the kernel CNA's CVE records
# and CISA's KEV catalogue, filtered by what BUILD compiled: every consumer build of the
# line available, space-separated, code any of them compiles applying (tools/kernel_cve_triage.py;
# data and results under meta-ask/build/kernel-cve). The script exits 10 for RELEASE NOW,
# which make reports as "Error 10"; a scheduled job runs the script for that exit code.
kernel-cve-triage:
	$(check-line)
	@test -n "$(TO)" || { echo "TO=<stable tag> is required" >&2; exit 1; }
	python3 "$(CURDIR)/tools/kernel_cve_triage.py" --line $(LINE) --to $(TO) \
	    $(if $(FROM),--from $(FROM)) $(foreach build,$(BUILD),--build "$(build)")

# CVE tracking in Dependency-Track (docs/cve-tracking.md). OPENWRT_DIR, ASK_DTRACK_URL and
# ASK_DTRACK_API_KEY_FILE (or ASK_DTRACK_API_KEY) come from .ask-test.mk or the environment;
# the ASK_* ones reach the script through the export above.
SBOM_DIR := $(CURDIR)/meta-ask/build/sbom

# An OpenWrt image's SBOM, each product's CPE kept once (tools/sbom_openwrt.py): from the
# tree's build manifest, MANIFEST=<file> or INSTALLED=<apk list --installed --manifest
# --quiet output>; NAME (default openwrt-gateway) and VERSION name the image.
sbom-openwrt:
	@test -n "$(OPENWRT_DIR)" || { echo "OPENWRT_DIR=<OpenWrt tree> is required (.ask-test.mk)" >&2; exit 1; }
	@test -n "$(VERSION)" || { echo "VERSION=<the image's release> is required" >&2; exit 1; }
	python3 "$(CURDIR)/tools/sbom_openwrt.py" --openwrt "$(OPENWRT_DIR)" \
	    --name "$(or $(NAME),openwrt-gateway)" --version "$(VERSION)" \
	    $(if $(MANIFEST),--manifest "$(MANIFEST)") $(if $(INSTALLED),--installed "$(INSTALLED)") \
	    --output "$(or $(OUT),$(SBOM_DIR)/$(or $(NAME),openwrt-gateway)-$(VERSION).cdx.json)"

# A Debian-family image's SBOM from its dpkg database, each package's purl in the namespace of its
# origin (tools/sbom_deb.py): INPUT is a dpkg status file, a root directory, a disk image (.img,
# .img.xz) or a live-build ISO; NAME and VERSION name the image (armbian-gateway, vyos-gateway);
# DISTRO the suite where INPUT's os-release names none; PARTITION the disk image's root partition
# where several hold a dpkg status.
sbom-deb:
	@test -n "$(INPUT)" || { echo "INPUT=<dpkg status, root, disk image or ISO> is required" >&2; exit 1; }
	@test -n "$(NAME)" || { echo "NAME=<the image's project, e.g. armbian-gateway> is required" >&2; exit 1; }
	@test -n "$(VERSION)" || { echo "VERSION=<the image's release> is required" >&2; exit 1; }
	python3 "$(CURDIR)/tools/sbom_deb.py" "$(INPUT)" --name "$(NAME)" --version "$(VERSION)" \
	    $(if $(DISTRO),--distro "$(DISTRO)") $(if $(PARTITION),--partition "$(PARTITION)") \
	    --output "$(or $(OUT),$(SBOM_DIR)/$(NAME)-$(VERSION).cdx.json)"

# One ASK release's SBOM, read from the repository at TAG (a mono-<version> tag or any commit;
# default HEAD) (tools/sbom_ask.py): a kernel per released line, its series as its pedigree, and
# cdx, ask_flowtable and ask-flowtable; OUT defaults to $(SBOM_DIR)/ask-<version>.cdx.json.
sbom-ask:
	python3 "$(CURDIR)/tools/sbom_ask.py" $(if $(TAG),--rev "$(TAG)") $(if $(OUT),--output "$(OUT)")

# LINE's kernel CVE verdicts as a CycloneDX VEX for SBOM's kernel component (tools/kernel_vex.py):
# KERNEL is the kernel's version (default: the SBOM's), KERNEL_REF the kernel component's bom-ref
# where the SBOM holds several of the line, BUILD the kernel tree it was compiled in (space-
# separated, several: the first judges the version and series, code any compiles counts),
# CONSUMER_BUILDS_COMPLETE=1 that BUILD is every consumer build (needed for not_affected on an
# ASK release's SBOM or a kernel alone), MODULES what the image installs (its root, or the
# .modules.txt sbom-deb writes), TREES the external module builds it installs modules from
# (OpenWrt's backports; DIR=<kernel path> for one not laid out as the kernel), OUT_OF_TREE the
# installed modules that hold no upstream kernel code, OUT_OF_TREE_OVERRIDE one NAME=<why> for
# such a module whose name the kernel's Kbuild also lists, FINDINGS the ids a tracker reports.
kernel-vex:
	$(check-line)
	python3 "$(CURDIR)/tools/kernel_vex.py" --line $(LINE) $(if $(KERNEL),--version "$(KERNEL)") \
	    $(if $(KERNEL_REF),--kernel "$(KERNEL_REF)") $(foreach build,$(BUILD),--build "$(build)") \
	    $(if $(CONSUMER_BUILDS_COMPLETE),--consumer-builds-complete) $(if $(MODULES),--modules "$(MODULES)") \
	    $(foreach tree,$(TREES),--tree "$(tree)") $(if $(OUT_OF_TREE),--out-of-tree "$(OUT_OF_TREE)") \
	    $(if $(OUT_OF_TREE_OVERRIDE),--out-of-tree-override "$(OUT_OF_TREE_OVERRIDE)") \
	    $(if $(SBOM),--sbom "$(SBOM)") $(if $(FINDINGS),--findings "$(FINDINGS)") $(if $(OUT),--output "$(OUT)")

# Upload SBOM and/or VEX to the Dependency-Track project PROJECT at VERSION, wait for each to
# be processed, and summarize its findings (tools/dtrack.py); LATEST=1 marks the version latest.
dtrack-upload:
	@test -n "$(PROJECT)" || { echo "PROJECT=<product, e.g. openwrt-gateway> is required" >&2; exit 1; }
	@test -n "$(VERSION)" || { echo "VERSION=<release> is required" >&2; exit 1; }
	@test -n "$(SBOM)$(VEX)" || { echo "SBOM=<file> and/or VEX=<file> is required" >&2; exit 1; }
	python3 "$(CURDIR)/tools/dtrack.py" upload --project "$(PROJECT)" --version "$(VERSION)" \
	    $(if $(SBOM),--sbom "$(SBOM)") $(if $(VEX),--vex "$(VEX)") $(if $(LATEST),--latest)

# A Dependency-Track project's findings per component and analysis state, and its metrics; or
# each finding as a row, COMPONENT's alone if given, into OUT (FINDINGS= of kernel-vex).
dtrack-summary dtrack-findings:
	@test -n "$(PROJECT)" || { echo "PROJECT=<product, e.g. openwrt-gateway> is required" >&2; exit 1; }
	@test -n "$(VERSION)" || { echo "VERSION=<release> is required" >&2; exit 1; }
	@test "$@" = dtrack-summary || test -n "$(OUT)" || { echo "OUT=<file> is required" >&2; exit 1; }
	python3 "$(CURDIR)/tools/dtrack.py" $(@:dtrack-%=%) --project "$(PROJECT)" --version "$(VERSION)" \
	    $(if $(filter dtrack-findings,$@),$(if $(COMPONENT),--component "$(COMPONENT)") > "$(OUT)")

# ============================================================================
#  Help
# ============================================================================

help:
	@echo "make setup         - install host build deps + locale (one-time, sudo)"
	@echo "make ask-image     - build the Yocto test image via kas, for LINE ($(LINES); default $(DEFAULT_LINE))"
	@echo "make stage-image   - copy LINE's image and device tree into the TFTP root; run ask boots it"
	@echo "make deploy-agents - install askd-agent on the WAN host"
	@echo "make test          - host + DUT suite; DUT_IP=... WAN_IP=... K='ipsec or mcast'"
	@echo "make test-host     - host suite without sudo or hardware; ARGS='-vv'"
	@echo "make test-dut      - DUT suite; WAN_AGENT_IP overrides the WAN control address"
	@echo "make test-startup  - dedicated rdinit=/bin/sh startup suite"
	@echo "make test-release  - one release matrix run, RUN=suite|churn|...; recorded in the ledger for LINE"
	@echo "make release-status - which release runs passed for this checkout, LINE and image"
	@echo "                     (every test target runs against LINE's sources and build tree)"
	@echo "make test-env      - install pinned runner dependencies without deploying agents"
	@echo "make kernel-series-prepare|regen|check - LINE's patch series as a git branch and back"
	@echo "make kernel-stable-review TO=<tag> - upstream commits a stable bump brings to files LINE patches"
	@echo "make kernel-cve-triage TO=<tag> [FROM=<tag>] [BUILD=\"<build> ...\"] - CVE triage of LINE's stable"
	@echo "                     range against every consumer build: release now, batch or skip (--help of the script)"
	@echo "make sbom-openwrt VERSION=<release> [MANIFEST=|INSTALLED=<file>] - an OpenWrt image's SBOM, one CPE"
	@echo "                     per product (OPENWRT_DIR from .ask-test.mk)"
	@echo "make sbom-deb INPUT=<status|root|image|ISO> NAME= VERSION= [DISTRO=] [PARTITION=] - a Debian-family"
	@echo "                     image's SBOM (Armbian, VyOS), each package's purl in its origin's namespace"
	@echo "make sbom-ask [TAG=<mono-version>] - an ASK release's SBOM: a kernel per released line, cdx, ask-flowtable"
	@echo "make kernel-vex [KERNEL=<version>] [BUILD=\"<build> ...\"] [CONSUMER_BUILDS_COMPLETE=1] [MODULES=] [TREES=]"
	@echo "                     [OUT_OF_TREE=] [SBOM=] [KERNEL_REF=] [FINDINGS=] - LINE's kernel CVE verdicts as a VEX"
	@echo "make dtrack-upload PROJECT= VERSION= SBOM= [VEX=] - upload to Dependency-Track, wait, summarize"
	@echo "make dtrack-summary|dtrack-findings PROJECT= VERSION= - read a Dependency-Track project back"
	@echo "make ask-test      - alias for make test; ASK_* settings remain supported"
