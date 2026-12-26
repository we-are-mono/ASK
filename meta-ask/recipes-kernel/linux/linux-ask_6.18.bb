# The 6.18 kernel line: Linux 6.18.67. What every line shares, the SDK copy
# among it, is in linux-ask.inc.
ASK_KERNEL_LINE = "6.18"

LINUX_VERSION = "6.18.67"
KERNEL_BRANCH = "linux-6.18.y"
# v6.18.67, peeled.
KERNEL_SRCREV = "18432203ad73e7a43af5a25973d8c8f0746a8121"

require linux-ask.inc

# The series, in order: one entry per patch in patches/kernel/6.18 (a glob
# once dropped every patch numbered 100 or above).
SRC_URI += "\
           file://001-ipmr-ip6mr-queue-netlink-route-queries-out-of-band.patch \
           file://010-ask-fast-path-core.patch \
           file://040-ask-xfrm-ipsec-offload.patch \
           file://070-ask-ppp-hooks.patch \
           file://080-wext-core-restore-ndo_do_ioctl.patch \
           file://093-netlink-name-every-cb-mutex-class.patch \
           file://094-qbman-kasan-sanitize-off.patch \
           file://095-rtnetlink-rtnl-hold-time.patch \
           file://110-sdk-mainline-build-compat.patch \
           file://117-sfp-gateway-soft-fault.patch \
           file://120-emc2305-dt-fan-control.patch \
           file://130-thermal-linear-governor.patch \
           file://139-netfilter-nftables-commit-in-progress.patch \
           file://140-ask-flowtable-context.patch \
           file://141-ask-flowtable-teardown-attribution.patch \
           file://142-ask-flowtable-teardown-handback.patch \
           file://143-ask-flowtable-tunnel-path.patch \
           file://146-xfrm-packet-offload-mixed-family-child-route.patch \
           file://147-netfilter-flowtable-attach-conntrack.patch \
           file://148-netfilter-port-probe.patch \
           file://149-netfilter-ipv6-prefix-translation.patch \
           file://151-netfilter-flowtable-pppoe-peer.patch \
           file://160-bridge-switchdev-mdb-group.patch \
           file://161-bridge-multicast-egress-snapshot.patch \
           file://162-bridge-forward-path-forwarding-state.patch \
           file://163-bridge-fdb-forward-port-refresh.patch \
           file://170-ipv6-hop-limit-checksum-complete.patch \
           file://172-br_netfilter-label-hooks-and-count-changes.patch \
           file://173-netfilter-nft_flow_offload-skip-br_netfilter-frames.patch \
           file://174-netfilter-flowtable-carry-transit-esp-and-ip-in-ip.patch \
           file://175-netfilter-flowtable-conntrack-sees-carried-replies.patch \
           file://180-wireguard-fastpath.patch \
           file://185-netfilter-flowtable-neigh-resolution.patch \
           file://186-netfilter-flowtable-walk-latency.patch \
           file://187-netfilter-flowtable-closing-handback.patch \
          "
