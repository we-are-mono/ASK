"""IPsec classifier keys match the physical and SEC port layouts."""

from ask_orch.process import run_process
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import xml.etree.ElementTree as ET

from _host_qos_lifecycle import (function)

ROOT = Path(__file__).resolve().parents[2]
FIELDS = {"ethernet.src": 6, "ethernet.dst": 6, "ethernet.type": 2,
          "ipv4.src": 4, "ipv4.dst": 4, "ipv4.nextp": 1,
          "ipv6.src": 16, "ipv6.dst": 16, "ipv6.nexthdr": 1,
          "tcp.sport": 2, "tcp.dport": 2, "udp.sport": 2, "udp.dport": 2,
          "ipsec_esp.spi": 4, "vlan.tci": 2}


def test_offline_port_keys(tmp_path):
    tree = ET.parse(ROOT / 'config/pcd/cdx_pcd.xml').getroot()
    policy = tree.find("policy[@name='cdx_port_of2_policy']")
    names = [ref.get('name') for ref in policy.findall('dist_order/distributionref')]
    assert len(names) == 7 and names[-1] == 'cdx_sec_ethernet_dist'
    assert len(tree.findall('distribution')) == 21
    for name in names:
        assert name.startswith('cdx_sec_')
        dist = tree.find(f"distribution[@name='{name}']")
        extracts = dist.findall("key/nonheader")
        fields = [ref.get('name') for ref in dist.findall('key/fieldref')]
        table = dist.find('action').get('name')
        size = int(tree.find(f"classification[@name='{table}']/key/hashtable").get('keysize'))
        assert size == 1 + sum(FIELDS[field] for field in fields) + sum(int(e.get('size')) for e in extracts)
        if name != names[-1]:
            assert not extracts and 'vlan.tci' not in fields
    for other in tree.findall('policy'):
        if other is not policy:
            assert not any(ref.get('name') in names for ref in other.findall('dist_order/distributionref'))
    header = (ROOT / 'cdx/cdx_dpa_ipsec.h').read_text()
    helpers = header[header.index('static inline void cdx_ipsec_vlan_tag'):
                     header.index('int cdx_ipsec_delete_fp_entry')]
    helpers = helpers.replace('uint32_t cdx_ipsec_key_tag_of(PSAEntry sa);', '')
    source = tmp_path / 'sec_tag.c'
    source.write_text('''#include <stdint.h>
#include <string.h>
#include <assert.h>
''' + helpers + '''
int main(void) {
    uint8_t stamp[4];
    cdx_ipsec_vlan_tag(stamp, 0x345);
    assert(!memcmp(stamp, "\\x81\\x00\\x03\\x45", 4));
}
''')
    binary = tmp_path / 'sec_tag'
    run_process([os.environ.get('HOSTCC', 'cc'), '-Wall', '-Wextra', '-Werror',
                    '-fsanitize=address,undefined', '-fno-pie', '-no-pie',
                    str(source), '-o', str(binary)], check=True)
    run_process([str(binary)], check=True)


def test_soft_parser_scope():
    tree = ET.parse(ROOT / 'config/pcd/cdx_sp.xml').getroot()
    pppoe = tree.find("protocol[@name='pppoeschema']/execute-code/before/if")
    assert pppoe.get('expr') == '$logicalportid != 9'
    vlan = tree.find("protocol[@name='vlanschema']/execute-code/before/if")
    assert vlan.get('expr').startswith('($logicalportid == 9) and ')
    # A TTL or hop limit of 1 or 0 sends a frame to the CPU, before any
    # forwarding entry could pass it on expired -- except, on the IPsec
    # offline port, ESP its fixed header names: SEC's output for an outbound
    # SA, which leaves as the packet's own and is freed if it is excepted.
    for schema, limit, protocol in (('ipv4schema', 'ipv4.ttl', 'ipv4.nextp'),
                                    ('ipv6schema', 'ipv6.hop', 'ipv6.nexthdr')):
        checks = tree.findall(f"protocol[@name='{schema}']/execute-code/before/if")
        assert checks[0].get('expr') == (f'({limit} == 1 or {limit} == 0) and '
                                         f'($logicalportid != 9 or {protocol} != 0x32)'), schema
    # IPv4 options and an IPv6 hop-by-hop header are Linux's, whatever the
    # protocol behind them: its flowtable forwards neither, and its stack
    # drops source routes, answers Parameter Problem for options that do not
    # parse and acts on every hop-by-hop option (A369). The header length is
    # compared first, the one compare other IPv4 frames pay. On the IPsec
    # offline port, IPv4 ESP is SEC's output, which keeps a transport
    # packet's options, and decrypted packets are checked; IPv6 is spared
    # there whole, SEC's transport output keeping hop-by-hop options ahead of
    # ESP with the fixed header naming them (cdx_sec_esp6_dist).
    options = tree.findall("protocol[@name='ipv4schema']/execute-code/before/if")[1]
    assert options.get('expr') == ('ipv4.hlen != 5 and ($logicalportid != 9 or '
                                   'ipv4.nextp != 0x32)')
    ipv6_checks = tree.findall("protocol[@name='ipv6schema']/execute-code/before/if")
    hop_by_hop = ipv6_checks[1]
    assert hop_by_hop.get('expr') == 'ipv6.nexthdr == 0x00 and $logicalportid != 9'
    # Destination options alone are not punted: ip6tnl's encapsulation limit
    # puts them on every 4o6 frame, which the strip carries. Only the outer CE
    # check names them.
    assert [check.get('expr') for check in ipv6_checks if '0x3c' in check.get('expr')] == [
        '($FW[10:2]) == 3 and $logicalportid lt 9 and (ipv6.nexthdr == 0x04 or ipv6.nexthdr == 0x3c)']
    # Each of those, and IKE on the NAT-T port, leaves the parse unconfirmed
    # with $hpnia the BMI's enqueue and $nia as it was, so the frame meets the
    # punt meter on a lookup's miss. An enqueue in $nia goes from the parser
    # straight to the CPU, past every lookup and the meter (A370).
    natt = next(check for check in tree.findall("protocol[@name='udpschema']/execute-code/before/if")
                if '0x1194' in check.get('expr')).find("if-true/if")
    assert natt.get('expr') == '($FW[64:32] bitwand 0xFFFFFFFF) == 0x00000000'
    for punt in [*(tree.findall(f"protocol[@name='{schema}']/execute-code/before/if")[0]
                   for schema in ('ipv4schema', 'ipv6schema')), options, hop_by_hop, natt]:
        assigned = {a.get('name'): a.get('value') for a in punt.findall("if-true/assign-variable")}
        assert assigned == {'$hpnia': '0x500002'}, (punt.get('expr'), assigned)
        assert punt.find("if-true/action").get('confirm') == 'no', punt.get('expr')
    # A tunnel frame under an outer CE goes to Linux, which applies RFC 6040's
    # decapsulation, from the receive ports, where the strips are (A372): 6o4,
    # and 4o6 with or without the destination options of an encapsulation limit.
    # The 6o4 check sits inside the branch that already names IPv6 next, and
    # the 4o6 one asks for CE first, so other frames pay one compare at most.
    branch = tree.find("protocol[@name='ipv4schema']/execute-code/before/"
                       "if[@expr='ipv4.nextp == 0x29']/if-true")
    # Ahead of the hand-over to the IPv6 header, where it runs at all.
    assert [child.tag for child in branch] == ['if', 'action'], branch
    assert branch[1].get('nextproto') == 'ipv6', branch[1].attrib
    ce = {'ipv4schema': branch[0],
          'ipv6schema': next(check for check in
                             tree.findall("protocol[@name='ipv6schema']/execute-code/before/if")
                             if check.get('expr').startswith('($FW[10:2])'))}
    assert ce['ipv4schema'].get('expr') == '($FW[14:2]) == 3 and $logicalportid lt 9'
    assert ce['ipv6schema'].get('expr') == ('($FW[10:2]) == 3 and $logicalportid lt 9 and '
                                            '(ipv6.nexthdr == 0x04 or ipv6.nexthdr == 0x3c)')
    for punt in ce.values():
        assigned = {a.get('name'): a.get('value') for a in punt.findall("if-true/assign-variable")}
        assert assigned == {'$hpnia': '0x500002'}, (punt.get('expr'), assigned)
        assert punt.find("if-true/action").get('confirm') == 'no', punt.get('expr')


# KeyGen's known-field bits (fm_kg.h). A scheme's key carries its known fields
# in descending bit order, whatever order the distribution lists them in. The
# protocol byte of the fixed IP header is PTYPE1; for IPv6, header_index="last"
# reads the last header's next header instead, IPPID, which names ESP behind
# extension headers.
KEYGEN_BITS = {("ipv4.dst", None): 0x80000, ("ipv6.dst", None): 0x80000,
               ("ipv4.nextp", None): 0x40000, ("ipv6.nexthdr", None): 0x40000,
               ("ipsec_esp.spi", None): 0x200, ("ipv6.nexthdr", "last"): 0x80}


def key_order(tree, distribution):
    refs = tree.findall(f"distribution[@name='{distribution}']/key/fieldref")
    return [name for name, _ in sorted(((ref.get("name"), ref.get("header_index")) for ref in refs),
                                       key=lambda field: -KEYGEN_BITS[field])]


def test_esp_keys_follow_each_table_s_key_order(tmp_path):
    """An SA's ESP key carries its fields in the order KeyGen extracts them for
    the table the SA's entry lives in: an inbound SA's on the physical ports,
    an outbound SA's on the IPsec offline port. The offline port classifies
    SEC's output by the last next header, which is ESP however many extension
    headers a transport-mode packet keeps ahead of it; the fixed header's
    would name the first extension header, and the frame would miss."""
    tree = ET.parse(ROOT / "config/pcd/cdx_pcd.xml").getroot()
    sec6 = {ref.get("name"): ref.get("header_index")
            for ref in tree.findall("distribution[@name='cdx_sec_esp6_dist']/key/fieldref")}
    assert sec6["ipv6.nexthdr"] == "last", sec6
    common = (ROOT / "cdx/cdx_common.h").read_text()
    control = (ROOT / "cdx/control_ipsec.h").read_text()
    source = tmp_path / "esp_key.c"
    source.write_text(r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define DPA_PACKED __attribute__((packed))
#define PROTO_IPV4 4
#define IPPROTOCOL_ESP 50
""" + common[common.index("struct ipv4_tcpudp_key{"):
             common.index("#define MAX_KEY_SIZE")]
        + "\n".join(re.findall(r"^#define CDX_DPA_IPSEC_(?:IN|OUT)BOUND\s.*$", control, re.M))
        + r"""
typedef struct {
    int family, direction;
    struct { uint32_t spi; struct { uint32_t a6[4]; } daddr; } id;
} SAEntry, *PSAEntry;
struct en_exthash_tbl_entry { struct { uint8_t key[64]; } hashentry; };
""" + function((ROOT / "cdx/cdx_dpa_ipsec.c").read_text(), "fill_ipsec_key_info")
        + r"""
int main(void) {
    for (int family = 4; family <= 6; family += 2) {
        for (int inbound = 1; inbound >= 0; inbound--) {
            SAEntry sa = {.family = family, .direction = inbound ?
                CDX_DPA_IPSEC_INBOUND : CDX_DPA_IPSEC_OUTBOUND};
            struct en_exthash_tbl_entry entry;
            for (int i = 0; i < 16; i++)
                ((uint8_t *)sa.id.daddr.a6)[i] = i + 17;
            memcpy(&sa.id.spi, "\xa9\x00\x00\x01", 4);
            memset(&entry, 0xa5, sizeof(entry));
            int size = fill_ipsec_key_info(&sa, &entry, 7);
            assert(size > 0 && size < 64 && entry.hashentry.key[size] == 0xa5);
            for (int i = 0; i < size; i++) printf("%02x", entry.hashentry.key[i]);
            puts("");
        }
    }
}
""")
    binary = tmp_path / "esp_key"
    run_process([os.environ.get("HOSTCC", "cc"), "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
                    str(source), "-o", str(binary)], check=True)
    actual = subprocess.check_output([str(binary)], text=True).splitlines()
    values = {"ipv4.dst": bytes(range(17, 21)), "ipv6.dst": bytes(range(17, 33)),
              "ipv4.nextp": b"\x32", "ipv6.nexthdr": b"\x32", "ipsec_esp.spi": b"\xa9\x00\x00\x01"}
    expected = [(b"\x07" + b"".join(values[field] for field in key_order(tree, table))).hex()
                for table in ("cdx_esp4_dist", "cdx_sec_esp4_dist", "cdx_esp6_dist", "cdx_sec_esp6_dist")]
    assert actual == expected


def test_natt_keys_match_the_physical_and_sec_tables(tmp_path):
    common = (ROOT / "cdx/cdx_common.h").read_text()
    control = (ROOT / "cdx/control_ipsec.h").read_text()
    ioctl = (ROOT / "cdx/cdx_ioctl.h").read_text()
    source = tmp_path / "natt_key.c"
    source.write_text(r"""
#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define DPA_PACKED __attribute__((packed))
#define cpu_to_be16 htons
#define PROTO_IPV4 4
""" + common[common.index("struct ipv4_tcpudp_key{"):
             common.index("#define MAX_KEY_SIZE")]
        + "\n".join(re.findall(r"^#define CDX_UNICAST\w*KEY_SIZE\s.*$", ioctl, re.M)) + "\n"
        + "\n".join(re.findall(r"^#define CDX_DPA_IPSEC_(?:IN|OUT)BOUND\s.*$", control, re.M))
        + r"""
typedef struct {
    int family, direction;
    struct { uint32_t saddr[4]; struct { uint32_t a6[4]; } daddr; } id;
    struct { uint16_t sport, dport; } natt;
} SAEntry, *PSAEntry;
struct en_exthash_tbl_entry { struct { uint8_t key[64]; } hashentry; };
""" + function((ROOT / "cdx/cdx_dpa_ipsec.c").read_text(), "fill_natt_key_info")
        + r"""
int main(void) {
    for (int family = 4; family <= 6; family += 2) {
        for (int inbound = 0; inbound <= 1; inbound++) {
            SAEntry sa = {.family = family, .direction = inbound ?
                CDX_DPA_IPSEC_INBOUND : CDX_DPA_IPSEC_OUTBOUND, .natt = {4500, 31000}};
            struct en_exthash_tbl_entry entry;
            for (int i = 0; i < 16; i++) {
                ((uint8_t *)sa.id.saddr)[i] = i + 1;
                ((uint8_t *)sa.id.daddr.a6)[i] = i + 17;
            }
            memset(&entry, 0xa5, sizeof(entry));
            int size = fill_natt_key_info(&sa, &entry, 7);
            assert(size > 0 && size < 64 && entry.hashentry.key[size] == 0xa5);
            for (int i = 0; i < size; i++) printf("%02x", entry.hashentry.key[i]);
            puts("");
        }
    }
}
""")
    binary = tmp_path / "natt_key"
    run_process([os.environ.get("HOSTCC", "cc"), "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
                    str(source), "-o", str(binary)], check=True)
    actual = subprocess.check_output([str(binary)], text=True).splitlines()
    expected = []
    schemes = sec_tuple_schemes()
    for family, address_size, guard_size in ((4, 4, 42), (6, 16, 17)):
        source, destination = bytes(range(1, address_size + 1)), bytes(range(17, 17 + address_size))
        ports = struct.pack("!HH", 4500, 31000)
        # An outbound root matches SEC's output on the offline port, in the
        # UDP table decrypted flows share: the ports, then the first IP
        # header's protocol, which for that one-header packet is UDP's.
        outbound = b"\x07" + source + destination + ports + b"\x11"
        assert outbound == frame_key(schemes[family, 17],
                                     [Header(family, source, destination, 17)], ports, 7)
        expected.extend((outbound, b"\x07" + source + destination + ports + b"\x11" + bytes(guard_size)))
    assert actual == [key.hex() for key in expected]


# The IPsec offline port's TCP and UDP schemes (cdx_pcd_model.json). Their known
# fields take KeyGen's bits (fm_kg.h) for the header index each names: the last
# IP header's addresses (IPSRC2, IPDST2), protocol (PTYPE2; for IPv6 IPPID, the
# protocol its extension headers end in) and the transport ports. The key
# carries them in descending bit order behind the port id, the generic bytes
# after them.
TUPLE_BITS = {"NET_HEADER_FIELD_IPv4_SRC_IP": 0x8000, "NET_HEADER_FIELD_IPv6_SRC_IP": 0x8000,
              "NET_HEADER_FIELD_IPv4_DST_IP": 0x4000, "NET_HEADER_FIELD_IPv6_DST_IP": 0x4000,
              "NET_HEADER_FIELD_IPv4_PROTO": 0x2000, "NET_HEADER_FIELD_IPv6_NEXT_HDR": 0x80,
              "NET_HEADER_FIELD_TCP_PORT_SRC": 0x4, "NET_HEADER_FIELD_UDP_PORT_SRC": 0x4,
              "NET_HEADER_FIELD_TCP_PORT_DST": 0x2, "NET_HEADER_FIELD_UDP_PORT_DST": 0x2}


class Header:
    """One IP header of a decrypted packet: its family, addresses, the protocol
    its fixed header names and, for IPv6, the one its extension headers end in."""

    def __init__(self, family, source, destination, protocol, carried=None):
        self.family, self.source, self.destination = family, source, destination
        self.protocol = protocol
        self.carried = protocol if carried is None else carried


def sec_tuple_schemes():
    model = json.loads((ROOT / "tools/host_tests/golden/cdx_pcd_model.json").read_text())
    schemes = {}
    for scheme in model["schemes"]:
        if match := re.fullmatch(r"cdx_sec_(tcp|udp)([46])_dist", scheme["name"]):
            table = scheme["name"].replace("_dist", "_cc")
            scheme = dict(scheme, key_size={t["key_size"] for t in model["tables"]
                                            if t["name"] == table}.pop())
            schemes[int(match[2]), 6 if match[1] == "tcp" else 17] = scheme
    assert len(schemes) == 4, schemes
    return schemes


def frame_key(scheme, headers, ports, portid=9):
    """The key the scheme builds for a packet SEC hands the offline port, as
    `headers`, outermost first, with the transport `ports` behind the last.

    A generic extract of the IPv4 or IPv6 header with index 1 reads the first
    IP header only when it is of that family; otherwise it takes the scheme's
    zero default. That is what the physical ports' tunnel keys rely on: a 6o4
    or 4o6 strip entry's key has zero there and the tunnel's outer protocol in
    the other family's byte (fill_tunnel_key_proto()), and matches."""
    first, last = headers[0], headers[-1]
    values = {"SRC_IP": last.source, "DST_IP": last.destination,
              "PROTO": bytes([last.protocol]), "NEXT_HDR": bytes([last.carried]),
              "PORT_SRC": ports[:2], "PORT_DST": ports[2:]}
    key = bytes([portid])
    for extract in sorted(scheme["extracts"], key=lambda e: -TUPLE_BITS[e["field"]]):
        if extract["hdr"] in ("HEADER_TYPE_IPv4", "HEADER_TYPE_IPv6"):
            assert extract["index"] == "e_FM_PCD_HDR_INDEX_LAST", extract
        key += values[re.fullmatch(r"NET_HEADER_FIELD_(?:IPv4|IPv6|TCP|UDP)_(\w+)",
                                   extract["field"])[1]]
    for header, offset, size in scheme.get("generic", []):
        family = {"HEADER_TYPE_IPv4": 4, "HEADER_TYPE_IPv6": 6}[header]
        assert (offset, size) == ((9, 1) if family == 4 else (6, 1)), scheme["generic"]
        key += bytes([first.protocol if first.family == family else 0])
    return key


def test_decrypted_frames_key_their_first_header(tmp_path):
    """A decrypted flow's entry on the IPsec offline port holds the key its
    scheme builds for the flow's own packet -- one IP header naming TCP or UDP
    -- and no other: a packet carrying the flow's header behind a second IP
    header (IPv4 or IPv6 in IPv4 or IPv6, GRE between) or behind an IPv6
    extension header keys differently, so it misses the entry and goes to
    Linux, which judges the header it is addressed by (A473). The scheme, not
    the entry, decides that: an entry for the flow's tuple exists either way.

    The entry key is the one the insert builds (fill_flow_key()): for a
    decrypted direction the offline port's layout, for the same flow received
    on a physical port that port's, with its tunnel and session fields."""
    common = (ROOT / "cdx/cdx_common.h").read_text()
    fe = (ROOT / "cdx/fe.h").read_text()
    encoder = (ROOT / "cdx/cdx_ehash.c").read_text()
    tables = (ROOT / "sdk/linux/drivers/net/ethernet/freescale/sdk_fman/inc/Peripherals/"
              "fm_eh_types.h").read_text()
    source = tmp_path / "decrypted_key.c"
    source.write_text(r"""
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define DPA_PACKED __attribute__((packed))
#define DPA_ERROR(...) fprintf(stderr, __VA_ARGS__)
#define cpu_to_be16 htons
#define ETHER_ADDR_LEN 6
#define FFTYPE_IPV6 0x02
typedef uint8_t U8;
typedef uint16_t U16;
typedef uint32_t U32;
typedef uint16_t __be16;
""" + "\n".join(re.findall(r"^#define\s+(?:IPPROTOCOL_\w+|IS_IPV6_FLOW\(pEntry\))\s.*$", fe, re.M))
        + "\n" + common[common.index("struct ipv4_tcpudp_key{"):common.index("#define MAX_KEY_SIZE")]
        + "\n" + re.search(r"enum \{[^}]*\};", tables).group()
        + r"""
typedef struct {
    U16 Sport, Dport;
    U8 proto;
    union {
        struct { U32 Saddr_v4, Daddr_v4; };
        struct { U32 Saddr_v6[4], Daddr_v6[4]; };
    };
    U8 fftype;
} CtEntry, *PCtEntry;
struct cdx_l2_encap {
    U8 ingress_pppoe;
    U16 ingress_session_id;
    U8 ingress_session_mac[ETHER_ADDR_LEN];
    struct cdx_tunnel_encap { U8 present; U8 header[40]; } ingress_tunnel;
};
/* What fill_flow_key() reads of the insert's state. */
struct ins_entry_info {
    uint32_t tbl_type, port_id;
    struct { uint8_t ipsec_inbound_flow:1; } l3_info;
};
""" + function(encoder, "fill_key_info") + function(encoder, "fill_tunnel_key_proto")
        + function(encoder, "fill_tunnel_key") + function(encoder, "fill_tuple_tail")
        + function(encoder, "fill_session_key") + function(encoder, "routed_tuple_table")
        + function(encoder, "fill_flow_key")
        + r"""
int main(void) {
    for (int family = 4; family <= 6; family += 2) {
        for (int proto = 6; proto <= 17; proto += 11) {
            CtEntry entry = {.Sport = htons(40000), .Dport = htons(443), .proto = proto,
                             .fftype = family == 6 ? FFTYPE_IPV6 : 0};
            for (int i = 0; i < 16; i++) {
                ((uint8_t *)entry.Saddr_v6)[i] = i + 1;
                ((uint8_t *)entry.Daddr_v6)[i] = i + 17;
            }
            if (family == 4) {
                memcpy(&entry.Saddr_v4, "\x01\x02\x03\x04", 4);
                memcpy(&entry.Daddr_v4, "\x11\x12\x13\x14", 4);
            }
            /* The decrypted direction, on the offline port (9), then the
             * same flow received on a physical port (7), unencapsulated. */
            for (int decrypted = 1; decrypted >= 0; decrypted--) {
                struct ins_entry_info info = {
                    .tbl_type = family == 4 ? (proto == 6 ? IPV4_TCP_TABLE : IPV4_UDP_TABLE)
                                            : (proto == 6 ? IPV6_TCP_TABLE : IPV6_UDP_TABLE),
                    .port_id = decrypted ? 9 : 7,
                    .l3_info.ipsec_inbound_flow = decrypted,
                };
                uint8_t key[128];

                memset(key, 0xa5, sizeof(key));
                unsigned int size = fill_flow_key(&entry, NULL, &info, key);
                assert(size > 0 && size < sizeof(key) && key[size] == 0xa5);
                for (unsigned int i = 0; i < size; i++) printf("%02x", key[i]);
                puts("");
            }
        }
    }
}
""")
    binary = tmp_path / "decrypted_key"
    run_process([os.environ.get("HOSTCC", "cc"), "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-pie", "-no-pie",
                 str(source), "-o", str(binary)], check=True)
    entries = iter(subprocess.check_output([str(binary)], text=True).splitlines())
    schemes = sec_tuple_schemes()
    model = json.loads((ROOT / "tools/host_tests/golden/cdx_pcd_model.json").read_text())
    physical = {t["name"]: t["key_size"] for t in model["tables"]}
    ports = struct.pack("!HH", 40000, 443)
    a = {4: bytes(range(1, 5)), 6: bytes(range(1, 17))}
    b = {4: bytes(range(17, 21)), 6: bytes(range(17, 33))}
    # The off-selector source of the attack's own header, in each family.
    x = {4: bytes([192, 0, 2, 7]), 6: bytes.fromhex("20010db8" + "00" * 11 + "07")}
    for family in (4, 6):
        for proto in (6, 17):
            entry, received = (bytes.fromhex(next(entries)) for _ in range(2))
            scheme = schemes[family, proto]
            flow = Header(family, a[family], b[family], proto)
            assert len(entry) == scheme["key_size"], (family, proto, entry.hex())
            assert entry == frame_key(scheme, [flow], ports), (family, proto, entry.hex())
            # On a physical port the protocol opens the tunnel fields, zero
            # for a native frame, as do the PPPoE ones after them.
            size = physical[f"cdx_{'tcp' if proto == 6 else 'udp'}{family}_cc"]
            native = b"\x07" + a[family] + b[family] + ports + bytes([proto])
            assert received == native + bytes(size - len(native)), (family, proto, received.hex())
            aliases = {f"{family}in{outer}": [Header(outer, x[outer], b[outer],
                                                     4 if family == 4 else 41), flow]
                       for outer in (4, 6)}
            aliases[f"{family}-in-gre"] = [Header(4, x[4], b[4], 47), flow]
            if family == 6:
                for name, extension in (("hop-by-hop", 0), ("routing", 43), ("fragment", 44),
                                        ("destination-options", 60)):
                    aliases[name] = [Header(6, a[6], b[6], extension, proto)]
            for name, headers in aliases.items():
                assert frame_key(scheme, headers, ports) != entry, (
                    f"a decrypted {name} packet keys as the flow's entry", family, proto)
