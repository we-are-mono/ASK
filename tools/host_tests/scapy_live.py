"""A scapy socket opened through _scapy_live finds a device as it is now,
though scapy read the host's devices and routes before that device was
deleted and created again.

No socket is opened. The host's devices and IPv4 routes are stood in for
behind scapy's own interface cache and route table, and the device a socket
would join is read off set_promisc(), which a scapy L2 socket calls by name
as it opens (promiscuous is scapy's default), with the index the cache holds
for that name.
"""
import struct
from types import SimpleNamespace

import pytest
from scapy.all import IP, conf
from scapy.arch.linux import set_promisc
from scapy.interfaces import InterfaceProvider, NetworkInterface, NetworkInterfaceDict
from scapy.route import Route
from scapy.route6 import Route6
from scapy.utils import atol, itom

from _scapy_live import live_iface, live_routes

DUT = "192.0.2.1"


@pytest.fixture
def host(monkeypatch):
    """The devices (name: index) and IPv4 routes scapy reads, empty until a
    case fills them and has scapy read them, as importing it does."""
    host = SimpleNamespace(devices={}, routes=[])

    class Kernel(InterfaceProvider):
        name = "stand-in"

        def load(self):
            return {name: NetworkInterface(self, {"name": name, "network_name": name,
                                                  "description": name, "index": index})
                    for name, index in host.devices.items()}

    class Interfaces(NetworkInterfaceDict):
        def load_confiface(self):
            """conf.iface, the default device, stays the real host's."""

    interfaces = Interfaces()
    interfaces.register_provider(Kernel)
    monkeypatch.setattr(conf, "ifaces", interfaces)
    monkeypatch.setattr("scapy.arch.read_routes", lambda: list(host.routes))
    monkeypatch.setattr("scapy.route6.read_routes6", list)
    monkeypatch.setattr(conf, "route", Route())
    monkeypatch.setattr(conf, "route6", Route6())
    return host


def joined(device):
    """The index scapy joins promiscuous mode on, opening a socket on `device`."""
    calls = []

    class Socket:
        def setsockopt(self, level, option, value):
            calls.append(struct.unpack_from("I", value)[0])

    set_promisc(Socket(), device)
    return calls[0]


def toward_dut(device):
    """Scapy's IPv4 route to the DUT's subnet, directly connected on `device`."""
    return atol("192.0.2.0"), itom(24), "0.0.0.0", device, "192.0.2.2", 0


def test_a_socket_opened_by_name_joins_the_recreated_device(host):
    host.devices["ppp0"] = 8695
    conf.ifaces.reload()
    host.devices["ppp0"] = 8696
    assert joined("ppp0") == 8695, "the stand-in does not model scapy's cached index"
    assert joined(live_iface("ppp0")) == 8696


def test_a_layer3_send_takes_the_device_its_route_now_names(host):
    host.devices.update({"wan0": 3, "wan1": 4})
    host.routes = [toward_dut("wan0")]
    conf.ifaces.reload()
    conf.route.resync()
    # The route moves to wan1, deleted and created again meanwhile.
    host.devices["wan1"] = 9001
    host.routes = [toward_dut("wan1")]
    assert IP(dst=DUT).route()[0] == "wan0", "the stand-in does not model scapy's cached route"
    live_routes()
    # send() opens its socket on the device of the destination's route.
    device = IP(dst=DUT).route()[0]
    assert device == "wan1"
    assert joined(device) == 9001
