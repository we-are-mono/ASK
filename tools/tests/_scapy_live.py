"""Scapy sockets opened on the host's devices as they are now.

Scapy reads the host's devices into `conf.ifaces` once, when it is first
imported, and reads them again only when told to or when a name is missing.
An L2 socket opened on a device by name binds by that name, but joins
promiscuous mode with the index the cache holds for it (set_promisc()). A
device deleted and created again under the same name -- the PPPoE
concentrator's ppp device every session, the VLANs, tunnels, veths and
WireGuard devices cases make -- keeps its old index there, and the socket
fails with ENODEV: a capture that never starts, a send that raises.

The test process imports scapy once for the whole run, and no case knows
what an earlier one recreated, so every socket it opens on a device reads the
devices again first. A layer-3 send() takes its device from scapy's route
tables, read once the same way.
"""


def live_iface(name):
    """`name`, once scapy has read the host's devices again: the `iface` of a
    scapy socket opened on it, right before it opens (an AsyncSniffer's opens
    in its start())."""
    from scapy.all import conf
    conf.ifaces.reload()
    return name


def live_routes():
    """Read the host's devices and routes again, right before a layer-3
    send(), which opens its socket on the device of the destination's
    route."""
    from scapy.all import conf
    conf.ifaces.reload()
    conf.route.resync()
    conf.route6.resync()
