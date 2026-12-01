# devmem: read and write device registers and FMAN MURAM (the microcode's
# parameter blocks) on the test image, where there is nothing else to do it.
#
# udhcpc sends its unicast renew from the socket it listens on (A444). 1.37.0
# sent it from a socket of its own, bound to the lease address and connected
# to the server: an ACK that arrived before that socket's close() was queued
# on it and dropped with it, and the renewal waited for a broadcast rebind or
# a retry half the remaining lease later. Not upstream yet; the patch fixes
# udhcpc6's copy of the same send path too.
FILESEXTRAPATHS:prepend := "${THISDIR}/${PN}:"

SRC_URI += "file://devmem.cfg \
            file://0001-udhcpc-send-the-unicast-renew-from-the-listening-socket.patch \
           "
