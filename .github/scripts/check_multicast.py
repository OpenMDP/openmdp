"""Fails unless two sockets of this machine reach each other over IPv4 multicast,
sent and joined as ref/mdp/src/lan.rs does it."""
import socket

GROUP = ("239.200.10.20", 50001)
route = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
route.connect(("192.0.2.1", 9))  # sends nothing
here = route.getsockname()[0]
receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
receiver.bind(GROUP)
receiver.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP[0]) + socket.inet_aton(here))
receiver.settimeout(5)
sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sender.bind((here, 0))
sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
sender.sendto(b"probe", GROUP)
data, source = receiver.recvfrom(16)
assert (data, source) == (b"probe", sender.getsockname()), (data, source)
print("multicast from this machine reaches it")
