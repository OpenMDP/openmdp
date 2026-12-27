"""Fails unless two sockets of this machine reach each other over IPv4 multicast,
sent and joined as ref/mdp/src/lan.rs does it."""
import os
import socket

route = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
route.connect(("192.0.2.1", 9))  # sends nothing
here = route.getsockname()[0]
good = {}
for named in (False, True):  # without and with the sending interface named
    group, port = "239.200.10.20", 50001 + named
    try:
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind((group, port))
        receiver.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(here))
        receiver.settimeout(3)
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sender.bind((here, 0))
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        if named:
            sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(here))
        sender.sendto(b"probe", (group, port))
        good[named] = receiver.recvfrom(16) == (b"probe", sender.getsockname())
        print(f"interface named: {named}, user {os.geteuid()}, from {here}: {'arrived' if good[named] else 'something else arrived'}")
    except OSError as error:
        good[named] = False
        print(f"interface named: {named}, user {os.geteuid()}, from {here}: {error!r}")
raise SystemExit(0 if good[False] else 1)
