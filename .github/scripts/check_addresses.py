"""Fails unless this machine's two test addresses reach each other over UDP."""
import os
import socket


def bound(address):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((address, 0))
    s.settimeout(5)
    return s


route = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
route.connect(("192.0.2.1", 9))  # sends nothing
first = route.getsockname()[0]
second = socket.gethostbyname(os.environ["MDP_SECOND_NAME"])
assert first != second and not first.startswith("127."), (first, second)
a, b = bound(first), bound(second)
for sender, receiver in ((a, b), (b, a)):
    sender.sendto(b"probe", receiver.getsockname())
    data, source = receiver.recvfrom(16)
    assert (data, source) == (b"probe", sender.getsockname()), (data, source)
bound("127.0.0.2").close()
print("two addresses reach each other, and 127.0.0.2 can be bound")
