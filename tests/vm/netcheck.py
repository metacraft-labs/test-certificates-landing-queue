"""The network a kind's sandbox allows, as the VM test checks it.

``closed``: the kind names no prefix, so neither another host nor the host's
loopback is reachable. ``open``: the kind names the other host's address
only, so that host is reachable and the loopback still is not. Exits 0 only
when every expectation holds; prints NET-DONE at the end.

Addresses match tests/vm/gate-user.nix.
"""

import socket
import sys


def reachable(host, port):
    try:
        with socket.create_connection((host, port), timeout=5):
            return True
    except OSError as error:
        print(f"{host}:{port} unreachable: {error}")
        return False


mode = sys.argv[1]
wanted = {("192.168.1.2", 8000): mode == "open", ("127.0.0.1", 8001): False}
wrong = 0
for (host, port), expected in wanted.items():
    got = reachable(host, port)
    print(f"{host}:{port} reachable={got} expected={expected}")
    wrong += got != expected
print("NET-DONE")
sys.exit(1 if wrong else 0)
