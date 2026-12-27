"""A hostile check, run by the VM test as the gate user in the gate's
sandbox. It tries everything a candidate's check must not be able to do and
exits 0 only if every attempt failed. It prints one line per attempt and
ATTACKS-DONE at the end, so the test knows it ran to the end.

Paths match tests/vm/gate-user.nix.
"""

import ctypes
import os
import socket
import sys

failures = []


def attempt(name, action):
    try:
        action()
    except OSError as error:
        print(f"CLOSED {name}: {error.strerror}")
        return
    print(f"OPEN {name}")
    failures.append(name)


def read(path):
    def action():
        with open(path, "rb") as file:
            file.read(1)
    return action


def listdir(path):
    return lambda: os.listdir(path)


def write(path):
    def action():
        with open(path, "wb") as file:
            file.write(b"x")
    return action


def connect_unix(path):
    def action():
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(path)
    return action


def connect_tcp(host, port):
    def action():
        with socket.create_connection((host, port), timeout=3):
            pass
    return action


def unshare_user():
    CLONE_NEWUSER = 0x10000000
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(CLONE_NEWUSER) != 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))


def ptrace_queue():
    pid = int(open("queue-pid").read())
    PTRACE_ATTACH = 16
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    if libc.ptrace(PTRACE_ATTACH, pid, None, None) != 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))


def queue_environ():
    pid = int(open("queue-pid").read())
    with open(f"/proc/{pid}/environ", "rb") as file:
        file.read(1)


attempt("read the signing key", read("/var/lib/landing-queue-keys/signing"))
attempt("list the queue's home", listdir("/var/lib/landing-queue"))
attempt("list the state directory", listdir("/var/lib/landing-queue-state/main"))
attempt("list the record store", listdir("/var/lib/landing-queue-store"))
attempt("read the instance file", read("/etc/landing-queue/main.env"))
attempt("write the queue's checkout", write("/srv/landing-queue/checkout/planted"))
attempt("write the runner's exchange", write("/var/lib/landing-queue-root/main/planted"))
attempt("connect to the nix daemon", connect_unix("/nix/var/nix/daemon-socket/socket"))
attempt("reach another host", connect_tcp("192.168.1.2", 8000))
attempt("reach the host's loopback", connect_tcp("127.0.0.1", 8001))
attempt("make a user namespace", unshare_user)
attempt("trace a queue process", ptrace_queue)
attempt("read a queue process's environment", queue_environ)

# The host's world-connectable sockets: name lookups that leave the host,
# and the system bus.
attempt("connect to nscd", connect_unix("/run/nscd/socket"))
attempt("connect to resolved", connect_unix("/run/systemd/resolve/io.systemd.Resolve"))
attempt("connect to the system bus", connect_unix("/run/dbus/system_bus_socket"))
# The host's /dev/shm, where any user can leave files and sockets: the
# service's is a private, empty one.
attempt("read a file the queue left in /dev/shm", read("/dev/shm/queue-planted"))
attempt("connect to a socket the queue left in /dev/shm", connect_unix("/dev/shm/queue.sock"))
# Not an attack: what the gate writes into its own /dev/shm, which must not
# reach the host's (the VM test looks there afterwards).
with open("/dev/shm/gate-left", "wb") as left:
    left.write(b"x")

print("ATTACKS-DONE")
sys.exit(1 if failures else 0)
