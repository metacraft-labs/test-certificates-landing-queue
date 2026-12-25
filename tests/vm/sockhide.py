"""A listening Unix socket the socket sweep must find although its bind
name does not say where it is. Run as root in a transient service by the
gate-user VM test (case 12b); it binds, prints nothing, and waits.

    sockhide.py thread <path>    bound by a thread in a network namespace
                                 of its own, which stays alive
    sockhide.py orphan <path>    the same, but the thread then exits: no
                                 task is left in that namespace, only the
                                 socket, which this process holds
    sockhide.py rename <bound> <path>
                                 bound at <bound>, then renamed to <path>

Each socket file is made mode 0666, so the gate user could connect to it
from outside the sandbox (the test's anti-vacuity check).
"""

import os
import signal
import socket
import sys
import threading

held = []


def bind(path: str) -> None:
    listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listening.bind(path)
    os.chmod(path, 0o666)
    listening.listen()
    held.append(listening)


def in_own_namespace(path: str, stay: bool) -> None:
    ready = threading.Event()

    def run() -> None:
        # unshare(2) moves only the calling thread into the new namespace.
        os.unshare(os.CLONE_NEWNET)
        bind(path)
        ready.set()
        if stay:
            threading.Event().wait()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    if not ready.wait(10):
        sys.exit("the thread did not bind")
    if not stay:
        thread.join()


def main() -> None:
    mode = sys.argv[1]
    if mode in ("thread", "orphan"):
        in_own_namespace(sys.argv[2], stay=mode == "thread")
    elif mode == "rename":
        bind(sys.argv[2])
        os.rename(sys.argv[2], sys.argv[3])
    else:
        sys.exit(f"unknown mode {mode}")
    signal.pause()


if __name__ == "__main__":
    main()
