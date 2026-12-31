"""Check managed UDP verdicts over a veth pair in the disposable guest."""

import select
import socket
import sys
import time
from pathlib import Path


def serve():
    socks = []
    for port in (18200, 18201):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("10.222.0.254", port))
        socks.append(sock)
    print("READY")
    while True:
        for sock in select.select(socks, [], [])[0]:
            data, addr = sock.recvfrom(256)
            print(data.decode("ascii"))
            sock.sendto(data, addr)


def check():
    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.bind(("10.222.0.1", 38200))
    client.settimeout(2)

    def probe(port, msg):
        client.sendto(msg, ("10.222.0.254", port))
        assert client.recvfrom(256)[0] == msg

    probe(18200, b"before")
    rules = Path("/tmp/tw-e2e/watch_nfq/rules.conf")
    tmp = rules.with_suffix(".tmp")
    tmp.write_text("@evict_existing true\n10 deny-udp drop enforce udp 18200\n")
    tmp.replace(rules)
    log = Path("/tmp/tw-e2e/s6-nft.log")
    for _ in range(80):
        if "WATCH_POLICY rules=1 default=allow evict=true evicted=0" in log.read_text():
            break
        time.sleep(0.1)
    else:
        raise AssertionError(log.read_text())
    try:
        probe(18200, b"blocked")
    except TimeoutError:
        pass
    else:
        raise AssertionError("stale UDP allow after NFQUEUE policy update")
    probe(18201, b"control")


if __name__ == "__main__":
    {"serve": serve, "check": check}[sys.argv[1]]()
