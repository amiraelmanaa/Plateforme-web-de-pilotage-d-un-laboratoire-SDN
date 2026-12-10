#!/usr/bin/env python3
"""Sonde de debit TCP sans dependance (remplace iperf3 si absent).
  serveur : python3 netprobe.py serve PORT
  client  : python3 netprobe.py send IP PORT SECONDES   -> JSON {"mbps":..., "octets":..., "erreur":...}"""
import json
import socket
import sys
import threading
import time


def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)

    def vider(c):
        try:
            while c.recv(65536):
                pass
        except OSError:
            pass
        finally:
            c.close()
    while True:
        c, _ = s.accept()
        threading.Thread(target=vider, args=(c,), daemon=True).start()


def send(ip, port, secondes):
    buf, total, t0 = b"x" * 65536, 0, time.time()
    try:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        s.settimeout(2)
        s.connect((ip, port))
        s.settimeout(1)
        while time.time() - t0 < secondes:
            try:
                total += s.send(buf)
            except socket.timeout:
                continue
        s.close()
        err = None
    except OSError as e:
        err = str(e)
    dt = max(time.time() - t0, 1e-6)
    print(json.dumps({"mbps": round(total * 8 / dt / 1e6, 3), "octets": total, "secondes": round(dt, 2), "erreur": err}))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(int(sys.argv[2]))
    else:
        send(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]))
