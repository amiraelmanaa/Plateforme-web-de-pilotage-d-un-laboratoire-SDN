"""Outils de mesure dans le banc Mininet en cours d'execution (VM uniquement).
Les commandes sont lancees dans les hotes via mnexec, comme scripts/run_scenarios.py."""
import json
import os
import re
import statistics
import subprocess
import time

ICI = os.path.dirname(os.path.abspath(__file__))
NETPROBE = os.path.join(ICI, "netprobe.py")
IP = {"h1": "10.0.2.20", "h2": "10.0.2.10", "h3": "10.0.1.15", "h4": "10.0.2.30",
      "h5": "10.0.3.10", "h6": "10.0.3.21", "h7": "10.0.3.22", "h8": "10.0.1.11", "h9": "10.0.1.12"}
_SUDO = [] if os.geteuid() == 0 else ["sudo", "-n"]


def pid(hote):
    r = subprocess.run(["pgrep", "-f", rf"^bash --norc --noediting -is mininet:{hote}$"], capture_output=True, text=True)
    p = r.stdout.split()
    if len(p) != 1:
        raise RuntimeError("Hote %s introuvable : la topologie Mininet est-elle demarree ?" % hote)
    return p[0]


def cmd(hote, args, timeout=30):
    return subprocess.run(_SUDO + ["mnexec", "-a", pid(hote)] + args, capture_output=True, text=True, timeout=timeout)


def popen(hote, args):
    return subprocess.Popen(_SUDO + ["mnexec", "-a", pid(hote)] + args, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True)


def ping(src, dst, n=10, intervalle=0.2):
    """Retourne {perte, rtts, p95_ms}. Perte en fraction [0, 1]."""
    r = cmd(src, ["ping", "-n", "-c", str(n), "-i", str(intervalle), "-W", "1", IP.get(dst, dst)],
            timeout=n * intervalle + 10)
    rtts = [float(x) for x in re.findall(r"time=([\d.]+)", r.stdout)]
    perte = 1 - len(rtts) / n
    p95 = sorted(rtts)[max(0, int(round(0.95 * len(rtts))) - 1)] if rtts else None
    return {"perte": round(perte, 3), "rtts": rtts, "p95_ms": p95,
            "moy_ms": round(statistics.mean(rtts), 3) if rtts else None}


def http_dispo(src, dst, n=5, port=8000):
    ok = 0
    for _ in range(n):
        r = cmd(src, ["curl", "-s", "-o", "/dev/null", "-m", "2", "-w", "%{http_code}",
                      "http://%s:%d/" % (IP.get(dst, dst), port)], timeout=5)
        ok += r.stdout.strip() == "200"
    return round(ok / n, 3)


def debit(src, dst, secondes=3, port=5001):
    r = cmd(src, ["python3", NETPROBE, "send", IP.get(dst, dst), str(port), str(secondes)], timeout=secondes + 10)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        return {"mbps": 0.0, "erreur": r.stderr.strip() or "sortie illisible"}


def premier_echec_ping(src, dst, duree=3.0, intervalle=0.05):
    """Ping rapide horodate : retourne l'instant absolu (epoch, s) de la 1re reponse manquante, ou None."""
    n = int(duree / intervalle)
    r = cmd(src, ["ping", "-n", "-D", "-O", "-c", str(n), "-i", str(intervalle), "-W", "1", IP.get(dst, dst)],
            timeout=duree + 10)
    for l in r.stdout.splitlines():
        m = re.match(r"\[([\d.]+)\] no answer yet", l)
        if m:
            return float(m.group(1))
    return None


def demarrer_services():
    """Serveur HTTP sur h1 (port 8000) et puits netprobe sur h1, h2 (port 5001)."""
    procs = [popen("h1", ["python3", "-m", "http.server", "8000", "--bind", IP["h1"], "--directory", "/tmp"])]
    for h in ("h1", "h2"):
        procs.append(popen(h, ["python3", NETPROBE, "serve", "5001"]))
    time.sleep(2)
    return procs


def arreter(procs):
    for p in procs:
        try:
            subprocess.run(_SUDO + ["kill", "--", "-%d" % p.pid], capture_output=True)
        except Exception:
            pass


def regles_ovs(switch="s1"):
    r = subprocess.run(_SUDO + ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch], capture_output=True, text=True)
    return [l.strip() for l in r.stdout.splitlines() if "priority=200" in l or "priority=300" in l or "priority=400" in l]
