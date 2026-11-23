#!/usr/bin/env python3

import os
import re
import json
import time
import signal
import subprocess
from pathlib import Path
from datetime import datetime


PROJECT_DIR = Path(__file__).resolve().parents[1]
CAPTURE_DIR = PROJECT_DIR / "captures"
RESULT_DIR = CAPTURE_DIR / "results"
DNS_SERVER = PROJECT_DIR / "topology" / "dns_server.py"
DNS_PYTHON = PROJECT_DIR / "traffic-venv" / "bin" / "python"

processes = {}
log_files = {}
results = []


def find_host_pid(host):
    pattern = rf"^bash --norc --noediting -is mininet:{host}$"

    result = subprocess.run(
        ["pgrep", "-f", pattern],
        capture_output=True,
        text=True
    )

    pids = result.stdout.strip().splitlines()

    if len(pids) != 1:
        raise RuntimeError(
            f"Impossible de trouver un processus unique pour {host}"
        )

    return pids[0]


def host_command(host, command, timeout=30):
    pid = find_host_pid(host)

    return subprocess.run(
        ["sudo", "-n", "mnexec", "-a", pid] + command,
        capture_output=True,
        text=True,
        timeout=timeout
    )


def start_process(name, host, command, logfile):
    pid = find_host_pid(host)

    log = open(logfile, "w")

    process = subprocess.Popen(
        ["sudo", "-n", "mnexec", "-a", pid] + command,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True
    )

    processes[name] = process
    log_files[name] = log


def execute_scenario(name, host, command, timeout=30):
    print(f"\n[SCENARIO] {name}")

    try:
        result = host_command(host, command, timeout)

        success = result.returncode == 0

        results.append({
            "scenario": name,
            "host": host,
            "status": "success" if success else "failed",
            "return_code": result.returncode,
            "output": result.stdout.strip(),
            "error": result.stderr.strip()
        })

        print("Résultat :", "SUCCÈS" if success else "ÉCHEC")

        if result.stdout.strip():
            print(result.stdout.strip())

        if result.stderr.strip():
            print(result.stderr.strip())

    except Exception as error:
        results.append({
            "scenario": name,
            "host": host,
            "status": "failed",
            "error": str(error)
        })

        print("ÉCHEC :", error)


def stop_process(name, sig=signal.SIGTERM):
    process = processes.get(name)

    if process is None:
        return

    if process.poll() is None:
        try:
            os.killpg(process.pid, sig)
            process.wait(timeout=5)
        except Exception:
            process.kill()
            process.wait()

    log_files[name].close()


def main():
    CAPTURE_DIR.mkdir(exist_ok=True)
    RESULT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    pcap_file = CAPTURE_DIR / f"traffic_{timestamp}.pcap"
    result_file = RESULT_DIR / f"results_{timestamp}.json"

    print("====================================")
    print("       BANC D'ESSAI SDN")
    print("====================================")

    if subprocess.run(
        ["systemctl", "is-active", "--quiet", "sdn-lab-topology.service"]
    ).returncode != 0:
        raise RuntimeError(
            "La topologie Mininet n'est pas démarrée. "
            "Démarre le laboratoire depuis le dashboard."
        )

    print("\nVérification des hôtes Mininet...")

    host_pids = {
        host: find_host_pid(host)
        for host in ["h1", "h4", "h8", "r1"]
    }

    print("Hôtes détectés :", ", ".join(host_pids))

    if not DNS_PYTHON.exists():
        raise RuntimeError("L'environnement Python DNS est introuvable.")

    print("\nAuthentification sudo...")
    subprocess.run(["sudo", "-v"], check=True)

    try:
        print("\nDémarrage du serveur HTTP sur h1...")
        start_process(
            "http",
            "h1",
            [
                "python3", "-m", "http.server",
                "8000", "--bind", "10.0.2.20",
                "--directory", "/tmp"
            ],
            RESULT_DIR / f"http_{timestamp}.log"
        )

        print("Démarrage du serveur DNS sur h4...")
        start_process(
            "dns",
            "h4",
            [str(DNS_PYTHON), "-u", str(DNS_SERVER)],
            RESULT_DIR / f"dns_{timestamp}.log"
        )

        time.sleep(2)

        print("\nDémarrage de la capture sur s1 (s1-eth4)...")
        start_process(
            "capture",
            "s1",
            [
                "tcpdump", "-i", "s1-eth4",
                "-nn", "-s", "0", "-U",
                "-w", str(pcap_file)
            ],
            RESULT_DIR / f"tcpdump_{timestamp}.log"
        )

        time.sleep(2)

        # 1. ICMP
        execute_scenario(
            "ICMP",
            "h8",
            ["ping", "-c", "5", "-W", "2", "10.0.2.20"]
        )

        # 2. HTTP
        execute_scenario(
            "HTTP",
            "h8",
            [
                "python3", "-c",
                "import urllib.request; "
                "r=urllib.request.urlopen('http://10.0.2.20:8000', timeout=5); "
                "print('HTTP status:', r.status); r.close()"
            ]
        )

        # 3. DNS
        execute_scenario(
            "DNS",
            "h8",
            [
                str(DNS_PYTHON), "-c",
                "import dns.message, dns.query; "
                "q=dns.message.make_query('example.com','A'); "
                "r=dns.query.udp(q,'10.0.2.30',port=53,timeout=5); "
                "print('DNS answer:', r.answer); "
                "assert r.answer, 'Aucune réponse DNS'"
            ]
        )

    finally:
        print("\nArrêt des processus temporaires...")

        stop_process("capture", signal.SIGINT)
        stop_process("http")
        stop_process("dns")

        if pcap_file.exists():
            subprocess.run(
                ["sudo", "-n", "chown",
                 f"{os.environ.get('USER', 'amira')}:{os.environ.get('USER', 'amira')}",
                 str(pcap_file)],
                check=False
            )

        summary = {
            "date": timestamp,
            "capture": str(pcap_file),
            "scenarios": results
        }

        result_file.write_text(
            json.dumps(summary, indent=4, ensure_ascii=False)
        )

        print("\n====================================")
        print("           BILAN")
        print("====================================")

        for result in results:
            print(
                result["scenario"],
                ":", result["status"].upper()
            )

        print("\nCapture :", pcap_file)
        print("Résultats :", result_file)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("\nERREUR :", error)
        raise
