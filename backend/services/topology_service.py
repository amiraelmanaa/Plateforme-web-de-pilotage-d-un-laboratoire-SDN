import subprocess

SERVICE = "sdn-lab-topology.service"


def status():
    """Retourne l'état réel du service Mininet."""

    result = subprocess.run(
        [
            "sudo", "-n", "/usr/bin/systemctl",
            "is-active", SERVICE
        ],
        capture_output=True,
        text=True
    )

    return "running" if result.returncode == 0 else "stopped"


def start_topology():
    """Démarre la topologie Mininet via systemd."""

    if status() == "running":
        return {"status": "already_running"}

    result = subprocess.run(
        [
            "sudo", "-n", "/usr/bin/systemctl",
            "start", SERVICE
        ],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        return {
            "status": "error",
            "message": result.stderr.strip() or "Impossible de démarrer Mininet."
        }

    if status() != "running":
        return {
            "status": "error",
            "message": "Le service Mininet ne fonctionne pas. Consultez journalctl."
        }

    return {"status": "running"}


def stop_topology():
    """Arrête proprement la topologie Mininet."""

    if status() == "stopped":
        return {"status": "already_stopped"}

    result = subprocess.run(
        [
            "sudo", "-n", "/usr/bin/systemctl",
            "stop", SERVICE
        ],
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        return {
            "status": "error",
            "message": result.stderr.strip() or "Impossible d'arrêter Mininet."
        }

    return {"status": "stopped"}
