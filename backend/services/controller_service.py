
import subprocess
import os
import signal
import socket
import time
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[2]
CONTROLLER_DIR = PROJECT_DIR / "controller"
CONTROLLER_VENV = CONTROLLER_DIR / "venv"

LOG_FILE = Path("/tmp/sdn_controller.log")
PID_FILE = Path("/tmp/sdn_controller.pid")

CONTROLLER_HOST = "127.0.0.1"
CONTROLLER_PORT = 6653


def port_is_ready():
    """Vérifie si OS-Ken écoute sur le port OpenFlow."""

    try:
        with socket.create_connection(
            (CONTROLLER_HOST, CONTROLLER_PORT),
            timeout=1
        ):
            return True
    except OSError:
        return False


def controller_status():
    """Vérifie l'état du contrôleur."""

    if not PID_FILE.exists():
        return "stopped"

    try:
        pid = int(PID_FILE.read_text().strip())
        os.kill(pid, 0)

        return "running" if port_is_ready() else "starting"

    except (ValueError, ProcessLookupError, PermissionError):
        PID_FILE.unlink(missing_ok=True)
        return "stopped"


def start_controller():
    """Démarre OS-Ken et attend le port OpenFlow."""

    status = controller_status()

    if status in ("running", "starting"):
        return {"status": status}

    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(LOG_FILE, "a") as log:

        process = subprocess.Popen(
            [
                str(CONTROLLER_VENV / "bin/osken-manager"),
                "simple_switch_13.py",
                "response_executor.py"  # Lot 8 : execution des actions validees
            ],
            cwd=str(CONTROLLER_DIR),
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True
        )

    PID_FILE.write_text(str(process.pid))

    # Attendre au maximum 15 secondes
    for _ in range(15):

        if process.poll() is not None:
            PID_FILE.unlink(missing_ok=True)
            return {
                "status": "error",
                "message": "OS-Ken s'est arrêté pendant son démarrage."
            }

        if port_is_ready():
            return {
                "status": "running",
                "pid": process.pid,
                "port": CONTROLLER_PORT
            }

        time.sleep(1)

    stop_controller()

    return {
        "status": "error",
        "message": "Le port OpenFlow 6653 n'est pas disponible."
    }


def stop_controller():
    """Arrête le contrôleur."""

    if not PID_FILE.exists():
        return {"status": "already_stopped"}

    try:
        pid = int(PID_FILE.read_text().strip())
        os.killpg(pid, signal.SIGTERM)
        time.sleep(1)

    except (ValueError, ProcessLookupError, PermissionError):
        pass

    finally:
        PID_FILE.unlink(missing_ok=True)

    return {"status": "stopped"}

