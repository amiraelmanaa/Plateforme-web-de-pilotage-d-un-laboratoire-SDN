import subprocess
import signal
import time
import os
from pathlib import Path

PROJECT = Path("/home/amira/projet-sdn")
SCRIPT = PROJECT / "topology/topology.py"
LOG = Path("/tmp/sdn_topology.log")
PID = Path("/tmp/sdn_topology.pid")


def status():
    if not PID.exists():
        return "stopped"

    try:
        pid = int(PID.read_text())
        os.kill(pid, 0)
        return "running"
    except (ValueError, ProcessLookupError, PermissionError):
        PID.unlink(missing_ok=True)
        return "stopped"


def start_topology():
    if status() == "running":
        return {"status": "already_running"}

    LOG.parent.mkdir(parents=True, exist_ok=True)

    with open(LOG, "a") as log:
        process = subprocess.Popen(
            ["sudo", "-n", "/usr/bin/python3", str(SCRIPT)],
            cwd=str(PROJECT),
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True
        )

    PID.write_text(str(process.pid))
    time.sleep(3)

    if process.poll() is not None:
        PID.unlink(missing_ok=True)
        return {
            "status": "error",
            "message": "Mininet n'a pas démarré. Consultez /tmp/sdn_topology.log"
        }

    return {"status": "running", "pid": process.pid}


def stop_topology():
    if status() == "stopped":
        return {"status": "already_stopped"}

    pid = int(PID.read_text())

    try:
        os.killpg(pid, signal.SIGINT)
        time.sleep(2)
    except ProcessLookupError:
        pass

    PID.unlink(missing_ok=True)

    subprocess.run(
        ["sudo", "-n", "/usr/bin/mn", "-c"],
        check=False
    )

    return {"status": "stopped"}
