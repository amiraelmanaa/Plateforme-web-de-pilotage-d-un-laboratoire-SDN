from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime
from pathlib import Path
import subprocess

from services.controller_service import (
    start_controller,
    stop_controller,
    controller_status
)

from services.topology_service import (
    start_topology,
    stop_topology,
    status as topology_status
)

app = FastAPI(
    title="SDN Lab",
    description="Plateforme de pilotage du laboratoire SDN",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_methods=["*"],
    allow_headers=["*"]
)


@app.get("/")
def home():
    return {"application": "SDN Lab", "status": "running"}


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat()
    }


@app.get("/api/lab/status")
def lab_status():
    return {
        "controller": controller_status(),
        "topology": topology_status()
    }


@app.get("/api/lab/logs")
def lab_logs():
    controller_file = Path("/tmp/sdn_controller.log")

    if controller_file.exists():
        controller_logs = controller_file.read_text(
            errors="replace"
        ).splitlines()[-40:]
    else:
        controller_logs = ["Aucun journal OS-Ken disponible."]

    result = subprocess.run(
        [
            "journalctl",
            "-u", "sdn-lab-topology.service",
            "-n", "40",
            "--no-pager",
            "-o", "cat"
        ],
        capture_output=True,
        text=True,
        timeout=5
    )

    topology_logs = (
        result.stdout.splitlines()
        if result.returncode == 0
        else ["Impossible de lire les journaux Mininet."]
    )

    return {
        "controller": controller_logs,
        "topology": topology_logs
    }


@app.post("/api/lab/start")
def lab_start():
    if topology_status() == "running":
        return {"status": "already_running"}

    controller = start_controller()

    if controller["status"] != "running":
        raise HTTPException(status_code=500, detail=controller)

    topology = start_topology()

    if topology["status"] != "running":
        stop_controller()
        raise HTTPException(status_code=500, detail=topology)

    return {
        "message": "Laboratoire démarré",
        "controller": controller,
        "topology": topology
    }


@app.post("/api/lab/stop")
def lab_stop():
    topology = stop_topology()
    controller = stop_controller()

    return {
        "message": "Laboratoire arrêté",
        "topology": topology,
        "controller": controller
    }
