from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime
from pathlib import Path
import subprocess
import json

from services.incident_builder import build_incidents
from services.agent_pipeline import router as agent_router  # Lots 6-7-8 (chaine de reponse)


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

app.include_router(agent_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5174"],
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

@app.get("/api/ids/events")
def get_ids_events():
    """
    Retourne les événements IDS normalisés
    provenant de Suricata et Zeek.
    """

    events_file = Path(__file__).resolve().parent.parent / "captures" / "normalized" / "all_events.jsonl"

    if not events_file.exists():
        raise HTTPException(
            status_code=404,
            detail="Aucun fichier d'événements IDS disponible."
        )

    events = []

    try:
        with events_file.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                line = line.strip()

                if not line:
                    continue

                try:
                    event = json.loads(line)

                    if isinstance(event, dict):
                        events.append(event)

                except json.JSONDecodeError:
                    raise HTTPException(
                        status_code=500,
                        detail=f"Événement JSON invalide à la ligne {line_number}."
                    )

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail=f"Erreur de lecture des événements IDS : {error}"
        )

    return {
        "total": len(events),
        "events": events
    }


@app.get("/api/incidents")
def get_incidents():
    """
    Retourne les incidents construits à partir des événements IDS normalisés.
    """
    events_file = (
        Path(__file__).resolve().parent.parent
        / "captures" / "normalized" / "all_events.jsonl"
    )

    if not events_file.exists():
        raise HTTPException(
            status_code=404,
            detail="Aucun fichier d'événements IDS disponible."
        )

    events = []

    try:
        with events_file.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                line = line.strip()
                if not line:
                    continue

                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    raise HTTPException(
                        status_code=500,
                        detail=f"JSON invalide à la ligne {line_number}."
                    )

                if isinstance(event, dict):
                    events.append(event)

        incidents = build_incidents(events)

        return {
            "total": len(incidents),
            "incidents": incidents
        }

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail=f"Erreur de lecture des événements IDS : {error}"
        )
