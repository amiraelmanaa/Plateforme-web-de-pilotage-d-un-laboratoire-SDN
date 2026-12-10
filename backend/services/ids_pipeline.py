
import argparse
import hashlib
import json
from pathlib import Path
from typing import Iterator, Optional
from backend.services.ids_common import normalize_timestamp, normalize_protocol

def normalize_suricata(event: dict) -> Optional[dict]:
    """
    Transforme un événement EVE JSON de Suricata
    en un format commun exploitable par le système IDS.
    """

    event_type = event.get("event_type")

    # On conserve les événements utiles à l'analyse.
    supported_types = {"alert", "http", "dns", "flow"}

    if event_type not in supported_types:
        return None

    alert = event.get("alert") or {}
    http = event.get("http") or {}
    dns = event.get("dns") or {}
    flow = event.get("flow") or {}

    normalized = {
        "source": "suricata",
        "event_type": event_type,
        "timestamp": normalize_timestamp(event.get("timestamp")),
        "flow_id": event.get("flow_id"),

        "src_ip": event.get("src_ip") or flow.get("src_ip"),
        "src_port": event.get("src_port") or flow.get("src_port"),

        "dest_ip": event.get("dest_ip") or flow.get("dest_ip"),
        "dest_port": event.get("dest_port") or flow.get("dest_port"),

        "protocol": normalize_protocol(event.get("proto")),

        "signature": alert.get("signature"),
        "signature_id": alert.get("signature_id"),
        "category": alert.get("category"),
        "severity": alert.get("severity"),
        "action": alert.get("action"),

        "http": http if http else None,
        "dns": dns if dns else None,
        "details": {},

    }

    return normalized


def event_fingerprint(event: dict) -> str:
    """
    Calcule une empreinte déterministe pour identifier
    deux événements identiques.
    """

    serialized = json.dumps(
        event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def read_suricata_events(input_file: Path) -> Iterator[dict]:
    """
    Lit le fichier EVE JSON ligne par ligne.
    Chaque ligne correspond à un événement.
    """

    with input_file.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                print(
                    f"[AVERTISSEMENT] Ligne JSON invalide : "
                    f"{line_number}"
                )
                continue

            if isinstance(event, dict):
                yield event


def process_suricata(
    input_file: Path,
    output_file: Path
) -> dict:
    """
    Collecte, normalise et déduplique les événements Suricata.
    Le résultat est enregistré en JSON Lines.
    """

    output_file.parent.mkdir(parents=True, exist_ok=True)

    seen = set()

    total = 0
    normalized_count = 0
    duplicate_count = 0
    ignored_count = 0

    with output_file.open("w", encoding="utf-8") as output:
        for event in read_suricata_events(input_file):
            total += 1

            normalized = normalize_suricata(event)

            if normalized is None:
                ignored_count += 1
                continue

            fingerprint = event_fingerprint(normalized)

            if fingerprint in seen:
                duplicate_count += 1
                continue

            seen.add(fingerprint)

            output.write(
                json.dumps(normalized, ensure_ascii=False) + "\n"
            )

            normalized_count += 1

    return {
        "input_file": str(input_file),
        "output_file": str(output_file),
        "total_events": total,
        "normalized_events": normalized_count,
        "duplicates": duplicate_count,
        "ignored_events": ignored_count,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Collecteur et normaliseur Suricata"
    )

    parser.add_argument(
        "--input",
        required=True,
        help="Chemin du fichier eve.json"
    )

    parser.add_argument(
        "--output",
        default="captures/normalized/suricata.jsonl",
        help="Chemin du fichier JSON Lines de sortie"
    )

    args = parser.parse_args()

    input_file = Path(args.input)
    output_file = Path(args.output)

    if not input_file.is_file():
        raise SystemExit(
            f"Erreur : fichier introuvable : {input_file}"
        )

    result = process_suricata(input_file, output_file)

    print("\n===== RESULTAT DU TRAITEMENT =====")

    for key, value in result.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
