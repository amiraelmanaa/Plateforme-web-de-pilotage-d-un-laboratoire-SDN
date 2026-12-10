
import argparse
import json
from pathlib import Path
from datetime import datetime, timezone

def load_events(input_file):
    """Charge les événements normalisés d'un fichier JSONL."""
    events = []

    if not input_file.exists():
        print(f"[AVERTISSEMENT] Fichier absent : {input_file}")
        return events

    with input_file.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()

            if not line:
                continue

            try:
                event = json.loads(line)

                if isinstance(event, dict):
                    events.append(event)
                else:
                    print(f"[AVERTISSEMENT] Événement invalide : {input_file}:{line_number}")

            except json.JSONDecodeError:
                print(f"[AVERTISSEMENT] JSON invalide : {input_file}:{line_number}")

    return events


def timestamp_to_epoch(value):
    """Convertit un timestamp Zeek ou Suricata en secondes Unix."""

    if value is None:
        return float("inf")

    # Timestamp numérique utilisé par Zeek
    if isinstance(value, (int, float)):
        return float(value)

    # Timestamp ISO utilisé par Suricata
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)

            return parsed.timestamp()

        except ValueError:
            return float("inf")

    return float("inf")

def aggregate_events(input_files, output_file):
    """Fusionne les événements normalisés dans un fichier commun."""

    all_events = []
    seen = set()
    duplicates = 0

    for input_file in input_files:
        events = load_events(input_file)

        for event in events:
            # Empreinte exacte de l'événement normalisé.
            # La source est conservée : un événement Suricata
            # et un événement Zeek ne sont pas fusionnés arbitrairement.
            fingerprint = json.dumps(
                event,
                sort_keys=True,
                separators=(",", ":")
            )

            if fingerprint in seen:
                duplicates += 1
                continue

            seen.add(fingerprint)
            all_events.append(event)

    # Ordre chronologique, lorsque les timestamps sont comparables.
    all_events.sort(
        key=lambda event: timestamp_to_epoch(event.get("timestamp"))
    )

    output_file.parent.mkdir(parents=True, exist_ok=True)

    with output_file.open("w", encoding="utf-8") as file:
        for event in all_events:
            file.write(json.dumps(event, ensure_ascii=False) + "\n")

    return len(all_events), duplicates





def main():
    parser = argparse.ArgumentParser(
        description="Fusion des événements normalisés Suricata et Zeek"
    )

    parser.add_argument(
        "--output",
        default="captures/normalized/all_events.jsonl"
    )

    args = parser.parse_args()

    input_files = [
        Path("captures/normalized/suricata.jsonl"),
        Path("captures/normalized/zeek_conn.jsonl"),
        Path("captures/normalized/zeek_http.jsonl"),
        Path("captures/normalized/zeek_dns.jsonl"),
    ]

    output_file = Path(args.output)

    total, duplicates = aggregate_events(input_files, output_file)

    print("\n===== RESULTAT DE LA FUSION =====")
    print(f"Nombre d'événements conservés : {total}")
    print(f"Doublons exacts supprimés : {duplicates}")
    print(f"Fichier de sortie : {output_file}")


if __name__ == "__main__":
    main()
