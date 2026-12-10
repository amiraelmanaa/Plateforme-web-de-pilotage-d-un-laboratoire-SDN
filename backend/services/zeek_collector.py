
import argparse
import hashlib
import json
from pathlib import Path

from backend.services.ids_common import (
    normalize_timestamp,
    normalize_protocol,
)


def get_value(event, *keys):
    """Retourne la première valeur disponible parmi plusieurs clés."""
    for key in keys:
        value = event.get(key)
        if value is not None:
            return value
    return None


def load_zeek_connections(conn_file):
    """
    Charge les connexions Zeek et les indexe par UID.

    Exemple :
    {
        "C1": {"uid": "C1", "proto": "tcp", ...}
    }
    """
    connections = {}
    conn_file = Path(conn_file)

    if not conn_file.is_file():
        raise FileNotFoundError(
            f"Journal Zeek conn introuvable : {conn_file}"
        )

    with conn_file.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):

            if not line.strip():
                continue

            try:
                event = json.loads(line)

            except json.JSONDecodeError:
                print(
                    f"[AVERTISSEMENT] JSON invalide dans conn.log "
                    f"à la ligne {line_number}"
                )
                continue

            if not isinstance(event, dict):
                continue

            uid = event.get("uid")

            if uid:
                connections[uid] = event

    return connections


def normalize_zeek(event, log_type, connections=None):
    """
    Convertit un événement Zeek en structure commune
    compatible avec le normaliseur Suricata.

    Le protocole est récupéré :
    - directement dans l'événement si disponible ;
    - sinon depuis la connexion associée grâce à son UID.
    """

    event_type = log_type.lower()

    if event_type not in {"conn", "http", "dns"}:
        return None

    if connections is None:
        connections = {}

    # -------------------------------------------------
    # 1. Récupération du protocole
    # -------------------------------------------------

    protocol = event.get("proto")

    if protocol is None:
        uid = event.get("uid")
        connection_event = connections.get(uid)

        if connection_event:
            protocol = connection_event.get("proto")

    # -------------------------------------------------
    # 2. Informations générales de connexion
    # -------------------------------------------------

    connection = {
        "src_ip": get_value(event, "id.orig_h"),
        "src_port": get_value(event, "id.orig_p"),
        "dest_ip": get_value(event, "id.resp_h"),
        "dest_port": get_value(event, "id.resp_p"),
    }


        # Pour ICMP, Zeek place le type et le code dans id.orig_p / id.resp_p :
    # ce ne sont pas des ports réseau.
    icmp_details = {}
    if protocol and str(protocol).lower().startswith("icmp"):
        icmp_details = {
            "icmp_type": connection["src_port"],
            "icmp_code": connection["dest_port"],
        }
        connection["src_port"] = None
        connection["dest_port"] = None


    # -------------------------------------------------
    # 3. Structure commune
    # -------------------------------------------------

    normalized = {
        "source": "zeek",
        "event_type": event_type,
        "timestamp": normalize_timestamp(event.get("ts")),
        "flow_id": event.get("uid"),

        "src_ip": connection["src_ip"],
        "src_port": connection["src_port"],

        "dest_ip": connection["dest_ip"],
        "dest_port": connection["dest_port"],

        "protocol": normalize_protocol(protocol),

        "signature": None,
        "signature_id": None,
        "category": None,
        "severity": None,
        "action": None,

        "http": None,
        "dns": None,

        "details": {}
    }

    # -------------------------------------------------
    # 4. Traitement spécifique selon le type
    # -------------------------------------------------

    if event_type == "conn":

        normalized["details"] = {
            "duration": event.get("duration"),
            "orig_bytes": event.get("orig_bytes"),
            "resp_bytes": event.get("resp_bytes"),
            "conn_state": event.get("conn_state"),
            "service": event.get("service")
        }

    elif event_type == "http":

        normalized["http"] = {
            "hostname": event.get("host"),
            "url": event.get("uri"),
            "http_method": event.get("method"),
            "protocol": event.get("version"),
            "status": event.get("status_code"),
            "http_user_agent": event.get("user_agent")
        }

    elif event_type == "dns":

        normalized["dns"] = {
            "query": event.get("query"),
            "query_type": event.get("qtype_name"),
            "answers": event.get("answers"),
            "response_code": event.get("rcode_name")
        }

    normalized["details"].update(icmp_details)

    return normalized


def fingerprint(event):
    """Calcule une empreinte SHA-256 de l'événement normalisé."""

    serialized = json.dumps(
        event,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def process_zeek(input_file, output_file, log_type, connections=None):
    """
    Lit, normalise et déduplique un journal Zeek JSONL.
    """

    input_file = Path(input_file)
    output_file = Path(output_file)

    if not input_file.is_file():
        raise FileNotFoundError(
            f"Journal Zeek introuvable : {input_file}"
        )

    output_file.parent.mkdir(parents=True, exist_ok=True)

    seen = set()

    total = 0
    normalized_count = 0
    duplicate_count = 0
    ignored_count = 0

    with input_file.open(encoding="utf-8") as source, \
            output_file.open("w", encoding="utf-8") as destination:

        for line_number, line in enumerate(source, start=1):

            if not line.strip():
                continue

            total += 1

            try:
                event = json.loads(line)

            except json.JSONDecodeError:
                print(
                    f"[AVERTISSEMENT] JSON invalide à la ligne "
                    f"{line_number}"
                )
                ignored_count += 1
                continue

            if not isinstance(event, dict):
                ignored_count += 1
                continue

            normalized = normalize_zeek(
                event,
                log_type,
                connections
            )

            if normalized is None:
                ignored_count += 1
                continue

            event_hash = fingerprint(normalized)

            if event_hash in seen:
                duplicate_count += 1
                continue

            seen.add(event_hash)

            destination.write(
                json.dumps(normalized, ensure_ascii=False) + "\n"
            )

            normalized_count += 1

    return {
        "input_file": str(input_file),
        "output_file": str(output_file),
        "log_type": log_type,
        "total_events": total,
        "normalized_events": normalized_count,
        "duplicates": duplicate_count,
        "ignored_events": ignored_count
    }


def main():

    parser = argparse.ArgumentParser(
        description="Collecteur et normaliseur Zeek"
    )

    parser.add_argument(
        "--input",
        required=True
    )

    parser.add_argument(
        "--type",
        required=True,
        choices=["conn", "http", "dns"]
    )

    parser.add_argument(
        "--output",
        default="captures/normalized/zeek.jsonl"
    )

    parser.add_argument(
        "--conn-file",
        help="Fichier conn.log utilisé pour récupérer les protocoles"
    )

    args = parser.parse_args()

    # Chargement facultatif des connexions.
    connections = None

    if args.type in {"http", "dns"} and args.conn_file:

        connections = load_zeek_connections(
            args.conn_file
        )

        print(
            f"Connexions chargées : {len(connections)}"
        )

    result = process_zeek(
        args.input,
        args.output,
        args.type,
        connections
    )

    print("\n===== RESULTAT ZEEK =====")

    for key, value in result.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
