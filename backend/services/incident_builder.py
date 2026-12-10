from datetime import datetime
import json
from uuid import uuid5, NAMESPACE_URL

from .topology_enrichment import enrich_event


WINDOW_SECONDS = 10


def _parse_timestamp(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _correlation_key(event):
    flow_id = event.get("flow_id")

    if flow_id is not None:
        return ("flow", str(flow_id))

    return (
        "network",
        event.get("src_ip"),
        event.get("src_port"),
        event.get("dest_ip"),
        event.get("dest_port"),
        event.get("protocol"),
    )


def _valid_score(event):
    if event.get("anomaly_status") != "ok":
        return None

    score = event.get("anomaly_score")

    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return None

    if not 0 <= score <= 1:
        return None

    return float(score)




SEVERITY_RANK = {
    "faible": 1,
    "moyenne": 2,
    "haute": 3,
    "critique": 4,
}

PORT_SERVICES = {
    22: "ssh",
    53: "dns",
    80: "http",
    443: "https",
    3306: "mysql",
    5432: "postgresql",
}


def _event_severity(event):
    candidates = []

    raw_severity = event.get("severity")
    if raw_severity is not None:
        try:
            value = int(raw_severity)
            mapping = {1: "haute", 2: "moyenne", 3: "faible"}
            if value in mapping:
                candidates.append(mapping[value])
        except (ValueError, TypeError):
            pass

    score = _valid_score(event)
    if score is not None:
        if score >= 0.90:
            candidates.append("critique")
        elif score >= 0.75:
            candidates.append("haute")
        elif score >= 0.50:
            candidates.append("moyenne")
        else:
            candidates.append("faible")

    return max(candidates, key=lambda x: SEVERITY_RANK[x]) if candidates else "faible"


def _build_hosts(enriched_events):
    if not enriched_events:
        return []

    # Le premier événement définit le sens de référence du flux.
    first = enriched_events[0]
    first_topology = first.get("topology", {})

    source_ip = first.get("src_ip")
    target_ip = first.get("dest_ip")

    hosts = {}

    def add_host(address, role, topology_info=None):
        if not address:
            return

        info = topology_info or {}
        criticality = info.get("criticality") or "inconnue"

        key = (address, role)

        if key not in hosts:
            hosts[key] = {
                "adresse": address,
                "role": role,
                "criticite": criticality
            }
        elif hosts[key]["criticite"] == "inconnue" and criticality != "inconnue":
            hosts[key]["criticite"] = criticality

    # Enregistrer les deux extrémités selon le premier événement.
    add_host(source_ip, "source", first_topology.get("src"))
    add_host(target_ip, "cible", first_topology.get("dest"))

    # Récupérer les informations topologiques des événements suivants
    # sans inverser les rôles si le sens de l'observation change.
    for event in enriched_events[1:]:
        topology = event.get("topology", {})
        src = event.get("src_ip")
        dest = event.get("dest_ip")

        if src == source_ip:
            add_host(src, "source", topology.get("src"))
        elif src == target_ip:
            add_host(src, "cible", topology.get("src"))

        if dest == source_ip:
            add_host(dest, "source", topology.get("dest"))
        elif dest == target_ip:
            add_host(dest, "cible", topology.get("dest"))

    return sorted(
        hosts.values(),
        key=lambda host: (host["adresse"], host["role"])
    )


def _target_service(events):
    for event in events:
        if event.get("http"):
            return "http"
        if event.get("dns"):
            return "dns"

        port = event.get("dest_port")
        try:
            port = int(port)
        except (ValueError, TypeError):
            continue

        if port in PORT_SERVICES:
            return PORT_SERVICES[port]

    return "inconnu"


def _alert_types(events):
    values = set()

    for event in events:
        for field in ("signature", "category"):
            value = event.get(field)
            if isinstance(value, str) and value.strip():
                values.add(value.strip().lower())

    return sorted(values)


def _build_hypothesis(events):
    alert_types = _alert_types(events)

    if alert_types:
        labels = ", ".join(alert_types[:5])
        return f"Observations détectées : {labels}."

    services = _target_service(events)
    if services != "inconnu":
        return (
            f"Activité réseau observée sur le service {services}. "
            "Nature exacte non déterminée."
        )

    return "Activité réseau observée ; nature non déterminée."


def _incident_confidence(events, identity):
    has_flow_id = bool(identity and identity[0] == "flow")

    if has_flow_id and len(events) >= 2:
        return "haute"

    if len(events) >= 2 or has_flow_id:
        return "moyenne"

    return "faible"


def _build_incident(events, identity):
    identity_text = json.dumps(identity, sort_keys=True, default=str)
    incident_id = str(uuid5(NAMESPACE_URL, identity_text))
    enriched_events = [enrich_event(event) for event in events]

    timestamps = [
        _parse_timestamp(event.get("timestamp"))
        for event in events
    ]
    timestamps = [ts for ts in timestamps if ts is not None]

    scores = [
        score for event in events
        if (score := _valid_score(event)) is not None
    ]

    if len(scores) == len(events) and events:
        anomaly_aggregation_status = "ok"
    elif scores:
        anomaly_aggregation_status = "partial"
    else:
        anomaly_aggregation_status = "unavailable"

    return {
        "incident_id": incident_id,
        "schema_version": "1.0",
        "first_seen": min(timestamps).isoformat() if timestamps else None,
        "last_seen": max(timestamps).isoformat() if timestamps else None,
        "events_count": len(events),
        "source_ips": sorted({
            event["src_ip"] for event in events if event.get("src_ip")
        }),
        "destination_ips": sorted({
            event["dest_ip"] for event in events if event.get("dest_ip")
        }),
        "max_anomaly_score": max(scores) if scores else None,
        "anomaly_aggregation_status": anomaly_aggregation_status,
        "severite": max(
            (_event_severity(event) for event in events),
            key=lambda x: SEVERITY_RANK[x],
            default="faible"
        ),
        "hotes_concernes": _build_hosts(enriched_events),
        "service_cible": _target_service(events),
        "types_alertes": _alert_types(events),
        "hypothese": _build_hypothesis(events),
        "confiance": _incident_confidence(events, identity),
        "events": enriched_events,
    }



def build_incidents(events, window_seconds=WINDOW_SECONDS):
    """
    Corrélation :
    - source + flow_id : conserve tous les événements du flux.
    - sans flow_id : tuple réseau et fenêtre temporelle.
    """
    identified_groups = {}
    unidentified_groups = {}

    for event in events:
        source = event.get("source", "unknown")
        flow_id = event.get("flow_id")

        if flow_id is not None:
            key = (source, str(flow_id))
            identified_groups.setdefault(key, []).append(event)
        else:
            key = (
                event.get("src_ip"),
                event.get("src_port"),
                event.get("dest_ip"),
                event.get("dest_port"),
                event.get("protocol"),
            )
            unidentified_groups.setdefault(key, []).append(event)

    incidents = []

    # Les flux identifiés ne sont pas découpés par durée.
    for key, group in identified_groups.items():
        incidents.append(_build_incident(group, ("flow", key)))

    # Les événements sans flow_id sont regroupés temporellement.
    for key, group in unidentified_groups.items():
        group.sort(
            key=lambda event: _parse_timestamp(event.get("timestamp"))
            or datetime.min.replace(tzinfo=None)
        )

        current = []
        previous_time = None

        for event in group:
            current_time = _parse_timestamp(event.get("timestamp"))

            if current and current_time and previous_time:
                gap = (current_time - previous_time).total_seconds()

                if gap > window_seconds:
                    segment_start = current[0].get("timestamp")
                    incidents.append(
                        _build_incident(current, ("network", key, segment_start))
                    )
                    current = []

            current.append(event)

            if current_time:
                previous_time = current_time

        if current:
            segment_start = current[0].get("timestamp")
            incidents.append(
                _build_incident(current, ("network", key, segment_start))
            )

    return incidents
