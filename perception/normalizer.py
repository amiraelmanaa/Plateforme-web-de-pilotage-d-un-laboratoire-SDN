"""Conversion des événements Suricata (eve.json) et Zeek (conn.log JSON) vers l'alerte normalisée v1.

Règle du lot 2 : on NORMALISE, on ne décide jamais si c'est une attaque.
Une exception NormalizationError signale un événement mal formé (isolé dans les rejets).
Retourner None signifie « type d'événement non géré » (ex. stats) : ce n'est pas une erreur.
"""
import hashlib
import re
from datetime import datetime, timezone

from . import SCHEMA_VERSION

SURICATA_TYPES = {"alert", "flow", "dns", "http"}

# Correspondance minimale port -> service quand la sonde n'en fournit pas.
WELL_KNOWN = {22: "ssh", 53: "dns", 80: "http", 443: "https", 8000: "http"}


class NormalizationError(ValueError):
    pass


def _utc_iso(dt):
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _fix_offset(v):
    return re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", v.strip())  # +0100 -> +01:00


def parse_suricata_ts(value):
    """'2026-12-03T18:59:02.139117+0100' -> '2026-12-03T17:59:02.139117Z'."""
    if not isinstance(value, str):
        raise NormalizationError("timestamp absent ou non textuel")
    try:
        dt = datetime.fromisoformat(_fix_offset(value))
    except ValueError:
        raise NormalizationError(f"timestamp illisible : {value!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return _utc_iso(dt)


def parse_zeek_ts(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise NormalizationError("champ 'ts' absent ou non numérique")
    return _utc_iso(datetime.fromtimestamp(value, tz=timezone.utc))


def _need(rec, *keys):
    missing = [k for k in keys if rec.get(k) in (None, "")]
    if missing:
        raise NormalizationError("champs obligatoires absents : " + ", ".join(missing))


def _port(value):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 65535):
        raise NormalizationError(f"port invalide : {value!r}")
    return value


def _num(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _alert_id(*parts):
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha1(raw.encode()).hexdigest()[:16]


def _base(source, event_type, ts, src_ip, dst_ip, src_port, dst_port, protocol, service):
    if isinstance(protocol, str) and "icmp" in protocol.lower():
        src_port = dst_port = None  # ICMP n'a pas de ports (Zeek y met le type/code)
    return {
        "schema_version": SCHEMA_VERSION,
        "alert_id": None,
        "timestamp": ts,
        "source": source,
        "event_type": event_type,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol.lower() if isinstance(protocol, str) else None,
        "service": service or WELL_KNOWN.get(dst_port),
        "severity": None,
        "signature": None,
        "signature_id": None,
        "category": None,
        "features": {"pkts_out": None, "pkts_in": None, "bytes_out": None,
                     "bytes_in": None, "duration_s": None},
        "details": {},
        "dedup": {"rule": "none", "window_s": None, "count": 1,
                  "first_seen": ts, "last_seen": ts, "dst_ports": [], "merged_ids": []},
        "provenance": {"file": None, "line": None, "native_id": None},
    }


def normalize_suricata(rec, file, line):
    etype = rec.get("event_type")
    if etype not in SURICATA_TYPES:
        return None
    _need(rec, "timestamp", "src_ip", "dest_ip")
    ts = parse_suricata_ts(rec["timestamp"])
    out = _base("suricata", etype, ts, rec["src_ip"], rec["dest_ip"],
                _port(rec.get("src_port")), _port(rec.get("dest_port")),
                rec.get("proto"), rec.get("app_proto"))
    if etype == "alert":
        a = rec.get("alert")
        if not isinstance(a, dict) or a.get("signature_id") is None:
            raise NormalizationError("bloc 'alert' ou 'signature_id' absent")
        sev = a.get("severity")
        out["severity"] = sev if isinstance(sev, int) and 1 <= sev <= 3 else None
        out["signature"] = a.get("signature")
        out["signature_id"] = a["signature_id"]
        out["category"] = a.get("category") or None
        out["details"]["action"] = a.get("action")
    elif etype == "dns" and isinstance(rec.get("dns"), dict):
        out["details"].update({"rrname": rec["dns"].get("rrname"),
                               "rrtype": rec["dns"].get("rrtype")})
    elif etype == "http" and isinstance(rec.get("http"), dict):
        out["details"].update({"hostname": rec["http"].get("hostname"),
                               "url": rec["http"].get("url"),
                               "method": rec["http"].get("http_method")})
    fl = rec.get("flow")
    if isinstance(fl, dict):
        f = out["features"]
        f["pkts_out"], f["pkts_in"] = _num(fl.get("pkts_toserver")), _num(fl.get("pkts_toclient"))
        f["bytes_out"], f["bytes_in"] = _num(fl.get("bytes_toserver")), _num(fl.get("bytes_toclient"))
        if etype == "flow" and fl.get("start") and fl.get("end"):
            try:
                d = datetime.fromisoformat(_fix_offset(fl["end"])) - datetime.fromisoformat(_fix_offset(fl["start"]))
                f["duration_s"] = round(d.total_seconds(), 6)
            except (ValueError, TypeError):
                pass
        if etype == "flow":
            out["details"]["state"] = fl.get("state")
            out["details"]["reason"] = fl.get("reason")
    native = rec.get("flow_id")
    out["provenance"] = {"file": file, "line": line, "native_id": str(native) if native is not None else None}
    out["alert_id"] = _alert_id("suricata", native, ts, out["signature_id"], out["dst_port"], file, line)
    return out


def normalize_zeek_conn(rec, file, line):
    _need(rec, "ts", "id.orig_h", "id.resp_h")
    ts = parse_zeek_ts(rec["ts"])
    out = _base("zeek", "flow", ts, rec["id.orig_h"], rec["id.resp_h"],
                _port(rec.get("id.orig_p")), _port(rec.get("id.resp_p")),
                rec.get("proto"), rec.get("service"))
    f = out["features"]
    f["pkts_out"], f["pkts_in"] = _num(rec.get("orig_pkts")), _num(rec.get("resp_pkts"))
    f["bytes_out"], f["bytes_in"] = _num(rec.get("orig_bytes")), _num(rec.get("resp_bytes"))
    f["duration_s"] = _num(rec.get("duration"))
    out["details"]["conn_state"] = rec.get("conn_state")
    out["details"]["history"] = rec.get("history")
    uid = rec.get("uid")
    out["provenance"] = {"file": file, "line": line, "native_id": uid}
    out["alert_id"] = _alert_id("zeek", uid, ts, out["dst_port"], file, line)
    return out
