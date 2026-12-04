"""Déduplication des ALERTES répétées dans une fenêtre temporelle.

Règle par défaut (à valider collectivement) :
  clé      = (source, src_ip, dst_ip, protocole, signature_id)   -> les ports de destination sont ignorés
             afin qu'un scan de ports devienne une seule alerte avec count et liste de ports
  fenêtre  = DEFAULT_WINDOW_S secondes, mesurée depuis le premier événement du groupe
Les flux (event_type != alert) ne sont jamais dédupliqués. La règle appliquée est tracée dans dedup.rule.
"""
from datetime import datetime

DEFAULT_WINDOW_S = 10.0
MAX_PORTS = 50
MAX_MERGED_IDS = 50


def _t(iso):
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


def _key(e):
    return (e["source"], e["src_ip"], e["dst_ip"], e["protocol"], e["signature_id"])


def rule_description(window_s):
    return f"alert:(source,src_ip,dst_ip,protocol,signature_id);fenetre={window_s}s"


def deduplicate(events, window_s=DEFAULT_WINDOW_S):
    """events : liste de dicts normalisés. Retourne la liste dédupliquée, triée par horodatage."""
    ordered = sorted(events, key=lambda e: e["timestamp"])
    open_groups, out = {}, []
    rule = rule_description(window_s)
    for e in ordered:
        if e["event_type"] != "alert":
            out.append(e)
            continue
        k = _key(e)
        g = open_groups.get(k)
        if g is not None and _t(e["timestamp"]) - _t(g["dedup"]["first_seen"]) <= window_s:
            d = g["dedup"]
            d["count"] += 1
            d["last_seen"] = e["timestamp"]
            if e["dst_port"] is not None and e["dst_port"] not in d["dst_ports"] and len(d["dst_ports"]) < MAX_PORTS:
                d["dst_ports"].append(e["dst_port"])
            if len(d["merged_ids"]) < MAX_MERGED_IDS:
                d["merged_ids"].append(e["alert_id"])
            continue
        d = e["dedup"]
        d.update(rule=rule, window_s=window_s)
        d["dst_ports"] = [e["dst_port"]] if e["dst_port"] is not None else []
        d["merged_ids"] = [e["alert_id"]]
        open_groups[k] = e
        out.append(e)
    return out
