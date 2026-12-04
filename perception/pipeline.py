"""Chaîne complète : lecture -> normalisation -> déduplication -> sortie JSONL.

Usage :
  python3 -m perception.pipeline --suricata logs/suricata/eve.json --zeek logs/zeek/conn.log \
      --out out/alertes.jsonl --rejects out/rejets.jsonl [--window 10] [--alerts-only]
Une ligne invalide est écrite dans le fichier de rejets avec son motif ; la chaîne continue.
"""
import argparse
import json
import os
import sys
from collections import Counter

from .dedup import DEFAULT_WINDOW_S, deduplicate
from .normalizer import NormalizationError, normalize_suricata, normalize_zeek_conn


def read_jsonl(path):
    """Génère (num_ligne, objet|None, motif_rejet|None, ligne_brute)."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            raw = line.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError as exc:
                yield n, None, f"JSON invalide : {exc.msg}", raw
                continue
            if not isinstance(obj, dict):
                yield n, None, "la ligne n'est pas un objet JSON", raw
                continue
            yield n, obj, None, raw


def process_file(path, normalizer, events, rejects, stats):
    name = os.path.basename(path)
    for n, obj, reason, raw in read_jsonl(path):
        stats["lues"] += 1
        if reason is None:
            try:
                ev = normalizer(obj, name, n)
                if ev is None:
                    stats["ignorees"] += 1
                else:
                    events.append(ev)
                continue
            except NormalizationError as exc:
                reason = str(exc)
        stats["rejetees"] += 1
        rejects.append({"file": name, "line": n, "reason": reason, "raw": raw[:500]})


def run(suricata=None, zeek=None, window_s=DEFAULT_WINDOW_S, alerts_only=False):
    events, rejects = [], []
    stats = Counter({k: 0 for k in ("lues", "ignorees", "rejetees")})
    if suricata:
        process_file(suricata, normalize_suricata, events, rejects, stats)
    if zeek:
        process_file(zeek, normalize_zeek_conn, events, rejects, stats)
    if alerts_only:
        events = [e for e in events if e["event_type"] == "alert"]
    stats["normalisees"] = len(events)
    result = deduplicate(events, window_s)
    stats["apres_dedup"] = len(result)
    return result, rejects, dict(stats)


def write_jsonl(path, rows):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--suricata")
    p.add_argument("--zeek")
    p.add_argument("--out", required=True)
    p.add_argument("--rejects", required=True)
    p.add_argument("--window", type=float, default=DEFAULT_WINDOW_S)
    p.add_argument("--alerts-only", action="store_true")
    a = p.parse_args(argv)
    if not (a.suricata or a.zeek):
        p.error("fournir au moins --suricata ou --zeek")
    events, rejects, stats = run(a.suricata, a.zeek, a.window, a.alerts_only)
    write_jsonl(a.out, events)
    write_jsonl(a.rejects, rejects)
    print(json.dumps(stats, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
