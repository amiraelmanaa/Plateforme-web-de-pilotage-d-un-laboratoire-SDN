"""Tests unitaires du lot 2. Lancer : python3 -m unittest discover -s tests -v   (depuis la racine du projet)."""
import copy
import json
import os
import tempfile
import unittest

from perception import pipeline
from perception.dedup import deduplicate
from perception.normalizer import (NormalizationError, normalize_suricata,
                                   normalize_zeek_conn, parse_suricata_ts)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "data", "examples")
EVE = os.path.join(EX, "eve_exemple.json")
CONN = os.path.join(EX, "conn_exemple.json")
BAD = os.path.join(EX, "eve_mal_forme.json")

try:
    import jsonschema
    with open(os.path.join(ROOT, "schemas", "alerte_normalisee.schema.json"), encoding="utf-8") as fh:
        SCHEMA = json.load(fh)
except ImportError:  # jsonschema optionnel
    jsonschema = None


def validate(ev):
    if jsonschema:
        jsonschema.validate(ev, SCHEMA)


def first_line(path, n=0):
    with open(path, encoding="utf-8") as fh:
        return json.loads(fh.readlines()[n])


class TestNormalisation(unittest.TestCase):
    def test_alerte_suricata_conforme_au_schema(self):
        ev = normalize_suricata(first_line(EVE, 0), "eve.json", 1)
        validate(ev)
        self.assertEqual(ev["event_type"], "alert")
        self.assertEqual(ev["timestamp"], "2026-12-03T17:59:02.139117Z")  # +0100 -> UTC
        self.assertEqual((ev["src_ip"], ev["dst_ip"], ev["dst_port"]), ("10.0.1.11", "10.0.2.20", 483))
        self.assertEqual(ev["protocol"], "tcp")
        self.assertEqual(ev["signature_id"], 1000002)
        self.assertEqual(ev["severity"], 3)
        self.assertIsNone(ev["category"])  # chaîne vide -> null
        self.assertEqual(ev["provenance"], {"file": "eve.json", "line": 1, "native_id": "1723403804152503"})
        self.assertEqual(ev["features"]["bytes_out"], 58)

    def test_flux_suricata_duree(self):
        ev = normalize_suricata(first_line(EVE, 3), "eve.json", 4)
        validate(ev)
        self.assertEqual(ev["event_type"], "flow")
        self.assertAlmostEqual(ev["features"]["duration_s"], 0.000183, places=6)
        self.assertIsNone(ev["severity"])

    def test_conn_zeek_conforme_au_schema(self):
        ev = normalize_zeek_conn(first_line(CONN, 0), "conn.log", 1)
        validate(ev)
        self.assertEqual((ev["source"], ev["event_type"], ev["dst_port"]), ("zeek", "flow", 443))
        self.assertEqual(ev["service"], "https")  # déduit du port
        self.assertEqual(ev["details"]["conn_state"], "REJ")
        self.assertEqual(ev["provenance"]["native_id"], "CZE5OF3BBXd43v4Ydh")
        self.assertTrue(ev["timestamp"].endswith("Z"))

    def test_zeek_champs_optionnels_absents(self):
        rec = {"ts": 1796320729.1, "uid": "C1", "id.orig_h": "10.0.1.11", "id.resp_h": "10.0.2.20"}
        ev = normalize_zeek_conn(rec, "conn.log", 7)  # pas de ports, durée, octets
        validate(ev)
        self.assertIsNone(ev["dst_port"])
        self.assertIsNone(ev["features"]["duration_s"])

    def test_evenement_non_gere_ignore(self):
        self.assertIsNone(normalize_suricata(first_line(EVE, 4), "eve.json", 5))

    def test_identifiant_deterministe(self):
        a = normalize_suricata(first_line(EVE, 0), "eve.json", 1)
        b = normalize_suricata(first_line(EVE, 0), "eve.json", 1)
        self.assertEqual(a["alert_id"], b["alert_id"])

    def test_erreurs_de_format(self):
        with self.assertRaises(NormalizationError):
            normalize_suricata({"timestamp": "hier", "event_type": "flow", "src_ip": "a", "dest_ip": "b"}, "f", 1)
        with self.assertRaises(NormalizationError):
            parse_suricata_ts(None)
        with self.assertRaises(NormalizationError):
            normalize_zeek_conn({"uid": "C1"}, "conn.log", 1)


class TestDeduplication(unittest.TestCase):
    def _alerts(self):
        return [normalize_suricata(first_line(EVE, i), "eve.json", i + 1) for i in range(3)]

    def test_scan_de_ports_devient_une_alerte(self):
        out = deduplicate(self._alerts(), window_s=10)
        self.assertEqual(len(out), 1)
        d = out[0]["dedup"]
        self.assertEqual(d["count"], 3)
        self.assertEqual(d["dst_ports"], [483, 149, 299])
        self.assertEqual(len(d["merged_ids"]), 3)
        self.assertIn("fenetre=10", d["rule"])
        self.assertEqual(d["first_seen"], "2026-12-03T17:59:02.139117Z")
        self.assertEqual(d["last_seen"], "2026-12-03T17:59:02.141160Z")
        validate(out[0])

    def test_hors_fenetre_nouvelle_alerte(self):
        a = self._alerts()
        late = copy.deepcopy(a[0])
        late["timestamp"] = "2026-12-03T17:59:30.000000Z"
        late["alert_id"] = "zzzzzzzzzzzz"
        out = deduplicate(a + [late], window_s=10)
        self.assertEqual([e["dedup"]["count"] for e in out], [3, 1])

    def test_cle_differente_pas_de_fusion(self):
        a = self._alerts()
        other = copy.deepcopy(a[1])
        other["src_ip"] = "10.0.1.12"
        self.assertEqual(len(deduplicate([a[0], other], window_s=10)), 2)

    def test_flux_jamais_dedupliques(self):
        flows = [normalize_zeek_conn(first_line(CONN, i), "conn.log", i + 1) for i in range(2)]
        flows.append(copy.deepcopy(flows[0]))
        self.assertEqual(len(deduplicate(flows)), 3)

    def test_entree_non_modifiee_et_reproductible(self):
        a = self._alerts()
        r1 = json.dumps(deduplicate(copy.deepcopy(a)), sort_keys=True)
        r2 = json.dumps(deduplicate(copy.deepcopy(a)), sort_keys=True)
        self.assertEqual(r1, r2)


class TestPipeline(unittest.TestCase):
    def test_bout_en_bout(self):
        events, rejects, stats = pipeline.run(suricata=EVE, zeek=CONN, window_s=10)
        self.assertEqual(stats["lues"], 7)
        self.assertEqual(stats["ignorees"], 1)       # la ligne 'stats'
        self.assertEqual(stats["rejetees"], 0)
        self.assertEqual(stats["normalisees"], 6)    # 3 alertes + 1 flux eve + 2 conn
        self.assertEqual(stats["apres_dedup"], 4)    # 3 alertes -> 1
        for e in events:
            validate(e)
        self.assertEqual(events, sorted(events, key=lambda e: e["timestamp"]))

    def test_lignes_mal_formees_isolees_sans_arret(self):
        events, rejects, stats = pipeline.run(suricata=BAD)
        self.assertEqual(stats["rejetees"], 6)
        reasons = " | ".join(r["reason"] for r in rejects)
        for attendu in ("JSON invalide", "pas un objet JSON", "dest_ip", "timestamp illisible",
                        "port invalide", "signature_id"):
            self.assertIn(attendu, reasons)
        # les deux alertes valides (lignes 1 et 8) sont conservées et fusionnées
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["dedup"]["count"], 2)
        self.assertEqual({r["line"] for r in rejects}, {2, 3, 4, 5, 6, 7})

    def test_sortie_fichiers(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, rej = os.path.join(tmp, "o", "a.jsonl"), os.path.join(tmp, "o", "r.jsonl")
            rc = pipeline.main(["--suricata", BAD, "--zeek", CONN, "--out", out, "--rejects", rej])
            self.assertEqual(rc, 0)
            with open(out, encoding="utf-8") as fh:
                for line in fh:
                    validate(json.loads(line))
            with open(rej, encoding="utf-8") as fh:
                self.assertEqual(len(fh.readlines()), 6)

    def test_fichier_a_alertes_seulement(self):
        events, _, _ = pipeline.run(suricata=EVE, zeek=CONN, alerts_only=True)
        self.assertTrue(all(e["event_type"] == "alert" for e in events))


if __name__ == "__main__":
    unittest.main()
