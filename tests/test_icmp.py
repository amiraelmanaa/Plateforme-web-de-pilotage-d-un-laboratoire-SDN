import unittest
from perception.normalizer import normalize_suricata, normalize_zeek_conn


class TestIcmp(unittest.TestCase):
    def test_pas_de_port_pour_icmp(self):
        rec = {"timestamp": "2026-12-03T18:58:44.869073+0100", "flow_id": 1, "event_type": "alert",
               "src_ip": "10.0.1.11", "src_port": 0, "dest_ip": "10.0.2.20", "dest_port": 0,
               "proto": "ICMP", "alert": {"signature_id": 1000001, "signature": "LAB ICMP echo", "severity": 3}}
        ev = normalize_suricata(rec, "eve.json", 1)
        self.assertIsNone(ev["src_port"])
        self.assertIsNone(ev["dst_port"])

    def test_zeek_icmp(self):
        rec = {"ts": 1796320729.1, "uid": "C1", "id.orig_h": "10.0.1.11", "id.orig_p": 8,
               "id.resp_h": "10.0.2.20", "id.resp_p": 0, "proto": "icmp"}
        self.assertIsNone(normalize_zeek_conn(rec, "conn.log", 1)["dst_port"])


if __name__ == "__main__":
    unittest.main()
