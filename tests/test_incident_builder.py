import unittest

from backend.services.incident_builder import build_incidents


def make_event(
    timestamp,
    source="suricata",
    flow_id=None,
    src_ip="10.10.0.1",
    dest_ip="10.10.0.2",
):
    event = {
        "source": source,
        "event_type": "alert",
        "timestamp": timestamp,
        "src_ip": src_ip,
        "src_port": 12345,
        "dest_ip": dest_ip,
        "dest_port": 80,
        "protocol": "TCP",
        "anomaly_score": None,
        "anomaly_status": "model_unavailable",
    }

    if flow_id is not None:
        event["flow_id"] = flow_id

    return event


class TestIncidentBuilder(unittest.TestCase):

    def test_same_flow_id_kept_together_after_10_seconds(self):
        events = [
            make_event("2026-12-08T10:00:00Z", flow_id=123),
            make_event("2026-12-08T10:01:00Z", flow_id=123),
        ]

        incidents = build_incidents(events)

        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["events_count"], 2)

    def test_different_sources_are_not_merged(self):
        events = [
            make_event(
                "2026-12-08T10:00:00Z",
                source="suricata",
                flow_id=123,
            ),
            make_event(
                "2026-12-08T10:00:01Z",
                source="zeek",
                flow_id=123,
            ),
        ]

        incidents = build_incidents(events)

        self.assertEqual(len(incidents), 2)

    def test_same_network_tuple_within_10_seconds(self):
        events = [
            make_event("2026-12-08T10:00:00Z"),
            make_event("2026-12-08T10:00:10Z"),
        ]

        incidents = build_incidents(events)

        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["events_count"], 2)

    def test_same_network_tuple_after_10_seconds(self):
        events = [
            make_event("2026-12-08T10:00:00Z"),
            make_event("2026-12-08T10:00:11Z"),
        ]

        incidents = build_incidents(events)

        self.assertEqual(len(incidents), 2)

    def test_unavailable_scores_produce_unavailable_status(self):
        events = [
            make_event("2026-12-08T10:00:00Z", flow_id=123),
            make_event("2026-12-08T10:00:01Z", flow_id=123),
        ]

        incident = build_incidents(events)[0]

        self.assertIsNone(incident["max_anomaly_score"])
        self.assertEqual(
            incident["anomaly_aggregation_status"],
            "unavailable",
        )


    def test_multiple_events_with_flow_id_give_high_confidence(self):
        events = [
            make_event("2026-12-08T10:00:00Z", flow_id=123),
            make_event("2026-12-08T10:00:01Z", flow_id=123),
        ]
        incident = build_incidents(events)[0]
        self.assertEqual(incident["confiance"], "haute")

    def test_single_event_with_flow_id_gives_medium_confidence(self):
        event = make_event("2026-12-08T10:00:00Z", flow_id=123)
        incident = build_incidents([event])[0]
        self.assertEqual(incident["confiance"], "moyenne")

    def test_single_event_without_flow_id_gives_low_confidence(self):
        event = make_event("2026-12-08T10:00:00Z")
        incident = build_incidents([event])[0]
        self.assertEqual(incident["confiance"], "faible")

    def test_multiple_network_events_give_medium_confidence(self):
        events = [
            make_event("2026-12-08T10:00:00Z"),
            make_event("2026-12-08T10:00:05Z"),
        ]
        incident = build_incidents(events)[0]
        self.assertEqual(incident["confiance"], "moyenne")

    def test_hypothesis_uses_observed_signature(self):
        event = make_event("2026-12-08T10:00:00Z", flow_id=123)
        event["signature"] = "SSH brute force"
        incident = build_incidents([event])[0]

        self.assertIn("ssh brute force", incident["hypothese"].lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
