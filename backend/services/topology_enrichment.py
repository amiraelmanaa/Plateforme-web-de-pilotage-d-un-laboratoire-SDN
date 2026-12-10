import ipaddress
import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INVENTORY = PROJECT_ROOT / "config" / "topology_inventory.json"


class TopologyEnricher:
    def __init__(self, inventory_path=DEFAULT_INVENTORY):
        with open(inventory_path, encoding="utf-8") as file:
            self.inventory = json.load(file)

        self.ip_index = {}

        for asset in self.inventory.get("assets", []):
            self.ip_index[asset["ip"]] = {
                "device_id": asset["id"],
                "device_type": asset["type"],
                "zone": asset.get("zone"),
                "connected_to": asset.get("connected_to"),
                "criticality": asset.get("criticality")
            }

        for device in self.inventory.get("network_devices", []):
            if device.get("type") == "router":
                for interface in device.get("interfaces", []):
                    self.ip_index[interface["ip"]] = {
                        "device_id": device["id"],
                        "device_type": "router",
                        "interface": interface["name"],
                        "zone": interface.get("zone"),
                        "connected_to": interface.get("connected_to"),
                        "criticality": device.get("criticality")
                    }

    def lookup_ip(self, ip):
        if not ip:
            return {
                "known": False,
                "ip": ip,
                "device_id": None,
                "zone": None,
                "criticality": None
            }

        try:
            normalized_ip = str(ipaddress.ip_address(ip))
        except ValueError:
            normalized_ip = ip

        asset = self.ip_index.get(normalized_ip)

        if asset is None:
            return {
                "known": False,
                "ip": normalized_ip,
                "device_id": None,
                "zone": None,
                "criticality": None
            }

        return {
            "known": True,
            "ip": normalized_ip,
            **asset
        }

    def enrich_event(self, event):
        enriched = dict(event)
        enriched["topology"] = {
            "src": self.lookup_ip(event.get("src_ip")),
            "dest": self.lookup_ip(event.get("dest_ip"))
        }
        return enriched


_default_enricher = None


def enrich_event(event):
    global _default_enricher
    if _default_enricher is None:
        _default_enricher = TopologyEnricher()
    return _default_enricher.enrich_event(event)
