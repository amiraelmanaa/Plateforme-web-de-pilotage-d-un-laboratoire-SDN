"""Simulation d'impact d'une action sur le graphe de topologie (Lot 7).

Le graphe NetworkX est construit a partir de config/topology_inventory.json
(lecture seule). On enumere les flux legitimes (chaque hote vers chaque service
declare), on applique l'action sur une copie du graphe / des regles, puis on
compte les flux coupes ou degrades. Les flux emis par la source suspecte sont
l'effet voulu de l'action ; seuls les autres flux sont un dommage collateral."""
import networkx as nx

from . import catalogue as cat


def construire_graphe():
    inv = cat.inventaire()
    g = nx.Graph()
    for a in inv.get("assets", []):
        g.add_node(a["ip"], type="host", id=a["id"], zone=a.get("zone"))
        g.add_edge(a["ip"], a["connected_to"])
    for d in inv.get("network_devices", []):
        g.add_node(d["id"], type=d["type"])
        if d["type"] == "router":
            for itf in d.get("interfaces", []):
                g.add_edge(d["id"], itf["connected_to"])
    return g


def flux_legitimes():
    """Liste de (client_ip, serveur_ip, service)."""
    hotes = cat.hotes()
    flux = []
    for serveur, svcs in cat.services().items():
        for client in hotes:
            if client != serveur:
                for s in svcs:
                    flux.append((client, serveur, s))
    return flux


def simuler(action, cible):
    """action : nom du catalogue ; cible : {source, hote_cible}. Retourne un rapport d'impact."""
    g = construire_graphe()
    src = (cible or {}).get("source")
    dst = (cible or {}).get("hote_cible")
    coupes, degrades = [], []
    g_apres = g.copy()
    if action == "quarantaine_temporisee" and src in g_apres:
        g_apres.remove_node(src)

    for (c, s, svc) in flux_legitimes():
        if c not in g or s not in g:
            continue
        joignable = c in g_apres and s in g_apres and nx.has_path(g_apres, c, s)
        if action == "acl_temporaire" and c == src and s == dst:
            joignable = False
        if not joignable:
            coupes.append({"client": c, "serveur": s, "service": svc})
        elif action == "limiter_debit" and c == src:
            degrades.append({"client": c, "serveur": s, "service": svc})

    collateraux = [f for f in coupes if f["client"] != src]
    services_critiques = sorted({"%s:%s" % (f["serveur"], f["service"]) for f in collateraux
                                 if cat.criticite(f["serveur"]) in ("haute", "critique")})
    return {
        "action": action,
        "flux_legitimes_total": len(flux_legitimes()),
        "flux_coupes": len(coupes),
        "flux_degrades": len(degrades),
        "flux_collateraux_coupes": len(collateraux),
        "services_critiques_impactes": services_critiques,
        "risque": "eleve" if services_critiques else ("modere" if collateraux else "faible"),
    }
