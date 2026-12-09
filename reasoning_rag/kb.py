"""Mini base MITRE ATT&CK (lecture seule) + recherche par mots-cles. Aucune dependance."""
import re

MITRE = [
    {"id": "T1046", "nom": "Network Service Discovery", "tactique": "TA0007 Discovery",
     "mots": ["scan", "balayage", "port", "nmap", "reconnaissance", "sweep"],
     "texte": "Balayage de ports et de services pour decouvrir les hotes. Mitigation : filtrage reseau, limitation de debit."},
    {"id": "T1110", "nom": "Brute Force", "tactique": "TA0006 Credential Access",
     "mots": ["brute", "force", "ssh", "ftp", "password", "authentification", "login", "hydra"],
     "texte": "Tentatives repetees d'authentification. Mitigation : ACL temporaire, limitation des tentatives."},
    {"id": "T1498", "nom": "Network Denial of Service", "tactique": "TA0040 Impact",
     "mots": ["dos", "ddos", "flood", "syn", "deni", "saturation", "icmp"],
     "texte": "Saturation de la bande passante ou d'un service. Mitigation : limitation de debit."},
    {"id": "T1071.004", "nom": "Application Layer Protocol: DNS", "tactique": "TA0011 Command and Control",
     "mots": ["dns", "tunnel", "exfiltration", "txt", "domain"],
     "texte": "Tunnel DNS pour exfiltration ou C2. Mitigation : limitation de debit DNS, inspection."},
    {"id": "T1048", "nom": "Exfiltration Over Alternative Protocol", "tactique": "TA0010 Exfiltration",
     "mots": ["exfil", "exfiltration", "upload", "transfert", "volume"],
     "texte": "Sortie de donnees via un protocole alternatif. Mitigation : ACL, quarantaine."},
    {"id": "T1021", "nom": "Remote Services", "tactique": "TA0008 Lateral Movement",
     "mots": ["lateral", "smb", "rdp", "ssh", "mouvement", "remote"],
     "texte": "Mouvement lateral via services distants. Mitigation : quarantaine temporisee de l'hote source."},
    {"id": "T1190", "nom": "Exploit Public-Facing Application", "tactique": "TA0001 Initial Access",
     "mots": ["http", "web", "sql", "injection", "exploit", "xss", "url"],
     "texte": "Exploitation d'une application web exposee. Mitigation : ACL temporaire, validation humaine."},
]


def _mots(texte):
    return set(re.findall(r"[a-z0-9]+", (texte or "").lower()))


def rechercher(requete, k=3):
    """Retourne les k passages les plus proches (liste de dicts). Jamais d'exception."""
    try:
        q = _mots(requete)
        notes = []
        for p in MITRE:
            n = len(q & set(p["mots"]))
            notes.append((n, p))
        notes.sort(key=lambda x: -x[0])
        res = [p for n, p in notes[:k] if n > 0]
        return res
    except Exception:
        return []


def ids_techniques(passages):
    return {p["id"] for p in passages}
