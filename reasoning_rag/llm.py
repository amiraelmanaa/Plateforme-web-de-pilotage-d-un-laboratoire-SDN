"""Clients LLM. 'stub' = bouchon deterministe (aucune installation). 'ollama' = modele local."""
import json
import socket
import urllib.request
import urllib.error


class LLMIndisponible(Exception):
    pass


class LLMDelai(Exception):
    pass


def _stub(prompt):
    p = prompt.lower()
    def a(action, tech, classe, niveau="modere"):
        return {"classe_incident": classe, "technique_mitre": tech, "action": action,
                "cible": {}, "parametres": {"niveau": niveau, "duree": "courte"},
                "justification": "Proposition produite par le bouchon de test (regles simples)."}
    if "brute" in p or "ssh" in p:
        return a("acl_temporaire", "T1110", "force_brute", "strict")
    if "tunnel" in p or "exfil" in p:
        return a("limiter_debit", "T1071.004", "tunnel_dns")
    if "flood" in p or "dos" in p:
        return a("limiter_debit", "T1498", "deni_de_service", "restrictif")
    if "scan" in p or "balayage" in p:
        return a("limiter_debit", "T1046", "reconnaissance")
    return a("validation_humaine", "inconnue", "indetermine")


def generer(prompt, schema, backend="stub", delai=15.0, modele="qwen2.5:7b-instruct-q4_K_M"):
    """Retourne le texte brut (JSON). Leve LLMIndisponible ou LLMDelai."""
    if backend == "stub":
        return json.dumps(_stub(prompt))
    if backend != "ollama":
        raise LLMIndisponible("backend inconnu")
    corps = json.dumps({"model": modele, "stream": False, "format": schema,
                        "options": {"temperature": 0, "seed": 42},
                        "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request("http://localhost:11434/api/chat", data=corps,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=max(delai, 0.1)) as r:
            return json.loads(r.read().decode())["message"]["content"]
    except (socket.timeout, TimeoutError):
        raise LLMDelai()
    except urllib.error.URLError as e:
        if isinstance(getattr(e, "reason", None), (socket.timeout, TimeoutError)):
            raise LLMDelai()
        raise LLMIndisponible(str(e))
    except Exception as e:
        raise LLMIndisponible(str(e))
