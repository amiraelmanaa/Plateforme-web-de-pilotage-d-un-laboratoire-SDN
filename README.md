# Agent hybride de triage et de réponse aux incidents réseau

Plateforme SDN (Mininet, Open vSwitch, OS-Ken) qui détecte les attaques avec Suricata et Zeek, les regroupe en incidents, propose une réponse avec un LLM local guidé par MITRE ATT&CK, la valide par un garde-fou déterministe et l'applique sous forme de règles OpenFlow temporaires. Tout fonctionne dans un laboratoire isolé, jamais sur un réseau réel.

Groupe : Amira, Emna, Mayssa, Ameni, Belkis, Islem.

## 1. Architecture

```
Mininet (h1..h9, s1..s3, r1)
  └─ Suricata / Zeek ─► Perception (lot 2) ─► Score d'anomalie (lot 3) ─► Incidents (lot 4)
                                                                             │
                     Niveau réflexe / méthode classique (lot 5) ◄─ repli ─┐  ▼
                                                     LLM + RAG MITRE (lot 6) ─► Garde-fou (lot 7)
                                                                                     │ décision validée et signée
                                                     OS-Ken + Open vSwitch ◄─ Exécution (lot 8)
                                                                                     │ comptes rendus
                                                                              Évaluation (lot 9)
```

| Dossier | Lot | Contenu |
|---|---|---|
| `topology/`, `scripts/`, `config/topology_inventory.json` | 1 | Topologie Mininet à 3 zones, trafic légitime, inventaire |
| `backend/services/ids_*.py`, `zeek_collector.py` | 2 | Lecture et normalisation Suricata/Zeek, agrégation |
| `anomaly/` | 3 | Isolation Forest, `enrich_events()` |
| `backend/services/incident_builder.py`, `schemas/` | 4 | Corrélation en incidents |
| `backend/reflex_classical/`, `backend/schemas/decision.py` | 5 | Règles réflexes, méthode classique, repli |
| `reasoning_rag/` | 6 | Raisonnement LLM (Ollama ou bouchon) et RAG MITRE |
| `guardrail/`, `config/catalogue_actions.json` | 7 | Garde-fou, simulation d'impact, file humaine |
| `controller/response_executor.py`, `execution/` | 8 | Règles OpenFlow, expiration, comptes rendus |
| `evaluation/` | 9 | Campagnes, métriques, figures |
| `backend/main.py`, `frontend/` | – | API FastAPI et tableau de bord React |

Topologie : zone clients 10.0.1.0/24 (h3 10.0.1.15, h8 10.0.1.11, h9 10.0.1.12), zone serveurs 10.0.2.0/24 (h1 Web 10.0.2.20, h2 SSH 10.0.2.10, h4 DNS 10.0.2.30), zone interne 10.0.3.0/24 (h5 10.0.3.10, h6 10.0.3.21, h7 10.0.3.22), routeur r1, switches s1 à s3, contrôleur OS-Ken sur 127.0.0.1:6653.

## 2. Installation pas à pas

### Étape 1 : la machine virtuelle

La VM fournie (Ubuntu 24.04, disque `Ubuntu-Mininet-disk1.vmdk`) contient déjà Mininet, Open vSwitch, OS-Ken 3.1.1 (dans `controller/venv`), Suricata 7, Zeek (`/opt/zeek/bin/zeek`), le backend et le frontend.

- **VMware Workstation** : ouvrir `Ubuntu-Mininet.vmx`, répondre « I copied it ».
- **VirtualBox** : Nouvelle machine → Linux / Ubuntu 64 bits, 4 Go de RAM, 2 CPU → « Utiliser un disque dur existant » → `Ubuntu-Mininet-disk1.vmdk`. Dans Configuration → Système, cocher « Activer EFI ». Si le démarrage échoue, choisir dans le menu EFI : Boot Maintenance Manager → Boot From File → `EFI/ubuntu/shimx64.efi`.

### Étape 2 : le code

```bash
cd ~/projet-sdn
git pull
```

### Étape 3 : les dépendances

```bash
backend/venv/bin/pip install networkx            # backend FastAPI
controller/venv/bin/pip install networkx pytest   # tests du contrôleur
sudo pip3 install --break-system-packages networkx
sudo apt install -y python3-matplotlib python3-sklearn python3-pandas python3-joblib
cd frontend && npm install && cd ..
```

### Étape 4 : les services

```bash
export GUARDRAIL_SECRET="un-secret"                   # secret de signature des décisions
sudo systemctl restart sdn-backend.service            # API sur http://127.0.0.1:8000
curl -s http://127.0.0.1:8000/api/health              # {"status":"healthy",...}
cd frontend && npm run dev -- --port 5174             # tableau de bord (laisser ouvert)
```

### Étape 5 : démarrer le laboratoire

Ouvrir http://localhost:5174 et cliquer sur **Démarrer le laboratoire** (ou `curl -X POST http://127.0.0.1:8000/api/lab/start`). Le contrôleur charge `simple_switch_13.py` et `response_executor.py`, puis la topologie démarre. Vérification :

```bash
curl -s http://127.0.0.1:8081/agent/health            # {"statut": "ok", "switches": [1, 2, 3]}
```

Pour lancer une commande dans un hôte Mininet :

```bash
hx() { local h=$1; shift; sudo mnexec -a "$(pgrep -f "^bash --norc --noediting -is mininet:$h$")" "$@"; }
hx h8 ping -c 3 10.0.2.20
```

## 3. Utilisation

| Fonction | Commande ou écran |
|---|---|
| Événements IDS normalisés | `curl -s http://127.0.0.1:8000/api/ids/events` |
| Incidents corrélés | `curl -s http://127.0.0.1:8000/api/incidents` |
| Traiter les incidents (LLM → garde-fou → OS-Ken) | tableau de bord, « Agent de réponse » → « Traiter les incidents IDS », ou `POST /api/agent/run` |
| Scénarios de démonstration | boutons « Force brute SSH », « Injection de prompt », « Serveur compromis »… (`POST /api/agent/demo/{nom}`) |
| File de validation humaine | panneau « File de validation humaine » (`GET /api/guardrail/queue`) |
| Actions actives, annulation | panneau « Actions actives » (`POST /api/execution/actions/{id}/annuler`) |
| Comptes rendus d'exécution | `GET /api/execution/reports` |
| Règles installées | `sudo ovs-ofctl -O OpenFlow13 dump-flows s1` et `dump-meters s1` |
| Remise à zéro de la démonstration | bouton « Réinitialiser » (`POST /api/agent/reset`) |

LLM : par défaut, le bouchon déterministe du lot 6. Pour le modèle local : installer Ollama, `ollama pull qwen2.5:7b-instruct-q4_K_M`, puis `export LLM_BACKEND=ollama` avant de redémarrer le backend.

## 4. Tests et reproduction des résultats

```bash
controller/venv/bin/python -m pytest -q -W ignore tests/                       # 46 tests
python3 reasoning_rag/tests/test_reasoning.py                                   # lot 6
DUREE_COURTE_S=20 sudo -E python3 -m execution.verifier_reseau                  # lot 8 : 20/20
python3 -m evaluation.campagne_decisions --graines 0-9 --n 200 --llm adversarial # lot 9, décision
sudo -E python3 -m evaluation.campagne_reseau --repetitions 5                   # lot 9, réseau (~15 min)
sudo chown -R $USER:$USER evaluation/results logs && python3 -m evaluation.analyse
```

Lot 3 (modèle d'anomalie) : `anomaly/gen_traffic.sh`, `anomaly/gen_attack.sh`, `anomaly/process.sh normal|attack`, puis `cd anomaly && python3 train_eval.py`. Les données brutes `anomaly/data/` (environ 400 Mo) ne sont pas versionnées.

Les résultats sont écrits dans `evaluation/results/` avec un `run.json` (graines, version du prompt, du catalogue et commit).

## 5. Dépannage

| Symptôme | Solution |
|---|---|
| « Backend inaccessible » dans le tableau de bord | `journalctl -u sdn-backend.service -n 30` ; un module manquant s'installe avec `backend/venv/bin/pip install <module>` |
| `curl :8081/agent/health` ne répond pas | arrêter puis démarrer le laboratoire pour recharger `response_executor.py` |
| `No module named os_ken` dans les tests | lancer pytest avec `controller/venv/bin/python` |
| `Permission denied` sur `evaluation/results` ou `logs` | `sudo chown -R $USER:$USER evaluation/results logs` |
| Mininet bloqué après un arrêt brutal | `sudo mn -c` puis redémarrer le laboratoire |
