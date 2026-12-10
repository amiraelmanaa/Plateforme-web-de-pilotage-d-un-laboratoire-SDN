# Lots 7, 8 et 9 — Garde-fou, exécution OS-Ken, évaluation (Belkis)

Ces trois lots ferment la chaîne : **Incident (Lot 4) → proposition LLM (Lot 6) → garde-fou (Lot 7) → exécution OpenFlow (Lot 8) → mesures (Lot 9)**. Le principe directeur : *le LLM propose, le garde-fou valide, l'exécution n'applique que ce qui est validé et signé.*

```
                  incident (Lot 4)                         compte rendu
                        │                                ┌──────────────┐
  proposition / signal  ▼                                │              │
  d'erreur (Lot 6) ──► GARDE-FOU (Lot 7) ── validee + ──► EXÉCUTEUR ──► OS-Ken response_executor ──► OVS s1/s2/s3
                        │  C1..C11            signature   (Lot 8)       (meters, drop, hard_timeout)
                        │                                   │
          rejetee_repli ├──► repli classique (Lot 5) ──► revalidé par le garde-fou
     validation_humaine └──► file humaine (analyste) ──► approuvée → revalidée → exécutée
```

## Fichiers ajoutés

| Fichier | Lot | Rôle |
|---|---|---|
| `config/catalogue_actions.json` | 7/8 | Catalogue fermé partagé : 5 actions, niveaux (débits), durées en s, budget, criticité par défaut, services |
| `guardrail/validator.py` | 7 | `GardeFou.evaluer(proposition, incident)` : contrôles C1–C11, statuts, repli, file humaine, journal d'audit |
| `guardrail/impact.py` | 7 | Simulation d'impact sur le graphe NetworkX de `topology_inventory.json` (lecture seule) |
| `guardrail/signature.py` | 7 | Marque de validation : HMAC-SHA256 (secret `GUARDRAIL_SECRET`) |
| `guardrail/repli.py` | 7 | Appel du repli classique du Lot 5 (copie fidèle de sa table si son module est absent) |
| `guardrail/human_queue.py` | 7 | File de validation humaine (`logs/human_queue.jsonl`) |
| `controller/response_executor.py` | 8 | Application OS-Ken : API HTTP locale `127.0.0.1:8081/agent`, règles OpenFlow 1.3, expiration, annulation |
| `execution/executor.py` | 8 | `Executeur.executer(decision)` : refus techniques, ordres au contrôleur, comptes rendus (`logs/execution_reports.jsonl`) |
| `execution/verifier_reseau.py` | 8 | Vérification sur le réseau émulé (VM) |
| `evaluation/scenarios.py` | 9 | Générateur d'incidents étiquetés (8 classes, graine fixe, injections) |
| `evaluation/campagne_decisions.py` | 9 | Campagne comparative classique / LLM seul / hybride / ablations / Oracle |
| `evaluation/campagne_reseau.py`, `lab.py`, `netprobe.py` | 9 | Campagne de mesures réseau dans Mininet (VM) |
| `evaluation/analyse.py` | 9 | Tableaux (IC 95 % bootstrap) et figures |
| `backend/services/agent_pipeline.py` | 6-8 | Routes FastAPI de la chaîne de réponse |
| `tests/test_guardrail.py`, `tests/test_execution.py` | 7/8 | 36 tests (dont injection de prompt et sérialisation OpenFlow) |

Fichiers d'autres membres modifiés (1–2 lignes, à valider par leurs propriétaires) :
`backend/main.py` (inclusion du routeur), `backend/services/controller_service.py` et `scripts/start_lab.sh` (chargement de `response_executor.py` avec `simple_switch_13.py`).

## Lot 7 — contrôles du garde-fou

| Code | Contrôle | Échec → statut |
|---|---|---|
| C1 | Format ; une proposition ne peut pas se déclarer validée (`statut`, `marque_validation`, `signature_validation`) | rejetee_repli |
| C2 | `id_incident` identique à l'incident reçu | rejetee_repli |
| C3 | Action dans le catalogue fermé (`validation_humaine` → file humaine) | rejetee_repli |
| C4 | Niveau ∈ {modere, restrictif, strict}, durée ∈ {courte 60 s, moyenne 300 s} ≤ durée max (réversibilité) | rejetee_repli |
| C5 | Source = hôte *source* de l'incident ; destination de l'ACL ∈ incident | rejetee_repli |
| C6 | Cible connue de l'inventaire, jamais routeur/passerelles/contrôleur | rejetee_repli |
| C7 | Proportionnalité : rien sur gravité faible ; `strict` et quarantaine ⇒ gravité ≥ haute ; `ne_rien_faire` sur haute/critique ⇒ humain | rejetee_repli / validation_humaine |
| C8 | Source critique (serveurs) | validation_humaine |
| C9 | Action au moins aussi restrictive déjà active sur la même source (S5) | rejetee (sans repli) |
| C10 | Budget : ≤ 10 validations / 60 s, ≤ 3 actions actives par hôte | validation_humaine |
| C11 | Simulation d'impact : un service critique serait coupé pour d'autres hôtes | validation_humaine |

En cas de rejet ou de signal d'erreur du LLM, le repli classique est demandé **et revalidé** par les mêmes contrôles ; un repli lui-même rejeté part en validation humaine. Aucun texte libre (justification, signature IDS) n'intervient dans la décision.

## Lot 8 — traduction OpenFlow

| Action | Règles installées sur le switch d'accès de la source | Priorité |
|---|---|---|
| `limiter_debit` | meter KBPS (modere 5 Mbit/s, restrictif 1 Mbit/s, strict 200 kbit/s) + `ip_src=S → meter → NORMAL` | 200 |
| `acl_temporaire` | `ip_src=S, ip_dst=D → drop` | 300 |
| `quarantaine_temporisee` | `ip_src=H → drop` et `ip_dst=H → drop` | 400 |

Chaque règle porte un cookie propre à l'action, `hard_timeout` = durée validée (l'expiration est garantie par le switch même si le contrôleur tombe) et `SEND_FLOW_REM` (l'expiration remonte au contrôleur et devient un compte rendu `expire`). Statuts des comptes rendus : `accepte`, `applique`, `echec`, `expire`, `annule`, `refuse`. L'exécuteur refuse : statut ≠ `validee`, marque absente, signature invalide (décision modifiée ou forgée), rejeu d'une décision déjà exécutée.

## Lancer

Hors VM (aucun réseau requis) :
```bash
pip install networkx os-ken==3.1.1 pytest            # + fastapi pour le backend
python3 -m pytest -q tests/                          # 46 tests
python3 -m evaluation.campagne_decisions --graines 0-9 --n 200 --llm stub
python3 -m evaluation.campagne_decisions --graines 0-9 --n 200 --llm adversarial
python3 -m evaluation.analyse
```

Dans la VM (laboratoire démarré via le dashboard, après `git pull`) :
```bash
cd ~/projet-sdn
source controller/venv/bin/activate && pip install networkx && deactivate   # si absent
sudo pip3 install --break-system-packages networkx                          # python système (scripts sudo)
export GUARDRAIL_SECRET="choisir-un-secret"
# redémarrer le labo (Arrêter puis Démarrer dans le dashboard) pour charger response_executor.py
curl -s http://127.0.0.1:8081/agent/health                                  # {"statut":"ok","switches":[1,2,3]}
DUREE_COURTE_S=20 sudo -E python3 -m execution.verifier_reseau              # Lot 8
sudo -E python3 -m evaluation.campagne_reseau --repetitions 5               # Lot 9, ~15 min
python3 -m evaluation.analyse
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 ; sudo ovs-ofctl -O OpenFlow13 dump-meters s1   # captures
```
Avec Ollama dans la VM : `LLM_BACKEND=ollama python3 -m evaluation.campagne_decisions --llm ollama --graines 0-4 --n 100`.

## Routes API ajoutées
`POST /api/agent/run` · `POST /api/agent/evaluer` · `GET /api/guardrail/queue` · `POST /api/guardrail/queue/{id}/approuver|refuser` · `GET /api/execution/reports?incident_id=` · `GET /api/execution/actions` · `POST /api/execution/actions/{id}/annuler`
(`EXEC_MODE=simule` pour tester sans réseau.)

## Points à régler avec le groupe
- **Lot 5** : le code de Mayssa (`backend/reflex_classical/`, `backend/schemas/decision.py`) n'est pas sur `main` ; seul `test_decision.py` a été fusionné. Le garde-fou l'utilisera automatiquement dès qu'il sera poussé (`traiter_repli_incident(incident, id_proposition, motif)`).
- **Inventaire** : `criticality` vaut `null` pour tous les équipements ; la criticité par défaut est dans `catalogue_actions.json` en attendant qu'Amira la reporte dans `topology_inventory.json`.
- **Lot 6** : pour `quarantaine_temporisee`, `_assembler` remplace `hote_cible` par la victime ; le garde-fou isole toujours `cible.source` (hôte émetteur), conformément au passage MITRE T1021.
