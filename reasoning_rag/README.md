# Lot 6 - Raisonnement LLM local et RAG MITRE ATT&CK

## Utilisation
Importer la fonction : from reasoning_rag import raisonner
Appeler : resultat = raisonner(incident_dict)
Renvoie toujours soit une Action proposee (schema 5.3.3), soit un Signal d'erreur (schema 5.3.4), sans lever d'exception.

## Lancer les tests
python reasoning_rag/tests/test_reasoning.py

## Modes LLM
- Par defaut : client bouchon deterministe (aucune dependance, fonctionne sans Ollama ni VM).
- Avec Ollama local : definir LLM_BACKEND=ollama.
