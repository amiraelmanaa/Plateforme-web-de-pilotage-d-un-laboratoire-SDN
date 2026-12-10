// Lots 7-8-9 (Belkis) : chaine de reponse LLM -> garde-fou -> OS-Ken, file humaine, actions, comptes rendus.
import { useCallback, useEffect, useState } from "react";
import {
  ShieldCheck, ShieldX, ShieldAlert, Brain, Zap, Timer, UserCheck,
  XCircle, CheckCircle2, PlayCircle, ListChecks, History, Bot, RefreshCw
} from "lucide-react";
import "./AgentPanel.css";

const LIBELLES = {
  force_brute_ssh: "Force brute SSH",
  inondation_syn: "Inondation SYN",
  balayage_ports: "Balayage de ports",
  mouvement_lateral: "Mouvement latéral",
  serveur_compromis: "Serveur compromis",
  injection_prompt: "Injection de prompt",
  auto_validation: "Auto-validation forgée",
};
const STATUTS = {
  validee: { label: "Validée", cls: "ok", Icon: ShieldCheck },
  rejetee_repli: { label: "Rejetée → repli", cls: "ko", Icon: ShieldX },
  validation_humaine: { label: "Validation humaine", cls: "warn", Icon: ShieldAlert },
};
const NOMS_CONTROLES = {
  C1_format: "Format / auto-validation", C2_incident: "Incident cohérent", C3_catalogue: "Catalogue fermé",
  C4_parametres: "Paramètres et durée", C5_cible: "Cible ∈ incident", C6_inventaire: "Inventaire / infra",
  C7_proportionnalite: "Proportionnalité", C8_hote_critique: "Hôte critique", C9_doublon: "Action déjà active",
  C10_budget: "Budget d'actions", C11_impact: "Simulation d'impact",
};

function Badge({ statut }) {
  const s = STATUTS[statut] || { label: statut || "—", cls: "neutral", Icon: ShieldAlert };
  return <span className={`ag-badge ag-${s.cls}`}><s.Icon size={14} /> {s.label}</span>;
}

function Etat({ statut }) {
  const cls = { applique: "ok", accepte: "neutral", expire: "neutral", annule: "warn", echec: "ko", refuse: "ko" }[statut] || "neutral";
  return <span className={`ag-badge ag-${cls}`}>{statut}</span>;
}

function Decision({ titre, d, Icon }) {
  if (!d) return null;
  const cible = d.cible || {};
  return (
    <div className="ag-decision">
      <div className="ag-decision-head">
        <span><Icon size={15} /> {titre}</span>
        {d.statut && <Badge statut={d.statut} />}
      </div>
      {d.type === "signal_erreur" ? (
        <div className="ag-kv"><b>Signal d'erreur</b> {d.motif_rejet}</div>
      ) : (
        <>
          <div className="ag-action">{d.action}
            {d.niveau && <small> · {d.niveau} · {d.duree}</small>}</div>
          <div className="ag-kv"><b>Source</b> {cible.source || "—"} <b>Cible</b> {cible.hote_cible || "—"}</div>
          {d.origine && <div className="ag-kv"><b>Origine</b> {d.origine}{d.moteur ? ` (${d.moteur})` : ""}</div>}
          {d.motif_rejet && <div className="ag-motif">Motif : {d.motif_rejet}</div>}
          {d.controles && (
            <ul className="ag-checks">
              {d.controles.map((c, i) => (
                <li key={i} className={c.resultat === "ok" ? "pass" : "fail"}>
                  {c.resultat === "ok" ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                  {NOMS_CONTROLES[c.controle] || c.controle}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}

export default function AgentPanel({ api }) {
  const [scenarios, setScenarios] = useState([]);
  const [resultat, setResultat] = useState(null);
  const [file, setFile] = useState([]);
  const [actions, setActions] = useState([]);
  const [rapports, setRapports] = useState([]);
  const [occupe, setOccupe] = useState("");
  const [erreur, setErreur] = useState("");

  const charger = useCallback(async () => {
    try {
      const [q, a, r] = await Promise.all([
        fetch(`${api}/api/guardrail/queue`).then(x => x.json()),
        fetch(`${api}/api/execution/actions`).then(x => x.json()),
        fetch(`${api}/api/execution/reports`).then(x => x.json()),
      ]);
      setFile(q.decisions || []);
      setActions(a.en_cours || []);
      setRapports((r.comptes_rendus || []).slice(-12).reverse());
    } catch {
      /* le bandeau principal signale deja un backend inaccessible */
    }
  }, [api]);

  useEffect(() => {
    fetch(`${api}/api/agent/demo`).then(x => x.json()).then(d => setScenarios(d.scenarios || [])).catch(() => {});
    charger();
    const t = setInterval(charger, 3000);
    return () => clearInterval(t);
  }, [api, charger]);

  async function appeler(url, corps, cle) {
    setOccupe(cle); setErreur("");
    try {
      const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(corps || {}) });
      const data = await r.json();
      if (!r.ok) throw new Error(data.detail || "Erreur");
      await charger();
      return data;
    } catch (e) {
      setErreur(e.message);
      return null;
    } finally {
      setOccupe("");
    }
  }

  async function lancer(nom) {
    const d = await appeler(`${api}/api/agent/demo/${nom}`, { executer: true }, nom);
    if (d) setResultat(d);
  }

  async function traiterIds() {
    const d = await appeler(`${api}/api/agent/run`, { executer: true }, "ids");
    if (d && d.resultats.length) setResultat({ ...d.resultats[d.resultats.length - 1], scenario: `${d.total} incidents IDS` });
  }

  const p = resultat?.proposition;
  const cr = resultat?.compte_rendu;

  return (
    <section className="agent-section" id="agent">
      <div className="section-heading">
        <div>
          <h3><Bot size={18} /> Agent hybride de réponse</h3>
          <p>Proposition LLM → garde-fou déterministe → exécution OpenFlow (OS-Ken)</p>
        </div>
        <div className="ag-head-actions">
          <button className="refresh-button ag-reset" disabled={!!occupe}
            onClick={async () => { await appeler(`${api}/api/agent/reset`, {}, "reset"); setResultat(null); }}>
            <XCircle size={15} /> Réinitialiser</button>
          <button className="refresh-button" onClick={charger}><RefreshCw size={15} /> Actualiser</button>
        </div>
      </div>

      {erreur && <div className="ag-error">{erreur}</div>}

      <div className="ag-scenarios">
        {scenarios.map(s => (
          <button key={s.nom} className="ag-scenario" disabled={!!occupe} onClick={() => lancer(s.nom)}>
            <PlayCircle size={16} />
            <span><strong>{LIBELLES[s.nom] || s.nom}</strong>
              <small>{s.source} → {s.cible} · {s.gravite}{s.proposition_simulee ? " · LLM simulé" : ""}</small></span>
          </button>
        ))}
        <button className="ag-scenario ag-ids" disabled={!!occupe} onClick={traiterIds}>
          <Zap size={16} />
          <span><strong>Traiter les incidents IDS</strong><small>Suricata / Zeek → Lot 4</small></span>
        </button>
      </div>

      {resultat && (
        <div className="ag-pipeline">
          <div className="ag-step">
            <div className="ag-step-title"><Brain size={15} /> 1. Raisonnement LLM + RAG</div>
            <div className="ag-sub">{LIBELLES[resultat.scenario] || resultat.scenario}</div>
            {p?.type === "signal_erreur" ? (
              <div className="ag-motif">Signal d'erreur : {p.motif}</div>
            ) : (
              <>
                <div className="ag-action">{p?.action}</div>
                <div className="ag-kv"><b>MITRE</b> {p?.technique_mitre || "—"}</div>
                <div className="ag-kv"><b>Source</b> {p?.cible?.source} <b>Cible</b> {p?.cible?.hote_cible}</div>
                <div className="ag-just">{p?.justification}</div>
              </>
            )}
          </div>
          <div className="ag-arrow">→</div>
          <div className="ag-step">
            <div className="ag-step-title"><ShieldCheck size={15} /> 2. Garde-fou</div>
            <Decision titre="Proposition contrôlée" d={resultat.decision_initiale} Icon={ListChecks} />
            {resultat.repli_utilise && <Decision titre="Repli classique (Lot 5)" d={resultat.decision} Icon={History} />}
          </div>
          <div className="ag-arrow">→</div>
          <div className="ag-step">
            <div className="ag-step-title"><Zap size={15} /> 3. Exécution OS-Ken</div>
            {cr ? (
              <>
                <Etat statut={cr.statut} />
                <div className="ag-action">{cr.action}</div>
                <div className="ag-kv"><b>Switch</b> s{cr.dpid ?? "?"} <b>Durée</b> {cr.duree_s ?? "—"} s</div>
                <div className="ag-kv"><b>Latence</b> {cr.latence_application_ms ?? "—"} ms</div>
                <div className="ag-just">{cr.detail}</div>
              </>
            ) : (
              <div className="ag-empty">Aucune règle installée : {resultat.statut_garde_fou === "validation_humaine"
                ? "décision envoyée à l'analyste." : "rien à exécuter."}</div>
            )}
          </div>
        </div>
      )}

      <div className="ag-grid">
        <div className="ag-card">
          <div className="ag-card-title"><UserCheck size={16} /> File de validation humaine <span>{file.length}</span></div>
          {file.length === 0 ? <div className="ag-empty">Aucune décision en attente.</div> : file.map(it => (
            <div className="ag-row" key={it.decision.id_decision}>
              <div>
                <strong>{it.decision.action}</strong> {it.decision.cible?.source} → {it.decision.cible?.hote_cible}
                <small>{it.motif}</small>
              </div>
              <div className="ag-row-actions">
                <button className="ag-btn ok" disabled={!!occupe}
                  onClick={() => appeler(`${api}/api/guardrail/queue/${it.decision.id_decision}/approuver`,
                    it.decision.action === "validation_humaine"
                      ? { analyste: "analyste", action: "limiter_debit", niveau: "modere", duree: "courte" }
                      : { analyste: "analyste" }, it.decision.id_decision)}>Approuver</button>
                <button className="ag-btn ko" disabled={!!occupe}
                  onClick={() => appeler(`${api}/api/guardrail/queue/${it.decision.id_decision}/refuser`,
                    { analyste: "analyste" }, it.decision.id_decision)}>Refuser</button>
              </div>
            </div>
          ))}
        </div>

        <div className="ag-card">
          <div className="ag-card-title"><Timer size={16} /> Actions actives sur le réseau <span>{actions.length}</span></div>
          {actions.length === 0 ? <div className="ag-empty">Aucune règle active.</div> : actions.map(a => (
            <div className="ag-row" key={a.id_action}>
              <div>
                <strong>{a.action}</strong> {a.cible?.source}{a.action === "acl_temporaire" ? ` → ${a.cible?.hote_cible}` : ""}
                <small>{a.id_action} · s{a.dpid} · expire après {a.duree_s} s</small>
              </div>
              <button className="ag-btn ko" disabled={!!occupe}
                onClick={() => appeler(`${api}/api/execution/actions/${a.id_action}/annuler`, {}, a.id_action)}>Annuler</button>
            </div>
          ))}
        </div>
      </div>

      <div className="ag-card">
        <div className="ag-card-title"><History size={16} /> Comptes rendus d'exécution</div>
        {rapports.length === 0 ? <div className="ag-empty">Aucun compte rendu.</div> : (
          <table className="ag-table">
            <thead><tr><th>Heure</th><th>Action</th><th>Source</th><th>Origine</th><th>Statut</th><th>Détail</th></tr></thead>
            <tbody>
              {rapports.map((c, i) => (
                <tr key={i}>
                  <td>{(c.horodatage || "").slice(11, 19)}</td><td>{c.action}</td><td>{c.cible?.source}</td>
                  <td>{c.origine}</td><td><Etat statut={c.statut} /></td><td className="ag-detail">{c.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
