import { useCallback, useEffect, useState } from "react";
import {
  Activity, Network, Server, Monitor, ShieldCheck,
  Play, Square, RefreshCw, Wifi, AlertTriangle,
  Cpu, Globe, Terminal, LayoutDashboard, Bell,
  Settings, ChevronRight, Zap, FileText
} from "lucide-react";
import "./App.css";
import AgentPanel from "./AgentPanel"; // Lots 7-8-9

const API = "http://127.0.0.1:8000";

const groups = [
  {
    id: "s1", name: "Switch S1", role: "CLIENTS", color: "cyan",
    hosts: [
      ["h3", "10.0.1.15"], ["h8", "10.0.1.11"], ["h9", "10.0.1.12"]
    ]
  },
  {
    id: "s2", name: "Switch S2", role: "SERVEURS", color: "purple",
    hosts: [
      ["h1", "10.0.2.20"], ["h2", "10.0.2.10"], ["h4", "10.0.2.30"]
    ]
  },
  {
    id: "s3", name: "Switch S3", role: "INTERNES", color: "green",
    hosts: [
      ["h5", "10.0.3.10"], ["h6", "10.0.3.21"], ["h7", "10.0.3.22"]
    ]
  }
];

function StatusPill({ status }) {
  const running = status === "running";
  return (
    <span className={`status-pill ${running ? "online" : "offline"}`}>
      <span className="status-dot" />
      {running ? "En ligne" : "Arrêté"}
    </span>
  );
}

function getLogType(line) {
  const text = line.toLowerCase();

  if (
    text.includes("error") ||
    text.includes("exception") ||
    text.includes("failed") ||
    text.includes("erreur")
  ) return "error";

  if (
    text.includes("warning") ||
    text.includes("deprecated") ||
    text.includes("attention")
  ) return "warning";

  return "info";
}

function App() {
  const [lab, setLab] = useState({
    controller: "stopped",
    topology: "stopped"
  });

  const [logs, setLogs] = useState({
    controller: [],
    topology: []
  });

  const [activeLogTab, setActiveLogTab] = useState("controller");
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const fetchStatus = useCallback(async () => {
    try {
      const response = await fetch(`${API}/api/lab/status`);
      if (!response.ok) throw new Error("Impossible de récupérer le statut");
      const data = await response.json();
      setLab(data);
    } catch {
      setError("Backend inaccessible. Vérifiez que FastAPI est démarré.");
    }
  }, []);

  const fetchLogs = useCallback(async () => {
    try {
      const response = await fetch(`${API}/api/lab/logs`);
      if (!response.ok) throw new Error("Impossible de récupérer les journaux");

      const data = await response.json();
      setLogs({
        controller: data.controller || [],
        topology: data.topology || []
      });
    } catch {
      // Une erreur de lecture des logs ne bloque pas le tableau de bord.
    }
  }, []);

  useEffect(() => {
    fetchStatus();
    fetchLogs();

    const statusTimer = setInterval(fetchStatus, 3000);
    const logsTimer = setInterval(fetchLogs, 3000);

    return () => {
      clearInterval(statusTimer);
      clearInterval(logsTimer);
    };
  }, [fetchStatus, fetchLogs]);

  async function controlLab(action) {
    setLoading(true);
    setMessage("");
    setError("");

    try {
      const response = await fetch(`${API}/api/lab/${action}`, {
        method: "POST"
      });
      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.detail?.message || data.detail || "Une erreur est survenue"
        );
      }

      setMessage(data.message || "Opération terminée.");
      await fetchStatus();
      await fetchLogs();
    } catch (err) {
      setError(err.message || "Erreur de communication avec le backend.");
    } finally {
      setLoading(false);
    }
  }

  const running =
    lab.controller === "running" && lab.topology === "running";

  const displayedLogs = logs[activeLogTab];

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon"><Network size={23} /></div>
          <div>
            <div className="brand-name">SDN<span>LAB</span></div>
            <div className="brand-subtitle">NETWORK CONTROL CENTER</div>
          </div>
        </div>

        <div className="nav-label">MENU PRINCIPAL</div>
        <nav className="navigation">
          <a className="nav-item active" href="#dashboard">
            <LayoutDashboard size={18} /> Dashboard
          </a>
          <a className="nav-item" href="#topology">
            <Network size={18} /> Topologie
          </a>
          <a className="nav-item" href="#agent">
            <ShieldCheck size={18} /> Agent de réponse
          </a>
          <a className="nav-item" href="#alerts">
            <Bell size={18} /> Alertes
            <span className="nav-count">0</span>
          </a>
          <a className="nav-item" href="#experiments">
            <Activity size={18} /> Expériences
          </a>
          <a className="nav-item" href="#results">
            <Terminal size={18} /> Journaux
          </a>
        </nav>

        <div className="sidebar-bottom">
          <div className="connection-card">
            <span className="connection-indicator" />
            <div>
              <strong>API Backend</strong>
              <small>localhost:8000</small>
            </div>
          </div>
          <a className="nav-item" href="#settings">
            <Settings size={18} /> Paramètres
          </a>
          <div className="version">SDN Lab · Version 1.0.0</div>
        </div>
      </aside>

      <main className="main-content" id="dashboard">
        <header className="topbar">
          <div>
            <div className="breadcrumb">
              SDN LAB <ChevronRight size={13} /> OVERVIEW
            </div>
            <h1>Tableau de bord</h1>
            <p className="page-subtitle">
              Surveillance et pilotage de votre infrastructure réseau
            </p>
          </div>
          <div className="topbar-right">
            <div className="live-label"><span /> SYSTEM MONITORING</div>
            <div className="avatar">A</div>
          </div>
        </header>

        <section className="welcome-row">
          <div>
            <h2>Vue d'ensemble du laboratoire</h2>
            <p>Gérez votre infrastructure SDN depuis une interface centralisée.</p>
          </div>
          <button
            className="refresh-button"
            onClick={() => {
              fetchStatus();
              fetchLogs();
            }}
            title="Actualiser"
          >
            <RefreshCw size={16} /> Actualiser
          </button>
        </section>

        {(message || error) && (
          <div className={`notice ${error ? "notice-error" : "notice-success"}`}>
            {error ? <AlertTriangle size={17} /> : <ShieldCheck size={17} />}
            <span>{error || message}</span>
            <button onClick={() => { setMessage(""); setError(""); }}>×</button>
          </div>
        )}

        <section className="stats-grid">
          <div className="stat-card">
            <div className="stat-top">
              <span className="stat-icon cyan-bg"><Activity size={19} /></span>
              <span className="stat-tag">LIVE STATUS</span>
            </div>
            <div className="stat-value">{running ? "Actif" : "Inactif"}</div>
            <div className="stat-caption">État du laboratoire</div>
            <div className="stat-footer">
              <span className="mini-dot" /> Actualisation automatique
            </div>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              <span className="stat-icon purple-bg"><Cpu size={19} /></span>
              <span className="stat-tag">CONTROLLER</span>
            </div>
            <div className="stat-value">
              {lab.controller === "running" ? "Actif" : "Inactif"}
            </div>
            <div className="stat-caption">Contrôleur OS-Ken</div>
            <div className="stat-footer">
              <span className={`mini-dot ${lab.controller === "running" ? "" : "dot-off"}`} />
              Port OpenFlow : 6653
            </div>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              <span className="stat-icon green-bg"><Network size={19} /></span>
              <span className="stat-tag">NETWORK</span>
            </div>
            <div className="stat-value">
              {lab.topology === "running" ? "Active" : "Inactive"}
            </div>
            <div className="stat-caption">Topologie Mininet</div>
            <div className="stat-footer">
              <span className={`mini-dot ${lab.topology === "running" ? "" : "dot-off"}`} />
              3 switches · 9 hôtes
            </div>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              <span className="stat-icon orange-bg"><Server size={19} /></span>
              <span className="stat-tag">INFRASTRUCTURE</span>
            </div>
            <div className="stat-value">13</div>
            <div className="stat-caption">Équipements réseau</div>
            <div className="stat-footer">1 routeur · 3 switches · 9 hôtes</div>
          </div>
        </section>

        <section className="control-panel">
          <div className="panel-heading">
            <div>
              <h3><Zap size={18} /> Contrôle du laboratoire</h3>
              <p>Démarrer ou arrêter l'environnement réseau</p>
            </div>
            <StatusPill status={running ? "running" : "stopped"} />
          </div>

          <div className="control-actions">
            <button
              className="action-button start-button"
              onClick={() => controlLab("start")}
              disabled={loading || running}
            >
              <Play size={17} fill="currentColor" />
              {loading ? "Traitement..." : "Démarrer le laboratoire"}
            </button>
            <button
              className="action-button stop-button"
              onClick={() => controlLab("stop")}
              disabled={
                loading ||
                (!running && lab.controller === "stopped" && lab.topology === "stopped")
              }
            >
              <Square size={16} fill="currentColor" />
              Arrêter le laboratoire
            </button>
          </div>

          <div className="control-hint">
            <ShieldCheck size={14} />
            Les commandes sont exécutées par le backend FastAPI.
          </div>
        </section>

        <section className="topology-section" id="topology">
          <div className="section-heading">
            <div>
              <h3><Network size={18} /> Topologie réseau</h3>
              <p>Architecture logique du laboratoire Mininet</p>
            </div>
            <span className="topology-count">13 NŒUDS</span>
          </div>

          <div className="topology-canvas">
            <div className="router-node">
              <div className="router-symbol"><Globe size={23} /></div>
              <div>
                <strong>Routeur R1</strong>
                <small>Passerelle centrale</small>
              </div>
              <StatusPill status={lab.topology} />
            </div>

            <div className="router-lines">
              {groups.map(group => (
                <div className="router-line" key={group.id} />
              ))}
            </div>

            <div className="switch-grid">
              {groups.map(group => (
                <div className="switch-column" key={group.id}>
                  <div className={`switch-node ${group.color}`}>
                    <Network size={20} />
                    <div>
                      <strong>{group.name}</strong>
                      <small>{group.role}</small>
                    </div>
                    <span className={`node-light ${lab.topology === "running" ? "light-on" : ""}`} />
                  </div>

                  <div className="host-connectors">
                    {group.hosts.map(host => (
                      <div className="host-connector" key={host[0]} />
                    ))}
                  </div>

                  <div className="host-grid">
                    {group.hosts.map(host => (
                      <div className="host-node" key={host[0]}>
                        <Monitor size={18} />
                        <strong>{host[0]}</strong>
                        <small>{host[1]}</small>
                        <span className={`host-status ${lab.topology === "running" ? "host-on" : ""}`} />
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            <div className="topology-legend">
              <span><i className="legend-dot cyan-dot" /> Clients</span>
              <span><i className="legend-dot purple-dot" /> Serveurs</span>
              <span><i className="legend-dot green-dot" /> Réseau interne</span>
            </div>
          </div>
        </section>

        <AgentPanel api={API} />

        <section className="bottom-grid">
          <div className="info-panel" id="alerts">
            <div className="section-heading">
              <div>
                <h3><Bell size={17} /> Alertes système</h3>
                <p>État des composants</p>
              </div>
              <span className="zero-count">0</span>
            </div>
            <div className="empty-state">
              <ShieldCheck size={25} />
              <strong>Aucune alerte</strong>
              <span>Aucun problème signalé par le tableau de bord.</span>
            </div>
          </div>

          <div className="info-panel" id="experiments">
            <div className="section-heading">
              <div>
                <h3><Activity size={17} /> Activité du laboratoire</h3>
                <p>État actuel des services</p>
              </div>
              <Wifi size={17} className="muted-icon" />
            </div>

            <div className="service-row">
              <span className="service-icon"><Cpu size={17} /></span>
              <div>
                <strong>Contrôleur OS-Ken</strong>
                <small>OpenFlow · TCP 6653</small>
              </div>
              <StatusPill status={lab.controller} />
            </div>

            <div className="service-row">
              <span className="service-icon"><Network size={17} /></span>
              <div>
                <strong>Réseau Mininet</strong>
                <small>Topologie virtuelle</small>
              </div>
              <StatusPill status={lab.topology} />
            </div>
          </div>
        </section>

        <section className="logs-panel" id="results">
          <div className="section-heading">
            <div>
              <h3><FileText size={18} /> Console du laboratoire</h3>
              <p>Journaux en temps réel du contrôleur et de la topologie</p>
            </div>
            <button className="refresh-button" onClick={fetchLogs}>
              <RefreshCw size={15} /> Actualiser
            </button>
          </div>

          <div className="log-tabs">
            <button
              className={activeLogTab === "controller" ? "log-tab active" : "log-tab"}
              onClick={() => setActiveLogTab("controller")}
            >
              <Cpu size={15} /> OS-Ken
              <span>{logs.controller.length}</span>
            </button>

            <button
              className={activeLogTab === "topology" ? "log-tab active" : "log-tab"}
              onClick={() => setActiveLogTab("topology")}
            >
              <Network size={15} /> Mininet
              <span>{logs.topology.length}</span>
            </button>
          </div>

          <div className="log-console">
            {displayedLogs.length === 0 ? (
              <div className="logs-empty">
                Aucun journal disponible pour le moment.
              </div>
            ) : (
              displayedLogs.map((line, index) => (
                <div className={`log-line log-${getLogType(line)}`} key={`${activeLogTab}-${index}`}>
                  <span className="log-index">{index + 1}</span>
                  <span className="log-message">{line || " "}</span>
                </div>
              ))
            )}
          </div>

          <div className="logs-footer">
            <span><span className="mini-dot" /> Actualisation automatique toutes les 3 secondes</span>
            <span>{displayedLogs.length} lignes affichées</span>
          </div>
        </section>

        <footer className="footer">
          <span>SDN LAB CONTROL CENTER</span>
          <span>Powered by React · FastAPI · Mininet · OS-Ken</span>
        </footer>
      </main>
    </div>
  );
}

export default App;
