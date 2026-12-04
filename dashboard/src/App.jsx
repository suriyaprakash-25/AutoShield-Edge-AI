import { useState } from "react";
import useBackend from "./hooks/useBackend";
import IncidentLog from "./components/IncidentLog";
import PipelinePanels from "./components/PipelinePanels";
import TrafficFeed from "./components/TrafficFeed";

const STATUS_TONE = {
  ONLINE: "green",
  DEGRADED: "amber",
  "MODEL ERROR": "red",
  OFFLINE: "red",
};

function ShieldMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 40 44" aria-hidden="true">
      <path d="M20 2 37 9v13c0 10-7.6 17-17 20C10.6 39 3 32 3 22V9Z" />
      <path d="m12 22 5 5 11-12" />
    </svg>
  );
}

function Header({ backend }) {
  const state = backend.connectionState;
  return (
    <header className="app-header">
      <div className="brand">
        <ShieldMark />
        <div>
          <h1>AutoShield Edge AI</h1>
          <p>Hybrid-v4 Edge IDPS · Stage-2 virtual POC</p>
        </div>
      </div>
      <div className="header-actions">
        <div className={`system-state tone-${STATUS_TONE[state]}`} data-testid="system-state">
          <span className="state-dot" />
          <div>
            <span>System</span>
            <strong>{state}</strong>
          </div>
        </div>
        <button className="button secondary" onClick={backend.reconnect}>Reconnect</button>
      </div>
    </header>
  );
}

function ModelStatus({ info, health }) {
  const specialists = info?.specialists || [];
  return (
    <section className="panel model-panel">
      <div className="panel-heading">
        <div>
          <span className="eyebrow">Frozen detector</span>
          <h2>{info?.model || health?.model || "Model unavailable"}</h2>
        </div>
        <span className={`integrity ${info ? "verified" : "unavailable"}`}>
          {info ? "Integrity verified" : "Unavailable"}
        </span>
      </div>
      <div className="model-facts">
        <div><span>Runtime</span><strong>{info?.runtime || "—"}</strong></div>
        <div><span>Window</span><strong>{info ? `${info.window_ms} ms` : "—"}</strong></div>
        <div><span>Allowlisted IDs</span><strong>{info?.allowlisted_ids ?? "—"}</strong></div>
        <div><span>Enforcement</span><strong>Virtual POC</strong></div>
      </div>
      <div className="specialists">
        <span className="field-label">ML specialists</span>
        {specialists.length ? specialists.map((specialist) => (
          <div className="specialist" key={specialist.can_id}>
            <span className="mono">{specialist.can_id}</span>
            <strong>{specialist.name.toLowerCase() === "rpm" ? "RPM" : specialist.name.charAt(0).toUpperCase() + specialist.name.slice(1)}</strong>
            <small>{specialist.feature_count} features</small>
          </div>
        )) : <p className="empty-inline">No model metadata available</p>}
      </div>
    </section>
  );
}

function MetricCard({ label, value, accent }) {
  return (
    <div className={`metric-card ${accent ? `metric-${accent}` : ""}`}>
      <span>{label}</span>
      <strong className="mono">{Number(value || 0).toLocaleString()}</strong>
    </div>
  );
}

function Metrics({ metrics }) {
  return (
    <section className="metrics-grid" aria-label="Live backend metrics">
      <MetricCard label="Frames processed" value={metrics.frames_processed} />
      <MetricCard label="Current bus rate" value={metrics.current_bus_rate_fps} accent="cyan" />
      <MetricCard label="Model alerts" value={metrics.model_alerts} accent="amber" />
      <MetricCard label="Allowed" value={metrics.allowed} accent="green" />
      <MetricCard label="Alerted" value={metrics.alerted} accent="amber" />
      <MetricCard label="Rate-limited" value={metrics.rate_limited} accent="purple" />
      <MetricCard label="Dropped" value={metrics.dropped} accent="red" />
      <MetricCard label="Active incidents" value={metrics.active_incidents} accent="red" />
    </section>
  );
}

function ConnectionNotice({ backend }) {
  if (backend.connectionState === "ONLINE") return null;
  const explanations = {
    OFFLINE: `Backend unavailable at ${backend.apiBase}. Live data is stopped; no simulated fallback is running.`,
    DEGRADED: "REST API is available, but the real-time event stream is reconnecting.",
    "MODEL ERROR": backend.health?.error || "Hybrid-v4 failed startup validation. Detection is unavailable.",
  };
  return (
    <div className={`connection-notice tone-${STATUS_TONE[backend.connectionState]}`} role="alert">
      <strong>{backend.connectionState}</strong>
      <span>{explanations[backend.connectionState]}</span>
    </div>
  );
}

export default function App() {
  const backend = useBackend();
  const [resetError, setResetError] = useState(null);

  const handleReset = async () => {
    setResetError(null);
    try {
      await backend.reset();
    } catch (error) {
      setResetError(error.message);
    }
  };

  return (
    <div className="app-shell">
      <Header backend={backend} />
      <ConnectionNotice backend={backend} />

      <main className="dashboard">
        <div className="summary-row">
          <ModelStatus info={backend.modelInfo} health={backend.health} />
          <Metrics metrics={backend.metrics} />
        </div>

        <div className="toolbar">
          <div>
            <span className="stream-indicator"><i className={backend.wsConnected ? "live" : ""} />Backend event stream</span>
            <span className="run-id mono">Run {backend.systemStatus?.run_id?.slice(0, 8) || "—"}</span>
          </div>
          <div>
            {(resetError || backend.error) && <span className="toolbar-error">{resetError || backend.error}</span>}
            <button className="button" onClick={handleReset} disabled={backend.connectionState === "OFFLINE"}>Reset pipeline</button>
          </div>
        </div>

        <div className="workspace-grid">
          <TrafficFeed frames={backend.frames} online={backend.connectionState === "ONLINE"} />
          <PipelinePanels
            detection={backend.latestDetection}
            pipeline={backend.latestPipeline}
            modelInfo={backend.modelInfo}
          />
          <IncidentLog incidents={backend.incidents} />
        </div>
      </main>

      <footer>
        <span>Virtual defense actions only · No physical ECU isolation</span>
        <span className="mono">Schema v1 · Python + NumPy</span>
      </footer>
    </div>
  );
}
