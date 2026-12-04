function riskClass(level) {
  return `risk-${String(level || "low").toLowerCase()}`;
}

function Incident({ incident }) {
  const risk = incident.risk || {};
  return (
    <article className="incident-card">
      <div className="incident-topline">
        <div>
          <span className="mono incident-time">{new Date(incident.timestamp).toLocaleTimeString()}</span>
          <strong className="mono">{incident.can_id}</strong>
        </div>
        <span className={`risk-badge ${riskClass(risk.level)}`}>{risk.level || "—"}</span>
      </div>
      <div className="incident-reasons">
        {(incident.detection_reasons || []).map((reason) => <code key={reason}>{reason}</code>)}
      </div>
      <div className="incident-action">
        <span>Virtual action</span>
        <strong>{incident.final_action}</strong>
      </div>
      <p>{incident.forwarded ? "Traffic forwarded with incident record." : "Suppressed from the virtual protected stream."}</p>
    </article>
  );
}

export default function IncidentLog({ incidents }) {
  return (
    <section className="panel incident-panel">
      <div className="column-heading">
        <div><span className="eyebrow">Current run</span><h2>Incident history</h2></div>
        <span className="incident-count mono">{incidents.length}</span>
      </div>
      <div className="incident-body">
        {incidents.length ? incidents.map((incident) => (
          <Incident key={incident.incident_id} incident={incident} />
        )) : (
          <div className="large-empty">
            <strong>No incidents recorded</strong>
            <span>Only real non-ALLOW pipeline decisions are listed.</span>
          </div>
        )}
      </div>
    </section>
  );
}
