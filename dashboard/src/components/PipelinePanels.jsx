const REASON_LABELS = {
  UNKNOWN_ID: "Unknown CAN ID",
  RATE_LIMIT_EXCEEDED: "Per-ID rate limit exceeded",
  DLC_POLICY_VIOLATION: "DLC policy violation",
  ML_GEAR: "Gear semantic anomaly",
  ML_RPM: "RPM semantic anomaly",
};

function EmptyState() {
  return <p className="empty-state">Waiting for a completed 100 ms Hybrid-v4 window.</p>;
}

function Panel({ title, stage, children, tone = "neutral" }) {
  return (
    <section className={`pipeline-card pipeline-${tone}`}>
      <div className="pipeline-title">
        <span>{stage}</span>
        <h3>{title}</h3>
      </div>
      {children}
    </section>
  );
}

function ValueRow({ label, children }) {
  return (
    <div className="value-row">
      <span>{label}</span>
      <strong>{children ?? "—"}</strong>
    </div>
  );
}

function Reasons({ reasons = [] }) {
  if (!reasons.length) return <span className="clear-evidence">No anomaly evidence</span>;
  return (
    <div className="reason-list">
      {reasons.map((reason) => (
        <div key={reason}>
          <span>{REASON_LABELS[reason] || reason}</span>
          <code>{reason}</code>
        </div>
      ))}
    </div>
  );
}

export default function PipelinePanels({ detection, pipeline, modelInfo }) {
  const currentDetection = pipeline?.detection || detection;
  const reasons = currentDetection?.reasons || [];
  const ruleReasons = reasons.filter((reason) => !reason.startsWith("ML_"));
  const specialist = modelInfo?.specialists?.find((item) => item.can_id === (pipeline?.can_id || detection?.can_id));
  const probability = currentDetection?.specialist_probability;
  const action = pipeline?.defense?.action;

  return (
    <div className="pipeline-column">
      <div className="column-heading">
        <div><span className="eyebrow">Decision pipeline</span><h2>Latest completed window</h2></div>
        <span className="window-id mono">W{pipeline?.window ?? detection?.window ?? "—"}</span>
      </div>

      <Panel title="Hybrid-v4 Detection" stage="01" tone={currentDetection?.alert ? "red" : "green"}>
        {!currentDetection ? <EmptyState /> : (
          <>
            <div className="panel-status-line">
              <span className={`decision-badge ${currentDetection.alert ? "bad" : "good"}`}>
                {currentDetection.alert ? "ALERT" : "CLEAR"}
              </span>
              <strong className="mono">{pipeline?.can_id || detection?.can_id}</strong>
            </div>
            <ValueRow label="Deterministic rules">{ruleReasons.length ? "VIOLATION" : "PASS"}</ValueRow>
            <ValueRow label="ML specialist">{specialist ? `${specialist.can_id} ${specialist.name}` : "Not applicable"}</ValueRow>
            <ValueRow label="Specialist probability">
              {probability == null ? "Not evaluated" : `${(probability * 100).toFixed(2)}%`}
            </ValueRow>
            <Reasons reasons={reasons} />
          </>
        )}
      </Panel>

      <Panel title="Risk Fusion" stage="02" tone={pipeline?.risk?.level === "CRITICAL" ? "red" : pipeline?.risk?.level === "HIGH" ? "amber" : "neutral"}>
        {!pipeline ? <EmptyState /> : (
          <>
            <div className="panel-status-line">
              <span className={`risk-badge risk-${pipeline.risk.level.toLowerCase()}`}>{pipeline.risk.level}</span>
              <strong className="risk-score mono">{pipeline.risk.score}/100</strong>
            </div>
            <ValueRow label="Persistence">{pipeline.risk.persistence_count} window{pipeline.risk.persistence_count === 1 ? "" : "s"}</ValueRow>
            <div className="evidence-lines">
              {pipeline.risk.calculation.map((item) => <span key={item}>{item}</span>)}
            </div>
          </>
        )}
      </Panel>

      <Panel title="Safety Policy" stage="03" tone={pipeline?.safety_policy?.requested_action !== pipeline?.safety_policy?.permitted_action ? "amber" : "neutral"}>
        {!pipeline ? <EmptyState /> : (
          <>
            <ValueRow label="Requested response"><span className="mono">{pipeline.safety_policy.requested_action}</span></ValueRow>
            <ValueRow label="Permitted response"><span className="mono">{pipeline.safety_policy.permitted_action}</span></ValueRow>
            <div className="evidence-lines">
              {pipeline.safety_policy.reasoning.map((item) => <span key={item}>{item}</span>)}
            </div>
          </>
        )}
      </Panel>

      <Panel title="Virtual Defense Engine" stage="04" tone={action === "DROP" ? "red" : action === "RATE_LIMIT" || action === "ALERT" ? "amber" : "green"}>
        {!pipeline ? <EmptyState /> : (
          <>
            <div className="defense-action">
              <strong>{pipeline.defense.action}</strong>
              <span>{pipeline.defense.forwarded ? "Forwarded" : "Suppressed in virtual protected stream"}</span>
            </div>
            <small className="scope-note">Virtual enforcement only — no physical ECU isolation</small>
          </>
        )}
      </Panel>
    </div>
  );
}
