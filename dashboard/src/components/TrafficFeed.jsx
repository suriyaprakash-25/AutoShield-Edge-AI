const STATUS_CLASS = {
  ALLOW: "green",
  ALERT: "amber",
  RATE_LIMIT: "purple",
  DROP: "red",
  INGESTED: "neutral",
};

function formatTimestamp(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number.toFixed(4) : "—";
}

function TrafficRow({ frame }) {
  const status = frame.status || "INGESTED";
  return (
    <div className="traffic-row">
      <span className="mono traffic-time">{formatTimestamp(frame.timestamp)}</span>
      <strong className="mono can-id">{frame.can_id}</strong>
      <span className="mono dlc">{frame.dlc}</span>
      <div className="payload" aria-label={`Payload ${frame.payload?.join(" ") || "empty"}`}>
        {(frame.payload || []).map((byte, index) => <code key={`${index}-${byte}`}>{byte}</code>)}
      </div>
      <span className={`frame-status status-${STATUS_CLASS[status] || "neutral"}`}>{status}</span>
    </div>
  );
}

export default function TrafficFeed({ frames, online }) {
  return (
    <section className="panel traffic-panel">
      <div className="column-heading">
        <div><span className="eyebrow">Frame ingestion</span><h2>Live CAN traffic</h2></div>
        <span className={`live-label ${online ? "online" : ""}`}>{online ? "LIVE" : "STOPPED"}</span>
      </div>
      <div className="traffic-header">
        <span>Timestamp</span><span>CAN ID</span><span>DLC</span><span>Payload</span><span>Status</span>
      </div>
      <div className="traffic-body">
        {frames.length ? frames.map((frame, index) => (
          <TrafficRow key={`${frame.timestamp}-${frame.can_id}-${index}`} frame={frame} />
        )) : (
          <div className="large-empty">
            <strong>No backend frames received</strong>
            <span>Traffic appears here only when frames enter the real Hybrid-v4 API pipeline.</span>
          </div>
        )}
      </div>
    </section>
  );
}
