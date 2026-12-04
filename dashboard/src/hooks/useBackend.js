import { useCallback, useEffect, useMemo, useRef, useState } from "react";

const API_BASE = (import.meta.env.VITE_AUTOSHIELD_API_URL || "http://127.0.0.1:8001").replace(/\/$/, "");
const WS_URL = `${API_BASE.replace(/^http/, "ws")}/api/events`;
const MAX_FRAMES = 120;
const EMPTY_METRICS = {
  frames_processed: 0,
  detection_windows: 0,
  model_alerts: 0,
  allowed: 0,
  alerted: 0,
  rate_limited: 0,
  dropped: 0,
  active_incidents: 0,
  current_bus_rate_fps: 0,
  last_frame_at: null,
};

async function request(path, options) {
  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options?.headers || {}) },
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || `${response.status} ${response.statusText}`);
  }
  return response.json();
}

function appendUniqueIncident(items, incident) {
  if (items.some((item) => item.incident_id === incident.incident_id)) return items;
  return [incident, ...items].slice(0, 500);
}

function applyFrameDisposition(frames, decision) {
  const index = frames.findIndex((frame) => frame.can_id === decision.can_id);
  if (index < 0) return frames;
  return frames.map((frame, frameIndex) => frameIndex === index
    ? { ...frame, status: decision.defense.action }
    : frame);
}

export default function useBackend() {
  const socketRef = useRef(null);
  const reconnectTimerRef = useRef(null);
  const [reconnectKey, setReconnectKey] = useState(0);
  const [restOnline, setRestOnline] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [health, setHealth] = useState(null);
  const [modelInfo, setModelInfo] = useState(null);
  const [systemStatus, setSystemStatus] = useState(null);
  const [metrics, setMetrics] = useState(EMPTY_METRICS);
  const [frames, setFrames] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [latestDetection, setLatestDetection] = useState(null);
  const [latestPipeline, setLatestPipeline] = useState(null);
  const [error, setError] = useState(null);

  const refresh = useCallback(async () => {
    try {
      const healthResult = await request("/api/health");
      setHealth(healthResult);
      setRestOnline(true);
      setError(healthResult.error || null);

      const [statusResult, metricsResult, incidentsResult, modelResult] = await Promise.allSettled([
        request("/api/system/status"),
        request("/api/metrics"),
        request("/api/incidents?limit=100"),
        healthResult.model_ready ? request("/api/model/info") : Promise.reject(new Error("Model unavailable")),
      ]);
      if (statusResult.status === "fulfilled") setSystemStatus(statusResult.value);
      if (metricsResult.status === "fulfilled") setMetrics(metricsResult.value);
      if (incidentsResult.status === "fulfilled") setIncidents(incidentsResult.value.incidents || []);
      if (modelResult.status === "fulfilled") setModelInfo(modelResult.value);
      else if (!healthResult.model_ready) setModelInfo(null);
    } catch (refreshError) {
      setRestOnline(false);
      setWsConnected(false);
      setError(refreshError.message || "Backend unavailable");
    }
  }, []);

  useEffect(() => {
    refresh();
    const interval = window.setInterval(refresh, 5000);
    return () => window.clearInterval(interval);
  }, [refresh]);

  useEffect(() => {
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      const socket = new WebSocket(WS_URL);
      socketRef.current = socket;

      socket.onopen = () => {
        if (disposed) return;
        setWsConnected(true);
        setError(null);
      };

      socket.onmessage = (message) => {
        let event;
        try {
          event = JSON.parse(message.data);
        } catch {
          setError("Backend sent an invalid event payload");
          return;
        }

        const data = event.data || {};
        switch (event.event_type) {
          case "system_status":
            setSystemStatus(data);
            if (data.metrics) setMetrics(data.metrics);
            break;
          case "frame":
            setFrames((current) => [data, ...current].slice(0, MAX_FRAMES));
            break;
          case "detection":
            setLatestDetection(data);
            break;
          case "pipeline_decision":
            setLatestPipeline(data);
            setFrames((current) => applyFrameDisposition(current, data));
            break;
          case "incident":
            setIncidents((current) => appendUniqueIncident(current, data));
            break;
          case "metrics":
            setMetrics(data);
            break;
          case "error":
            setError(data.message || "Backend pipeline error");
            break;
          default:
            break;
        }
      };

      socket.onerror = () => {
        if (!disposed) setError("Real-time event stream unavailable");
      };

      socket.onclose = () => {
        if (disposed) return;
        setWsConnected(false);
        reconnectTimerRef.current = window.setTimeout(connect, 2000);
      };
    };

    connect();
    return () => {
      disposed = true;
      window.clearTimeout(reconnectTimerRef.current);
      if (socketRef.current) {
        socketRef.current.onclose = null;
        socketRef.current.close();
      }
    };
  }, [reconnectKey]);

  const connectionState = useMemo(() => {
    if (!restOnline) return "OFFLINE";
    if (health?.status === "model_error" || health?.model_ready === false) return "MODEL ERROR";
    if (!wsConnected) return "DEGRADED";
    return "ONLINE";
  }, [health, restOnline, wsConnected]);

  const reset = useCallback(async () => {
    const event = await request("/api/simulation/reset", { method: "POST", body: "{}" });
    setFrames([]);
    setIncidents([]);
    setLatestDetection(null);
    setLatestPipeline(null);
    if (event.data?.metrics) setMetrics(event.data.metrics);
    await refresh();
  }, [refresh]);

  const reconnect = useCallback(() => {
    setError(null);
    setReconnectKey((value) => value + 1);
    refresh();
  }, [refresh]);

  return {
    apiBase: API_BASE,
    connectionState,
    wsConnected,
    health,
    modelInfo,
    systemStatus,
    metrics,
    frames,
    incidents,
    latestDetection,
    latestPipeline,
    error,
    reset,
    reconnect,
  };
}
