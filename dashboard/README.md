# AutoShield Edge AI dashboard

This React/Vite dashboard is a thin client for the local AutoShield Python API.
It does not contain a detector, replay engine, random metric generator, or fake
fallback. All displayed frames, Hybrid-v4 decisions, risk assessments, safety
authorizations, virtual defense actions, counters, and incidents originate from
the backend.

## Development

Start the Python API first from the repository root:

```powershell
python -m uvicorn api.main:app --app-dir src --host 127.0.0.1 --port 8001
```

Then start the dashboard:

```powershell
cd dashboard
npm install
npm run dev
```

The default API is `http://127.0.0.1:8001`. To use another local address, set
`VITE_AUTOSHIELD_API_URL` before starting or building Vite.

## Data contract

- REST startup/status: `/api/health`, `/api/model/info`, `/api/system/status`,
  `/api/metrics`, `/api/incidents`
- Real-time events: `/api/events`
- Reset: `POST /api/simulation/reset`

The UI explicitly displays `OFFLINE`, `DEGRADED`, or `MODEL ERROR` and never
continues with simulated browser data.
