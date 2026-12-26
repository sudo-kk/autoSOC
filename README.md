# autoSOC

A small Security Operations Center (SOC) prototype. It reads authentication and web logs, detects common attack patterns, and turns them into incidents with a timeline and recommended actions.

It includes a honeypot-style demo app with a fake login page and trap URLs, so you can generate suspicious traffic and watch it get detected.

## What it detects

| Incident | Rule | Severity |
|---|---|---|
| Credential brute force | 3 failed logins for the same user and IP within 2 minutes | High |
| Account compromise risk | A successful login for a user with earlier failed attempts | High |
| Reconnaissance | 3 requests from one IP to sensitive paths (such as `/admin` or `/.env`) that return 403 or 404 | Medium |

Detection is rule-based and works without AI. If you set a Gemini API key, you can also ask for an AI-written label and summary for a single incident.

## How it works

```mermaid
flowchart LR
    A[Demo app or log generator] --> B[JSON logs]
    B --> C[Detection rules]
    C --> D[Incident: timeline and recommendations]
    D --> E[REST API and CSV export]
    D -. on request .-> F[Gemini summary]
```

## Run it

You need Python 3.10 or newer.

```bash
git clone https://github.com/sudo-kk/autoSOC.git
cd autoSOC/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt flask
mkdir -p logs
python generate_logs.py
uvicorn app:app --port 8000
```

In another terminal, run the detection and view the incidents:

```bash
curl -X POST http://localhost:8000/analyze
curl http://localhost:8000/incidents
```

Interactive API docs are at http://localhost:8000/docs.

To enable AI summaries, set `GEMINI_API_KEY` before starting the server.

### Try the demo app

With the same virtual environment active, run this from the `autoSOC` folder:

```bash
python demo_app/server.py
```

Open http://localhost:5000, enter a wrong password three times, and visit `/admin`, `/.env` and `/backup.sql`. Then call `/analyze` again.

## Main endpoints

| Endpoint | Purpose |
|---|---|
| `POST /analyze` | Run detection on the current logs |
| `GET /incidents` | List incidents |
| `POST /incidents/{id}/analyze` | Generate an AI label and summary for an incident |
| `GET /reports/export?format=csv` | Export incidents as CSV |
| `POST /logs/clear` | Clear the logs |
| `POST /incidents/clear` | Clear the incidents |

## Known limitations

- The frontend code is missing from this repository, so `docker compose up` does not currently work.
- Logs and incidents are stored in JSON files, not a database.
- Detection thresholds are fixed in the code.
- The API has no authentication. This is a learning project, so run it locally and don't expose it to the internet.

## Project structure

```
backend/
  app.py              API
  generate_logs.py    Sample log generator
  modules/            Detection, classification, timeline, recommendations, AI summaries
demo_app/
  server.py           Demo login page and trap URLs
```
