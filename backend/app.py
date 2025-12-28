from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from typing import List
import json
import os
import uuid

# Import modules
from modules.detector import run_detection
from modules.classifier import classify_alert
from modules.forensics import build_timeline
from modules.recommendations import recommend
from modules.ai_explainer import explain_incident, classify_log_pattern, analyze_incident_optimized
from models import Incident, LoginRequest, ReconRequest
from datetime import datetime

app = FastAPI(title="AutoSOC API")

# Allow CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory storage for the prototype
INCIDENTS_DB = []

@app.post("/simulate/login")
async def simulate_login(req: LoginRequest):
    status = "fail"
    # Basic logic: if password is "secret", success (just for fun)
    if req.password == "secret":
        status = "success"
        
    log_entry = {
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "user": req.user,
        "ip": req.ip,
        "status": status,
        "method": "password",
        "port": 22
    }
    
    # Append to file
    try:
        with open("logs/auth_logs.json", "r+") as f:
            data = json.load(f)
            data.append(log_entry)
            f.seek(0)
            json.dump(data, f, indent=2)
    except Exception as e:
        # If file doesn't exist, create it
        with open("logs/auth_logs.json", "w") as f:
            json.dump([log_entry], f, indent=2)
            
    return {"status": "Logged", "entry": log_entry}

@app.post("/simulate/recon")
async def simulate_recon(req: ReconRequest):
    log_entry = {
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ip": req.ip,
        "url": "/admin.php" if req.attack_type == "web_probe" else "/.env",
        "status": 403,
        "user_agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
        "method": "GET"
    }
    
    # Append to file
    try:
        with open("logs/web_logs.json", "r+") as f:
            data = json.load(f)
            data.append(log_entry)
            f.seek(0)
            json.dump(data, f, indent=2)
    except Exception as e:
        with open("logs/web_logs.json", "w") as f:
            json.dump([log_entry], f, indent=2)
            
    return {"status": "Logged", "entry": log_entry}

# Persistence File
INCIDENTS_FILE = "incidents.json"

def load_incidents_from_file():
    if os.path.exists(INCIDENTS_FILE):
        try:
            with open(INCIDENTS_FILE, "r") as f:
                data = json.load(f)
                # Convert back to Incident objects
                return [Incident(**item) for item in data]
        except Exception:
            return []
    return []

def save_incidents_to_file(incidents):
    with open(INCIDENTS_FILE, "w") as f:
        # Convert Incident objects to dicts
        json.dump([i.dict() for i in incidents], f, indent=2, default=str)

def load_logs():
    auth_logs = []
    web_logs = []
    try:
        with open("logs/auth_logs.json", "r") as f:
            auth_logs = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        pass # Treat missing or empty files as empty logs

    try:
        with open("logs/web_logs.json", "r") as f:
            web_logs = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        pass
        
    return auth_logs, web_logs

@app.post("/analyze")
async def analyze_logs():
    global INCIDENTS_DB
    
    # Reload incidents if DB is empty (might happen if variable cleared but file exists)
    if not INCIDENTS_DB:
        INCIDENTS_DB = load_incidents_from_file()

    auth_logs, web_logs = load_logs()
    
    # 1. Detection
    alerts = run_detection(auth_logs, web_logs)
    
    new_incidents = []
    
    # 2. Classification & Processing
    for alert in alerts:
        # Forensic Context
        all_logs = auth_logs + web_logs
        timeline = build_timeline(all_logs, alert.ip)
        
        # Static Classification (Fast, Cheap) -> AI will refine this on-demand
        classification = classify_alert(alert)
        incident_type = classification["incident_type"]
        confidence = classification["confidence"]
        
        # 4. Recommendations
        recs = recommend(incident_type)
        
        # 5. AI Explanation (LATENT)
        # We generally do NOT run AI here to save costs. 
        # It will be run when the user views the incident detail.
        ai_summary = None 

        incident = Incident(
            incident_id=f"INC-{uuid.uuid4().hex[:6].upper()}",
            incident_type=incident_type,
            severity=alert.severity,
            confidence=confidence,
            ioc=[alert.ip],
            timeline=timeline,
            recommendations=recs,
            ai_summary=ai_summary
        )
        
        new_incidents.append(incident)
    
    # Merge with DB (Deduplication)
    added_count = 0
    for new_inc in new_incidents:
        is_duplicate = False
        for existing in INCIDENTS_DB:
            if existing.ioc == new_inc.ioc and existing.incident_type == new_inc.incident_type:
                 # Check if this existing incident is 'fresh' enough or if we should just ignore
                 is_duplicate = True
                 break
        
        if not is_duplicate:
            INCIDENTS_DB.append(new_inc)
            added_count += 1
             
    save_incidents_to_file(INCIDENTS_DB)
    
    return {"status": "Analysis Complete", "incidents_found": len(INCIDENTS_DB), "new_incidents": added_count}

@app.get("/incidents", response_model=List[Incident])
async def get_incidents():
    return INCIDENTS_DB

@app.get("/incidents/{incident_id}", response_model=Incident)
async def get_incident_detail(incident_id: str):
    for inc in INCIDENTS_DB:
        if inc.incident_id == incident_id:
            return inc
    raise HTTPException(status_code=404, detail="Incident not found")

@app.post("/incidents/{incident_id}/analyze")
async def analyze_incident_detail(incident_id: str):
    for idx, inc in enumerate(INCIDENTS_DB):
        if inc.incident_id == incident_id:
            try:
                # Force AI Analysis (On-Demand)
                ai_type, ai_summary = analyze_incident_optimized(inc.timeline, str(inc.recommendations))
                
                # Update DB
                INCIDENTS_DB[idx].incident_type = ai_type
                INCIDENTS_DB[idx].ai_summary = ai_summary
                if "AI Error" not in ai_type:
                    INCIDENTS_DB[idx].confidence = 0.95
                
                save_incidents_to_file(INCIDENTS_DB)
                return INCIDENTS_DB[idx]
            except Exception as e:
                raise HTTPException(status_code=500, detail=str(e))
                
    raise HTTPException(status_code=404, detail="Incident not found")
    raise HTTPException(status_code=404, detail="Incident not found")

@app.get("/reports/export")
async def export_report(format: str = "csv"):
    if format == "csv":
        import io
        import csv
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Header
        writer.writerow(["Incident ID", "Type", "Severity", "Confidence", "IOCs", "AI Summary"])
        
        # Rows
        for inc in INCIDENTS_DB:
            writer.writerow([
                inc.incident_id,
                inc.incident_type,
                inc.severity,
                inc.confidence,
                ", ".join(inc.ioc),
                inc.ai_summary
            ])
            
        output.seek(0)
        from fastapi.responses import StreamingResponse
        return StreamingResponse(
            io.BytesIO(output.getvalue().encode()),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=autosoc_incidents.csv"}
        )
        
    elif format == "pdf":
        # Mock PDF - In real app use ReportLab or FPDF
        report_content = f"""AutoSOC Executive Summary
Generated: {datetime.now().isoformat()}
------------------------------------------------
Total Incidents: {len(INCIDENTS_DB)}
High/Critical Severity: {len([i for i in INCIDENTS_DB if i.severity in ['high', 'critical']])}

Top Detected Threats:
- Credential Brute Force
- Nmap Reconnaissance

AI Analysis:
The system has detected active probing from external IP addresses. 
Immediate firewall blocking recommended for identified IOCs.

[End of Report]
"""
        from fastapi.responses import Response
        return Response(
            content=report_content,
            media_type="application/pdf", # Browser will try to preview, or ask to save
            headers={"Content-Disposition": "attachment; filename=executive_summary.txt"} # Using txt for safety/demo if no real PDF lib
        )

    return {"error": "Invalid format"}

@app.get("/data_status")
async def get_data_status():
    auth_count = 0
    web_count = 0
    try:
        with open("logs/auth_logs.json", "r") as f:
            auth_count = len(json.load(f))
    except: pass
    
    try:
        with open("logs/web_logs.json", "r") as f:
            web_count = len(json.load(f))
    except: pass

    return {"auth_logs": auth_count, "web_logs": web_count}

@app.post("/incidents/clear")
async def clear_incidents():
    global INCIDENTS_DB
    INCIDENTS_DB = []
    save_incidents_to_file([])
    return {"status": "Incidents cleared"}

@app.post("/logs/clear")
async def clear_logs():
    try:
        with open("logs/auth_logs.json", "w") as f:
            json.dump([], f)
        with open("logs/web_logs.json", "w") as f:
            json.dump([], f)
        return {"status": "Logs cleared"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
