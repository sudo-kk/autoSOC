from models import Alert, Incident
import uuid

def classify_alert(alert: Alert) -> dict:
    mapping = {
        "BRUTE_FORCE": "Credential Brute Force",
        "SUSPICIOUS_LOGIN": "Account Compromise Risk",
        "WEB_RECON": "Reconnaissance Activity"
    }
    
    return {
        "incident_type": mapping.get(alert.alert_type, "Unknown Incident"),
        "confidence": 0.8,
        "severity": alert.severity
    }
