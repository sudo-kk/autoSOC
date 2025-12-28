from typing import List
from models import Alert
from datetime import datetime, timedelta

def parse_time(timestamp_str):
    formats = ["%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"]
    for fmt in formats:
        try:
             return datetime.strptime(timestamp_str, fmt)
        except ValueError:
            pass
    return datetime.now() # Fallback

def detect_bruteforce(auth_logs: List[dict]) -> List[Alert]:
    alerts = []
    tracker = {}

    # Sort logs by time to be sure
    sorted_logs = sorted(auth_logs, key=lambda x: x["timestamp"])

    for log in sorted_logs:
        if log.get("status") != "fail":
            continue
            
        key = (log.get("user"), log.get("ip"))
        if not key[0]: continue
        
        current_time = parse_time(log["timestamp"])
        
        # Clean up old entries
        tracker[key] = [t for t in tracker.get(key, []) if current_time - t <= timedelta(minutes=2)]
        
        tracker[key].append(current_time)

        if len(tracker[key]) >= 3:
            # Check if this IP/User pair already triggered an alert recently to avoid dupes?
            # For simplicity, we trigger, but maybe we should debounce.
            # The prompt says "Detection output = alerts".
            # We will just append. Higher level logic can dedup.
            alerts.append(Alert(
                alert_type="BRUTE_FORCE",
                user=log["user"],
                ip=log["ip"],
                severity="HIGH"
            ))
            # Reset tracker to avoid infinite alerts for the same burst?
            tracker[key] = [] 

    return alerts

def detect_web_recon(web_logs: List[dict]) -> List[Alert]:
    alerts = []
    tracker = {}
    
    suspicious_endpoints = ["/admin", "/login", "/config", "/.env", "/backup"]

    sorted_logs = sorted(web_logs, key=lambda x: x["timestamp"])

    for log in sorted_logs:
        url = log.get("url", "")
        status = log.get("status")
        ip = log.get("ip")

        if any(endpoint in url for endpoint in suspicious_endpoints) and status in [403, 404]:
             tracker.setdefault(ip, []).append(log)
             
             if len(tracker[ip]) >= 3: # Threshold? Not specified strictly, assuming 3 like brute force
                 alerts.append(Alert(
                     alert_type="WEB_RECON",
                     ip=ip,
                     severity="MEDIUM"
                 ))
                 tracker[ip] = []

    return alerts

# Placeholder for Suspicious Login (needs state of "unseen IP" which implies history)
# For MVP/Hackathon relying on single batch, we can check for "Login after failures"
def detect_suspicious_login(auth_logs: List[dict]) -> List[Alert]:
    alerts = []
    failed_attempts = {} # key: user -> set of IPs

    sorted_logs = sorted(auth_logs, key=lambda x: x["timestamp"])

    for log in sorted_logs:
        user = log.get("user")
        ip = log.get("ip")
        status = log.get("status")

        if not user: continue

        if status == "fail":
            failed_attempts.setdefault(user, set()).add(ip)
        elif status == "success":
            if user in failed_attempts:
                alerts.append(Alert(
                    alert_type="SUSPICIOUS_LOGIN",
                    user=user,
                    ip=ip,
                    severity="HIGH"
                ))
                # Clear after success?
                # del failed_attempts[user] 
    
    return alerts

def run_detection(auth_logs, web_logs):
    alerts = []
    alerts.extend(detect_bruteforce(auth_logs))
    alerts.extend(detect_suspicious_login(auth_logs))
    alerts.extend(detect_web_recon(web_logs))
    return alerts
