import json
import random
from datetime import datetime, timedelta

# Real-world data lists for simulation
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1"
]

NORMAL_IPS = ["192.168.1.5", "192.168.1.10", "192.168.1.25", "10.0.0.55", "10.0.0.66"]
ATTACKER_IPS = [
    "45.33.32.156", # Random public IP
    "185.100.87.1", 
    "203.0.113.42",
    "198.51.100.23"
]

USERS = ["admin", "root", "system", "jdoe", "msmith", "guest", "deploy"]

def generate_logs():
    print("Generating High-Fidelity Enterprise Logs...")
    now = datetime.utcnow()
    
    # ==========================================
    # 1. AUTH LOGS (SSH/Login Traffic)
    # ==========================================
    auth_logs = []
    
    # 80% Normal Traffic (Successes)
    for _ in range(20):
        t = now - timedelta(minutes=random.randint(1, 60))
        auth_logs.append({
            "timestamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "user": random.choice(USERS[3:]), # Normal users
            "ip": random.choice(NORMAL_IPS),
            "status": "success",
            "method": "publickey",
            "port": 22
        })

    # Scenario: Distributed Brute Force on 'admin'
    # 3 different IPs, rapid failures
    target_user = "admin"
    for ip in ATTACKER_IPS[:2]:
        for _ in range(4): # 4 attempts each
            t = now - timedelta(seconds=random.randint(10, 120))
            auth_logs.append({
                "timestamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "user": target_user,
                "ip": ip,
                "status": "fail",
                "method": "password",
                "port": 22
            })
            
    # Sort by time
    auth_logs.sort(key=lambda x: x["timestamp"])

    with open("logs/auth_logs.json", "w") as f:
        json.dump(auth_logs, f, indent=2)
    print(f"-> Generated {len(auth_logs)} Auth Logs (including Brute Force patterns).")


    # ==========================================
    # 2. WEB LOGS (HTTP Traffic)
    # ==========================================
    web_logs = []
    
    # Normal Traffic
    valid_paths = ["/dashboard", "/api/v1/users", "/login", "/static/css/main.css", "/images/logo.png"]
    for _ in range(30):
        t = now - timedelta(minutes=random.randint(1, 60))
        web_logs.append({
            "timestamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ip": random.choice(NORMAL_IPS),
            "url": random.choice(valid_paths),
            "status": 200,
            "user_agent": random.choice(USER_AGENTS),
            "method": "GET"
        })

    # Scenario: Reconnaissance & SQL Injection Probing
    recon_ip = ATTACKER_IPS[2]
    
    # 404/403 Probing
    suspicious_paths = [
        "/admin.php",
        "/.git/config", 
        "/.env",
        "/wp-admin",
        "/backup.sql"
    ]
    
    for path in suspicious_paths:
        t = now - timedelta(seconds=random.randint(30, 90))
        web_logs.append({
            "timestamp": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ip": recon_ip,
            "url": path,
            "status": 403 if "admin" in path or ".env" in path else 404,
            "user_agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", # Explicitly malicious UA
            "method": "GET"
        })
        
    # Sort by time
    web_logs.sort(key=lambda x: x["timestamp"])

    with open("logs/web_logs.json", "w") as f:
        json.dump(web_logs, f, indent=2)
    print(f"-> Generated {len(web_logs)} Web Logs (including Recon patterns).")

if __name__ == "__main__":
    generate_logs()
