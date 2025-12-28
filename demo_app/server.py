from flask import Flask, render_template, request, redirect, url_for, session, abort
import json
import os
import datetime

app = Flask(__name__)
app.secret_key = 'super_secret_demo_key'

# Configuration
LOG_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'backend', 'logs'))
AUTH_LOG_FILE = os.path.join(LOG_DIR, 'auth_logs.json')
WEB_LOG_FILE = os.path.join(LOG_DIR, 'web_logs.json')

# Ensure logs exist
os.makedirs(LOG_DIR, exist_ok=True)
if not os.path.exists(AUTH_LOG_FILE):
    with open(AUTH_LOG_FILE, 'w') as f: json.dump([], f)
if not os.path.exists(WEB_LOG_FILE):
    with open(WEB_LOG_FILE, 'w') as f: json.dump([], f)

def get_ip():
    return request.remote_addr

def write_web_log(status_code):
    try:
        log_entry = {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "ip": get_ip(),
            "url": request.path,
            "status": status_code,
            "user_agent": request.headers.get('User-Agent'),
            "method": request.method
        }
        
        # Read-Modify-Write (Not atomic, but fine for demo)
        logs = []
        if os.path.exists(WEB_LOG_FILE):
            with open(WEB_LOG_FILE, 'r') as f:
                try: logs = json.load(f)
                except: pass
        
        logs.append(log_entry)
        
        with open(WEB_LOG_FILE, 'w') as f:
            json.dump(logs, f, indent=2)
    except Exception as e:
        print(f"Logging Error: {e}")

def write_auth_log(user, status, method="password"):
    try:
        log_entry = {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "user": user,
            "ip": get_ip(),
            "status": status,  # "success" or "fail"
            "method": method,
            "port": 5000
        }
        
        logs = []
        if os.path.exists(AUTH_LOG_FILE):
            with open(AUTH_LOG_FILE, 'r') as f:
                try: logs = json.load(f)
                except: pass
                
        logs.append(log_entry)
        
        with open(AUTH_LOG_FILE, 'w') as f:
            json.dump(logs, f, indent=2)
            
    except Exception as e:
        print(f"Logging Error: {e}")

@app.after_request
def after_request(response):
    # Log every request as a web log
    if request.path != '/static/favicon.ico':
        write_web_log(response.status_code)
    return response

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        # Hardcoded credentials for Demo
        if username == 'admin' and password == 'password123':
            session['user'] = username
            write_auth_log(username, "success")
            return redirect(url_for('dashboard'))
        else:
            write_auth_log(username, "fail")
            return render_template('login.html', error="Invalid credentials")
            
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', user=session['user'])

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

# -- Trap Routes for Reconnaissance --

@app.route('/admin')
@app.route('/admin.php')
@app.route('/wp-admin')
def admin_trap():
    write_web_log(403) # Log explicitly here if needed, but after_request handles it
    abort(403)

@app.route('/.env')
@app.route('/config')
def sensitive_trap():
    abort(403)

@app.route('/backup.sql')
def backup_trap():
    abort(404)

if __name__ == '__main__':
    print(f"[*] Demo App running on http://127.0.0.1:5000")
    print(f"[*] Logs writing to: {LOG_DIR}")
    app.run(debug=True, port=5000)
