def build_timeline(all_logs, ip):
    # Filter logs by IP
    relevant_logs = [log for log in all_logs if log.get("ip") == ip]
    return sorted(relevant_logs, key=lambda x: x["timestamp"])
