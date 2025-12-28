def recommend(incident_type: str) -> list:
    mapping = {
        "Credential Brute Force": [
            "Lock affected user account",
            "Force password reset",
            "Block source IP",
            "Notify SOC team"
        ],
        "Account Compromise Risk": [
            "Terminate active sessions",
            "Require MFA for next login",
            "Investigate lateral movement"
        ],
        "Reconnaissance Activity": [
            "Block source IP at firewall",
            "Review WAF logs",
            "Check for vulnerability scans"
        ]
    }
    return mapping.get(incident_type, ["Manual investigation required"])
