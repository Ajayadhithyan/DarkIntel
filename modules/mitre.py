"""
MITRE ATT&CK Mapping Module — Maps detected threats to ATT&CK techniques.
"""

# MITRE ATT&CK Technique Mapping
ATTACK_MAPPING = {
    "malware": [
        {"id": "T1587.001", "tactic": "Resource Development", "technique": "Develop Capabilities: Malware",
         "description": "Adversary-developed malware for operations."},
        {"id": "T1071", "tactic": "Command and Control", "technique": "Application Layer Protocol",
         "description": "C2 communication using standard protocols."},
        {"id": "T1105", "tactic": "Command and Control", "technique": "Ingress Tool Transfer",
         "description": "Transfer of tools/malware into the environment."},
        {"id": "T1059", "tactic": "Execution", "technique": "Command and Scripting Interpreter",
         "description": "Abuse of command interpreters for execution."},
    ],
    "ransomware": [
        {"id": "T1486", "tactic": "Impact", "technique": "Data Encrypted for Impact",
         "description": "Encrypting data to extort victims."},
        {"id": "T1490", "tactic": "Impact", "technique": "Inhibit System Recovery",
         "description": "Deleting backups and shadow copies."},
        {"id": "T1027", "tactic": "Defense Evasion", "technique": "Obfuscated Files or Information",
         "description": "Using obfuscation to evade detection."},
        {"id": "T1071", "tactic": "Command and Control", "technique": "Application Layer Protocol",
         "description": "C2 for ransomware operations."},
    ],
    "stolen_credentials": [
        {"id": "T1078", "tactic": "Initial Access", "technique": "Valid Accounts",
         "description": "Using stolen credentials for unauthorized access."},
        {"id": "T1110", "tactic": "Credential Access", "technique": "Brute Force",
         "description": "Password guessing/cracking attacks."},
        {"id": "T1555", "tactic": "Credential Access", "technique": "Credentials from Password Stores",
         "description": "Extracting credentials from browsers/vaults."},
        {"id": "T1552", "tactic": "Credential Access", "technique": "Unsecured Credentials",
         "description": "Credentials stored insecurely."},
    ],
    "phishing": [
        {"id": "T1566", "tactic": "Initial Access", "technique": "Phishing",
         "description": "Phishing emails or messages to gain access."},
        {"id": "T1598", "tactic": "Reconnaissance", "technique": "Phishing for Information",
         "description": "Phishing to gather target information."},
        {"id": "T1204", "tactic": "Execution", "technique": "User Execution",
         "description": "Relying on user interaction for execution."},
    ],
    "exploit": [
        {"id": "T1190", "tactic": "Initial Access", "technique": "Exploit Public-Facing Application",
         "description": "Exploiting vulnerabilities in public apps."},
        {"id": "T1210", "tactic": "Lateral Movement", "technique": "Exploitation of Remote Services",
         "description": "Exploiting services for lateral movement."},
        {"id": "T1068", "tactic": "Privilege Escalation", "technique": "Exploitation for Privilege Escalation",
         "description": "Exploiting vulns to gain elevated privileges."},
    ],
    "data_leak": [
        {"id": "T1530", "tactic": "Collection", "technique": "Data from Cloud Storage",
         "description": "Accessing data from exposed cloud storage."},
        {"id": "T1567", "tactic": "Exfiltration", "technique": "Exfiltration Over Web Service",
         "description": "Exfiltrating data via web services."},
        {"id": "T1048", "tactic": "Exfiltration", "technique": "Exfiltration Over Alternative Protocol",
         "description": "Using non-standard protocols for data theft."},
    ],
    "fraud": [
        {"id": "T1656", "tactic": "Defense Evasion", "technique": "Impersonation",
         "description": "Impersonating trusted entities."},
        {"id": "T1585", "tactic": "Resource Development", "technique": "Establish Accounts",
         "description": "Creating fraudulent accounts."},
    ],
    "carding": [
        {"id": "T1555", "tactic": "Credential Access", "technique": "Credentials from Password Stores",
         "description": "Stealing payment card data."},
        {"id": "T1040", "tactic": "Credential Access", "technique": "Network Sniffing",
         "description": "Capturing payment data in transit."},
        {"id": "T1185", "tactic": "Collection", "technique": "Browser Session Hijacking",
         "description": "Hijacking payment sessions."},
    ],
}

# All unique tactics for the heatmap
ALL_TACTICS = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]


def map_threat_to_attack(category):
    """Map a threat category to MITRE ATT&CK techniques."""
    return ATTACK_MAPPING.get(category, [])


def get_attack_summary(threats_by_category):
    """Generate ATT&CK heatmap data from category counts."""
    tactic_counts = {t: 0 for t in ALL_TACTICS}
    techniques_used = []

    for category, count in threats_by_category.items():
        techniques = ATTACK_MAPPING.get(category, [])
        for t in techniques:
            tactic_counts[t["tactic"]] = tactic_counts.get(t["tactic"], 0) + count
            techniques_used.append({**t, "count": count, "source_category": category})

    return {
        "tactic_heatmap": tactic_counts,
        "techniques": techniques_used,
        "total_techniques": len(set(t["id"] for t in techniques_used)),
        "total_tactics": sum(1 for v in tactic_counts.values() if v > 0),
    }
