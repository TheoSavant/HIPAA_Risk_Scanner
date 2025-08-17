# scanner_modular_v2.py
import nmap, paramiko, requests, pandas as pd
from datetime import datetime
from jinja2 import Template
from packaging import version
from concurrent.futures import ThreadPoolExecutor
import yaml, socket

# ===== CONFIG =====
with open("config.yaml") as f:
    cfg = yaml.safe_load(f)

targets = cfg["targets"]
ssh_user = cfg.get("ssh_user")
ssh_pass = cfg.get("ssh_pass")
ssh_key = cfg.get("ssh_key")  # Optional
software_list = cfg.get("software_list", [])

report = []

# ===== RISK SCORING =====
def risk_score(severity="medium"):
    scores = {"low": 2, "medium": 5, "high": 8, "critical": 10}
    return scores.get(severity, 5)

# ===== HOST REACHABILITY CHECK =====
def is_host_reachable(host, port=22, timeout=3):
    """Check if host is reachable on a given port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False

# ===== PORT SCAN =====
def scan_ports(host):
    if not is_host_reachable(host, port=22) and not is_host_reachable(host, port=443):
        report.append([host, "-", "-", "-", "Host offline / Ports unreachable", 0])
        return
    nm = nmap.PortScanner()
    nm.scan(host, '22-443')
    for proto in nm[host].all_protocols():
        for port in nm[host][proto].keys():
            service = nm[host][proto][port]['name']
            state = nm[host][proto][port]['state']
            sev = "high" if port in [22, 3389] else "medium"
            report.append([host, port, service, state, "Port Scan", risk_score(sev)])

# ===== SSH CHECK =====
def ssh_check(host):
    if not is_host_reachable(host, port=22):
        report.append([host, "-", "-", "-", "Host offline / SSH unreachable", 0])
        return
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        if ssh_key:
            client.connect(host, username=ssh_user, key_filename=ssh_key)
        else:
            client.connect(host, username=ssh_user, password=ssh_pass)
        stdin, stdout, stderr = client.exec_command("sudo cat /etc/ssh/sshd_config")
        cfg_data = stdout.read().decode()
        if "PasswordAuthentication yes" in cfg_data:
            report.append([host, "-", "-", "-", "Weak SSH config: PasswordAuthentication", risk_score("high")])
        client.close()
    except Exception as e:
        report.append([host, "-", "-", "-", f"SSH Error: {e}", risk_score("high")])

# ===== HTTPS CHECK =====
def https_check(host):
    if not is_host_reachable(host, port=443):
        report.append([f"https://{host}", "-", "-", "-", "Host offline / HTTPS unreachable", 0])
        return
    url = f"https://{host}"
    try:
        r = requests.get(url, timeout=5)
        if not r.headers.get("Strict-Transport-Security"):
            report.append([url, "-", "-", "-", "Missing HSTS header", risk_score("high")])
        if not r.headers.get("Content-Security-Policy"):
            report.append([url, "-", "-", "-", "Missing CSP header", risk_score("medium")])
    except Exception as e:
        report.append([url, "-", "-", "-", f"HTTPS Error: {e}", risk_score("high")])

# ===== CVE CHECK =====
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName={}"
def cve_score(sw):
    try:
        cpe = f"cpe:2.3:a:{sw['name']}:{sw['name']}:{sw['version']}:*:*:*:*:*:*:*"
        r = requests.get(NVD_API.format(cpe), timeout=10)
        data = r.json()
        max_score = 0
        for item in data.get("vulnerabilities", []):
            cvss = item.get("metrics", {}).get("cvssMetricV31", [])
            if cvss:
                score = cvss[0].get("cvssData", {}).get("baseScore", 0)
                max_score = max(max_score, score)
        if max_score > 0:
            report.append(["-", "-", sw['name'], sw['version'], "Known CVE Vulnerability", max_score])
    except Exception as e:
        print(f"CVE lookup failed for {sw['name']}: {e}")

# ===== MULTI-THREAD EXECUTION =====
with ThreadPoolExecutor(max_workers=10) as executor:
    for target in targets:
        executor.submit(scan_ports, target)
        executor.submit(ssh_check, target)
        executor.submit(https_check, target)
    for sw in software_list:
        executor.submit(cve_score, sw)

# ===== EXPORT EXCEL =====
df = pd.DataFrame(report, columns=["Target", "Port/URL", "Service", "State", "Issue", "RiskScore"])
timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
df.to_excel(f"HIPAA_Risk_Report_{timestamp}.xlsx", index=False)

# ===== HTML DASHBOARD =====
html_template = """
<html><head><title>HIPAA Compliance Report</title></head><body>
<h1>HIPAA Compliance Risk Report</h1>
<p>Total Findings: {{ total }}</p>
<p>Overall Risk Score: {{ total_score }}</p>
<table border="1" cellpadding="5">
<tr><th>Target</th><th>Port/URL</th><th>Service</th><th>State</th><th>Issue</th><th>Risk</th></tr>
{% for row in data %}
<tr style="background-color:{% if row[5]>7 %}#f28c8c{% elif row[5]>4 %}#fff4b2{% else %}#c8f2c8{% endif %}">
<td>{{ row[0] }}</td><td>{{ row[1] }}</td><td>{{ row[2] }}</td><td>{{ row[3] }}</td><td>{{ row[4] }}</td><td>{{ row[5] }}</td>
</tr>{% endfor %}
</table></body></html>
"""
html_report = Template(html_template).render(
    data=report, total=len(report), total_score=sum(r[-1] for r in report)
)
with open(f"HIPAA_Report_{timestamp}.html", "w") as f:
    f.write(html_report)

print(f"Reports generated: Excel + HTML dashboard")
