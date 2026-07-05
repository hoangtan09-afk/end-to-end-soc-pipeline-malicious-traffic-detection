# End-to-End SOC Pipeline for Malicious Traffic Detection



## Overview

This project simulates a small Security Operations Center (SOC) pipeline using Kali Linux as an attacker machine, a Windows 10 endpoint, a vulnerable web application (DVWA), ModSecurity with OWASP Core Rule Set (CRS), Docker, Sysmon, and Wazuh.

The objective is to demonstrate the full security monitoring lifecycle:

1. Generate controlled attack activity.
2. Collect application and endpoint telemetry.
3. Detect suspicious behavior in Wazuh.
4. Block web attacks with a Web Application Firewall (WAF).
5. Investigate alerts using evidence such as source IP, request URI, command line, rule ID, and MITRE ATT&CK mapping.

---

## Key Capabilities

- Detects and blocks SQL Injection and Cross-Site Scripting (XSS) attempts.
- Collects Docker, ModSecurity, Windows Security, and Sysmon logs.
- Uses custom Wazuh decoders and rules for ModSecurity audit events.
- Detects suspicious Encoded PowerShell execution on Windows.
- Detects failed SMB/NTLM network logon attempts from Kali Linux.
- Demonstrates both default Wazuh detections and custom detections.
- Uses an isolated VMware lab network for safe testing.

---

## Architecture

![Project Architecture](./ARCHITECTURE.png)



## Lab Environment

| Component           |      IP Address | Role                                                |
| ------------------- | --------------: | --------------------------------------------------- |
| Wazuh Server        |   `10.10.10.10` | Wazuh Manager, Indexer, and Dashboard               |
| Windows 10 Endpoint |   `10.10.10.20` | Monitored endpoint with Sysmon and Wazuh Agent      |
| Kali Linux          |   `10.10.10.30` | Controlled attacker / attack simulation host        |
| DVWA + WAF Server   |   `10.10.10.40` | Vulnerable web application protected by ModSecurity |
| Isolated Network    | `10.10.10.0/24` | VMware host-only SOC lab network                    |

---

## Technology Stack

| Technology                   | Purpose                                         |
| ---------------------------- | ----------------------------------------------- |
| VMware                       | Virtual lab environment and isolated network    |
| Wazuh 4.8.2                  | SIEM, log analysis, alerting, and Dashboard     |
| Wazuh Agents                 | Send logs from Windows and Ubuntu/DVWA hosts    |
| Sysmon                       | Windows process and network telemetry           |
| Kali Linux                   | Safe attack simulation platform                 |
| DVWA                         | Intentionally vulnerable web application        |
| Docker Compose               | Deploy DVWA and MariaDB containers              |
| ModSecurity 3                | Web Application Firewall engine                 |
| OWASP Core Rule Set 4.25.0   | Rules for SQLi, XSS, and other web attacks      |
| SQLMap                       | Controlled automated SQLi testing against DVWA  |
| NetExec / SMB client tooling | Controlled failed SMB authentication simulation |

---

## Data Flow

### Web Security Pipeline

```text
Kali Linux
  → ModSecurity + OWASP CRS
  → DVWA
  → Docker container logs
  → Wazuh Agent on Ubuntu
  → Wazuh Manager / Custom Decoder / Custom Rule
  → Wazuh Dashboard alert
```

### Endpoint Security Pipeline

```text
Kali Linux
  → Windows 10 Endpoint
  → Windows Security Event Log / Sysmon Operational Log
  → Wazuh Agent
  → Wazuh Manager
  → Wazuh Dashboard alert
```

---

## WAF Deployment Design

DVWA runs in Docker and is not directly exposed to the lab network. The WAF is the only published web-facing component.

```text
Kali / Browser
      |
      v
10.10.10.40:80
ModSecurity + OWASP CRS
      |
      v
DVWA Docker container
      |
      v
MariaDB Docker container
```

This design makes it possible to show that a request can be inspected and blocked before the vulnerable application processes it.

The internal hostname used in the lab is:

```text
dvwa.lab -> 10.10.10.40
```

---

## Detection Use Cases

### 1. SQL Injection Attempt Blocked by WAF

**Scenario:** Kali sends a controlled SQL injection payload to the DVWA SQL Injection page.

**Expected behavior:**
- OWASP CRS detects SQLi.
- ModSecurity returns `HTTP 403 Forbidden`.
- Wazuh receives the ModSecurity audit event.
- Wazuh custom rule generates a high-severity alert.

| Field          | Result                                         |
| -------------- | ---------------------------------------------- |
| Wazuh Rule     | `100112`                                       |
| Alert Level    | `12`                                           |
| OWASP CRS Rule | `942100`                                       |
| Detection      | SQL Injection Attack Detected via libinjection |
| Source IP      | `10.10.10.30`                                  |
| WAF State      | `Enabled`                                      |
| Block Evidence | `is_interrupted=true`                          |
| HTTP Result    | `403 Forbidden`                                |
| MITRE ATT&CK   | `T1190 - Exploit Public-Facing Application`    |


---

### 2. Cross-Site Scripting (XSS) Attempt Blocked by WAF

**Scenario:** Kali sends a controlled reflected XSS payload to the DVWA XSS page.

**Expected behavior:**
- OWASP CRS detects XSS.
- ModSecurity blocks the request.
- Wazuh raises a custom WAF alert.

| Field          | Result                               |
| -------------- | ------------------------------------ |
| Wazuh Rule     | `100112`                             |
| Alert Level    | `12`                                 |
| OWASP CRS Rule | `941100`                             |
| Detection      | XSS Attack Detected via libinjection |
| Source IP      | `10.10.10.30`                        |
| WAF State      | `Enabled`                            |
| Block Evidence | `is_interrupted=true`                |
| HTTP Result    | `403 Forbidden`                      |



---

### 3. Automated SQLMap Scan Blocked by WAF

**Scenario:** SQLMap is used from Kali against the DVWA SQLi endpoint with conservative settings.

**Observed result:**
- SQLMap detected that the target was protected by a WAF/IPS.
- The WAF returned `403 Forbidden` responses repeatedly.
- SQLMap did not identify the parameter as exploitable because the WAF blocked its probes.

| Field                       | Result                                                     |
| --------------------------- | ---------------------------------------------------------- |
| Tool                        | SQLMap                                                     |
| Target                      | `http://dvwa.lab/vulnerabilities/sqli/?id=1&Submit=Submit` |
| WAF Response                | `403 Forbidden`                                            |
| Observed HTTP 403 Responses | 75                                                         |
| Outcome                     | Automated probing blocked before exploitation              |


---

### 4. Suspicious Encoded PowerShell Execution

**Scenario:** A safe Base64-encoded PowerShell command is executed on the Windows endpoint. The payload only prints a benign test string.

**Observed result:**
- Sysmon Event ID `1` records process creation.
- Wazuh receives the event from the Windows endpoint.
- Wazuh default rule detects PowerShell spawning PowerShell with a Base64-encoded command.

| Field           | Result                                       |
| --------------- | -------------------------------------------- |
| Wazuh Rule      | `92057`                                      |
| Alert Level     | `12`                                         |
| Sysmon Event ID | `1`                                          |
| Detection       | PowerShell executed a Base64-encoded command |
| Endpoint        | `10.10.10.20`                                |
| MITRE ATT&CK    | `T1059.001 - PowerShell`                     |
| Safety Note     | Test payload only used `Write-Output`        |



---

### 5. Failed SMB / NTLM Network Logon

**Scenario:** Kali performs a single controlled failed SMB authentication attempt against the Windows endpoint.

**Observed result:**
- Windows Security Event ID `4625` is generated.
- The event shows Logon Type `3`, which represents a network logon.
- Wazuh detects the failed logon using its default Windows authentication rule.

| Field                   | Result                                       |
| ----------------------- | -------------------------------------------- |
| Wazuh Rule              | `60122`                                      |
| Windows Event ID        | `4625`                                       |
| Logon Type              | `3` (Network)                                |
| Source IP               | `10.10.10.30`                                |
| Target User             | `soc-lab-test`                               |
| Authentication Protocol | NTLM                                         |
| Detection               | Logon failure - Unknown user or bad password |


---

## Custom Wazuh Content

### Custom Decoder

A custom decoder was added for ModSecurity audit JSON emitted through Docker stdout. It extracts key fields from the WAF transaction:

```text
srcip
protocol
url
modsecurity.engine
modsecurity.message
modsecurity.rule_id
modsecurity.interrupted
```

This allows Wazuh alerts to display the WAF rule ID, attacker source IP, URI, WAF mode, and whether the request was interrupted.

### Custom Wazuh Rules

| Rule ID  | Purpose                                              |
| -------- | ---------------------------------------------------- |
| `100110` | Generic ModSecurity / OWASP CRS rule match           |
| `100111` | SQLi detection based on OWASP CRS `942xxx`           |
| `100112` | Blocked malicious request when `is_interrupted=true` |
| `100113` | XSS detection based on OWASP CRS `941xxx`            |

---

## Example Investigation Workflow

When an alert is generated, the SOC analyst can follow this simple triage process:

1. Confirm the affected asset and source IP.
2. Identify whether the WAF only detected the request or blocked it.
3. Review the OWASP CRS rule ID and message.
4. Check the requested URI and attack pattern.
5. Search for related activity from the same source IP.
6. Confirm whether the request reached the application.
7. Escalate meaningful or repeated activity to Tier 2.

For example, a blocked SQLi attempt should be documented as:

```text
Status: Contained by WAF
Impact: No confirmed application compromise
Evidence: HTTP 403, is_interrupted=true, CRS 942100
Escalation: Review related activity and confirm no WAF bypass
```

---



## Repository Layout:

```text
.
├── README.md
├── EXAMPLE INCIDENT REPORT.md
├── ARCHITECTURE.png
│
├── Evidence/
│   ├── 60122/                 # Failed SMB/NTLM network logon evidence
│   ├── 92057/                 # Encoded PowerShell detection evidence
│   ├── 100111/                # SQL Injection detection evidence
│   ├── 100112 (WAF block)/    # WAF blocking evidence: SQLi, XSS, SQLMap
│   ├── 100113/                # XSS detection evidence
│   ├── DVWA GUI DEMO/         # DVWA Security Low and browser-based demo
│   
│
└── Rules/
    ├── Decoders/              # Custom Wazuh decoders
    │     └── modsecurity-docker-audit.xml                                    
    └── Wazuh/                 # Custom Wazuh rules
          ├── 1001xx-waf-custom-rules.xml
          └── README.md
```

---

## Safety and Ethics

This project was built and tested only in an isolated personal VMware lab.

- All targets were personally controlled virtual machines.
- DVWA was intentionally vulnerable for training purposes.
- SQLMap testing was limited to the internal DVWA lab target.
- The PowerShell test payload was benign.
- No real malware, credential theft, persistence, data exfiltration, or unauthorized targets were used.

---

## Project Outcome

This project demonstrates an end-to-end SOC monitoring workflow across both web and endpoint layers:

```text
Attack Simulation
    → Log Generation
    → Log Collection
    → Wazuh Analysis
    → Detection / Alerting
    → WAF Prevention
    → SOC Investigation
```

The completed MVP demonstrates that web attacks can be identified and blocked at the WAF layer while suspicious endpoint activity and failed network authentication attempts are centrally monitored through Wazuh.

---

## Future Improvements

Possible future enhancements include:

- Add alert correlation for repeated attacks from the same source IP.
- Add dashboards for WAF activity, Windows authentication failures, and PowerShell execution.
- Add Windows Defender event collection.
- Add Active Directory / GOAD for enterprise authentication scenarios.
- Add SOAR automation for enrichment or response workflows.
- Add MISP threat intelligence enrichment.
- Add network telemetry with Suricata or Zeek.

---

## Author

Tan Ho Hoang
