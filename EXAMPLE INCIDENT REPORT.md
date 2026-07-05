**Title:**

\[Medium] SQL Injection Attempt Blocked by WAF – DVWA Web Server



**Initial Severity:**

Medium



**Status:**

Escalated to Tier 2 – Contained by WAF



**Summary:**

Wazuh detected a SQL injection attempt targeting the DVWA web application.

The request was detected by ModSecurity with OWASP CRS rule 942100 and blocked

successfully with HTTP 403 before reaching the application.



**Affected Asset**:

DVWA Web Server / WAF

IP: 10.10.10.40

Agent: ubuntu-server-10.10.10.40



**Source:**

Source IP: 10.10.10.30

Source: Kali Linux test host



**Detection Details:**

Wazuh Rule ID: 100112

Alert Level: 12

WAF Rule: OWASP CRS 942100

WAF Message: SQL Injection Attack Detected via libinjection

Request URI: /vulnerabilities/sqli/?id=1' OR '1'='1\&Submit=Submit

HTTP Response: 403 Forbidden

WAF Status: is\_interrupted=true



**Timeline:**

2026-07-05 11:16 ICT – Malicious SQLi request detected and blocked.



**Tier 1 Actions:**

\- Verified the WAF returned HTTP 403 Forbidden.

\- Confirmed ModSecurity was running in blocking mode.

\- Confirmed no evidence that the request reached the DVWA application.

\- Preserved Wazuh alert details and relevant log evidence.



**Initial Assessment:**

The activity appears to be an attempted SQL injection attack.

The WAF successfully prevented the request from reaching the target application.

No successful exploitation is currently observed.



**Escalation Request for Tier 2:**

\- Review whether the source IP has made additional suspicious requests.

\- Check for related SQLi, XSS, reconnaissance, or authentication alerts.

\- Validate that no requests bypassed the WAF.

\- Determine whether the source IP should be temporarily blocked at network level.



**Evidence:**

\- Wazuh alert ID: 100112

\- OWASP CRS rule: 942100

\- Screenshot: WAF blocked SQLi alert

\- Screenshot: Kali HTTP 403 response

