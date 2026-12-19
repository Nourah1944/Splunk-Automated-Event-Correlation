# Splunk Automated Event Correlation

![Splunk](https://img.shields.io/badge/SIEM-Splunk-black)
![Windows](https://img.shields.io/badge/Environment-Windows-blue)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-T1110-red)
![Status](https://img.shields.io/badge/Status-Completed-green)

## 1. Project Overview

This project demonstrates automated security event correlation and alerting using Splunk Enterprise to detect suspicious authentication activity in a Windows environment.

The detection rule identifies five or more failed login attempts followed by a successful login within five minutes for the same account, source IP address, and destination host.

The project simulates a real-world SOC detection scenario involving potential brute-force activity.

## 2. Project Objectives

- Automate suspicious authentication detection.
- Correlate failed and successful login events.
- Develop a reusable detection rule.
- Configure scheduled security alerts.
- Validate detection accuracy through controlled testing.
- Reduce reliance on manual security monitoring.

## 3. Lab Environment

| Component | Technology |
|---|---|
| SIEM | Splunk Enterprise |
| Log Collection | Splunk Universal Forwarder |
| Server | Windows Server 2019 |
| Workstation | Windows 10 |
| Virtualization | Oracle VirtualBox |
| Log Source | Windows Security Event Logs |
| Query Language | Splunk Processing Language (SPL) |

## 4. Windows Security Events

| Event ID | Description |
|---|---|
| 4625 | Failed account logon |
| 4624 | Successful account logon |

These events are correlated to identify suspicious authentication patterns that require further investigation.

## 5. Detection Logic

The detection rule applies the following conditions:

- Five or more failed login attempts.
- A successful login following the failed attempts.
- A five-minute correlation window.
- The same target account.
- The same source IP address.
- The same destination host.

### Detection Workflow

mermaid
flowchart TD
    A[Windows Security Logs] --> B[Splunk Universal Forwarder]
    B --> C[Splunk Enterprise]
    C --> D[Correlate Events 4625 and 4624]
    D --> E{Detection Conditions Met?}
    E -->|Yes| F[Trigger Automated Alert]
    E -->|No| G[Continue Monitoring]
    F --> H[SOC Analyst Investigation]


## 6. SPL Detection Query

spl
index=* sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)
| eval target_account=mvindex(Account_Name,-1)
| where isnotnull(Source_Network_Address) AND Source_Network_Address!="-"
| sort 0 _time
| streamstats current=f time_window=5m count(eval(EventCode=4625)) as failed_attempts by target_account Source_Network_Address host
| where EventCode=4624 AND failed_attempts>=5
| table _time target_account Source_Network_Address host failed_attempts


The query correlates authentication events using a rolling time window and identifies successful logins preceded by multiple failed attempts.

For additional technical details, see the [Detection Rule Documentation](Detection-Rule.md).

## 7. Automated Alert Configuration

*Alert Name:* Multiple Failed Logins Followed by Successful login

| Setting | Configuration |
|---|---|
| Alert Type | Scheduled |
| Execution | Cron Schedule |
| Trigger Condition | Number of results greater than 0 |
| Alert Action | Add to Triggered Alerts |
| Status | Enabled |

The scheduled alert automatically executes the detection query and generates an alert when the configured conditions are satisfied.

## 8. Testing and Validation

A controlled authentication scenario was performed within the virtual lab environment.

The test included multiple failed login attempts followed by a successful login using the SOC-Test account.

### Detection Results

| Field | Result |
|---|---|
| Target Account | SOC-Test |
| Source IP Address | 192.168.68.21 |
| Failed Attempts | 5 |
| Successful Login | Detected |
| Automated Alert | Triggered |
| Test Status | Passed |

### Alert Trigger History

The automated alert was successfully triggered twice on December 19, 2026:

- 03:45:44 AM
- 04:05:24 AM

Time zone: Arab Standard Time (UTC+3).

These results demonstrate that the scheduled detection successfully identified the simulated authentication activity.

## 9. MITRE ATT&CK Mapping

| Classification | Details |
|---|---|
| Tactic | Credential Access |
| Technique | Brute Force |
| Technique ID | T1110 |

Reference: [MITRE ATT&CK - Brute Force](https://attack.mitre.org/techniques/T1110/)

This detection is designed to identify authentication patterns potentially associated with brute-force activity.

## 10. Project Evidence

### 01 - Automated Event Correlation

![Automated Event Correlation](Screenshots/01-Splunk-Automated-Event-Correlation.Png)

### 02 - Generalized Detection Rule

![Generalized Detection Rule](Screenshots/02-Generalized-Detection-Rule.Png)

### 03 - Alert Configuration

![Alert Configuration](Screenshots/03-Alert-Configuration.Png)

### 04 - Automated Correlation Test

![Automated Correlation Test](Screenshots/04-Automated-Correlation-Test.Png)

### 05 - Triggered Alert

![Triggered Alert](Screenshots/05-Triggered-Alert.Png)

## 11. Security Considerations

- Multiple failed logins followed by a successful login do not necessarily confirm account compromise.
- Legitimate users may enter incorrect passwords before successfully authenticating.
- Additional investigation is required to determine whether the activity is malicious.
- Detection thresholds should be adjusted according to organizational requirements.
- Alert suppression and tuning can help reduce duplicate alerts and false positives.
- Detection effectiveness depends on log availability and field extraction accuracy.

## 12. Skills Demonstrated

- SIEM Monitoring
- Splunk Enterprise
- SPL Query Development
- Windows Security Log Analysis
- Automated Event Correlation
- Detection Engineering
- Scheduled Security Alerting
- Detection Rule Validation
- MITRE ATT&CK Mapping
- SOC Technical Documentation

## 13. Repository Structure

text
Splunk-Automated-Event-Correlation/
├── README.md
├── Detection-Rule.md
└── Screenshots/
    ├── 01-Splunk-Automated-Event-Correlation.Png
    ├── 02-Generalized-Detection-Rule.Png
    ├── 03-Alert-Configuration.Png
    ├── 04-Automated-Correlation-Test.Png
    └── 05-Triggered-Alert.Png


## 14. Future Improvements

- Security Monitoring Dashboard
- Alert Tuning and False Positive Reduction
- Risk-Based Alerting
- Automated Incident Enrichment
- AI-Assisted SOC Investigation

## 15. Conclusion

This project demonstrates the transition from manual security event investigation to automated detection and alerting using Splunk Enterprise.

The detection rule was implemented, tested, and validated within a controlled Windows lab environment.

The project provides a practical foundation for advanced SOC monitoring, detection engineering, and security automation.

---

*Author:* Nourah Hakami

*Focus:* Cybersecurity | Blue Team | SOC | Detection Engineering

*Project Status:* Completed

Developed for educational purposes within a controlled cybersecurity lab environment.
