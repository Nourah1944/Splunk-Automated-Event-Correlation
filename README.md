Splunk Automated Event Correlation



Project Overview



This project demonstrates automated security event correlation and alerting using Splunk Enterprise to detect suspicious authentication activity in a Windows environment.



The detection rule identifies five or more failed login attempts followed by a successful login within five minutes for the same account, source IP address, and destination host.



Project Objectives



\* Automate suspicious authentication detection.

\* Correlate failed and successful login events.

\* Develop a generalized SPL detection rule.

\* Configure and validate scheduled security alerts.

\* Reduce manual monitoring and improve detection efficiency.



Lab Environment



\* Splunk Enterprise

\* Splunk Universal Forwarder

\* Windows Server 2019

\* Windows 10

\* Active Directory

\* Oracle VirtualBox

\* Windows Security Event Logs



Detection Logic



The detection rule correlates the following Windows Security Event IDs:



\* Event ID 4625: Failed login.

\* Event ID 4624: Successful login.



The correlation is based on:



\* Target account

\* Source IP address

\* Destination host

\* Five-minute correlation window

\* Minimum of five failed login attempts



Automated Alert Configuration



\* Alert Type: Scheduled

\* Execution Frequency: Every 5 minutes

\* Search Time Range: Last 15 minutes

\* Cron Expression: \*/5 \* \* \* \*

\* Trigger Condition: Number of results greater than zero

\* Alert Action: Add to Triggered Alerts



Testing and Validation



A controlled authentication scenario was simulated within the lab environment using the SOC-Test account.



Five failed login attempts were followed by a successful login within five minutes.



The detection rule successfully identified the suspicious authentication pattern.



Two automated alert executions were recorded in the Splunk Trigger History on December 19, 2026:



\* 03:45:44 AM

\* 04:05:24 AM



Security Value



Automated event correlation supports continuous security monitoring, reduces manual workload, and enables faster identification of potentially suspicious authentication activity.



Limitations



\* A triggered alert does not confirm account compromise.

\* Legitimate users may generate similar authentication patterns.

\* Detection depends on log availability and timely ingestion.

\* Overlapping search windows may generate duplicate alerts.

\* Further investigation is required to determine whether the activity is malicious.



Skills Demonstrated



\* SIEM Monitoring

\* SPL Query Development

\* Security Event Correlation

\* Detection Engineering

\* Automated Alerting

\* Windows Security Log Analysis

\* Detection Rule Validation

\* SOC Operations



Project Documentation



\* Detection Rule

\* Screenshots and Evidence



Conclusion



This project successfully demonstrates the transition from manual security event analysis to automated detection and alerting using Splunk Enterprise.



The detection rule provides a foundation for further improvements in alert tuning, automated investigation, and security orchestration.

