Automated Detection Rule



Rule Name



Multiple Failed Logins Followed by Successful Login



Detection Objective



Detect potential brute-force authentication activity by identifying five or more failed login attempts followed by a successful login within five minutes.



Data Source



\* Windows Security Event Logs

\* Sourcetype: WinEventLog:Security

\* Event ID 4625: Failed authentication

\* Event ID 4624: Successful authentication



SPL Detection Query



index=\* sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)

| eval target\_account=mvindex(Account\_Name,-1)

| where isnotnull(Source\_Network\_Address) AND Source\_Network\_Address!="-"

| sort 0 \_time

| streamstats time\_window=5m count(eval(EventCode=4625)) as failed\_attempts by target\_account Source\_Network\_Address host

| where EventCode=4624 AND failed\_attempts>=5

| table \_time target\_account Source\_Network\_Address host failed\_attempts



SPL Command Explanation



\* index=\*: Searches across available indexes.

\* sourcetype: Filters Windows Security logs.

\* EventCode: Identifies failed and successful authentication events.

\* eval: Creates a normalized target account field.

\* mvindex: Extracts the last value from the multivalue Account\_Name field.

\* where: Filters events based on specified conditions.

\* sort: Arranges events in chronological order.

\* streamstats: Calculates failed login attempts within a rolling time window.

\* time\_window=5m: Defines a five-minute correlation window.

\* table: Displays relevant investigation fields.



Correlation Criteria



Events are correlated using:



\* Target account

\* Source IP address

\* Destination host

\* Authentication event sequence

\* Five-minute time window



Alert Configuration



\* Alert Type: Scheduled

\* Cron Expression: \*/5 \* \* \* \*

\* Search Time Range: Last 15 minutes

\* Trigger Condition: Number of results greater than zero

\* Alert Action: Add to Triggered Alerts

\* Alert Expiration: 24 hours



Validation Results



\* Test Account: SOC-Test

\* Source IP Address: 192.168.68.21

\* Failed Login Attempts: 5

\* Successful Login Attempts: 1

\* Detection Result: Successful

\* Automated Alert Triggering: Verified



MITRE ATT\&CK Mapping



\* Tactic: Credential Access

\* Technique: Brute Force

\* Technique ID: T1110



This detection identifies activity potentially associated with brute-force attempts. Additional investigation is required to confirm malicious behavior.



False Positive Considerations



\* Legitimate users entering incorrect passwords.

\* Authentication errors caused by outdated credentials.

\* Misconfigured applications or services.



Recommended Investigation



1\. Review the authentication timeline.

2\. Validate the source IP address.

3\. Identify the affected user account and destination host.

4\. Investigate activity following the successful login.

5\. Determine whether escalation is required.



Future Improvements



\* Alert throttling and duplicate suppression.

\* Threshold optimization.

\* Validation of target account field extraction.

\* Improved handling of delayed log ingestion.

\* Security monitoring dashboards.

\* AI-assisted investigation.



Rule Status



Implemented and successfully tested in a controlled SOC lab environment

