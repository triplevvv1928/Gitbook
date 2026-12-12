# Table of contents

* [Introduction](README.md)

## 🛡️ Blue Team

* [Forensic](blue-team/forensic.md)
* [Blue Team Overview](blue-team/blue-team/README.md)
  * [01. Fundamentals & Telemetry](blue-team/blue-team/01-fundamentals/README.md)
    * [Windows Internals & Auth](blue-team/blue-team/01-fundamentals/windows-internals.md)
    * [Linux Internals & Logs](blue-team/blue-team/01-fundamentals/linux-internals.md)
    * [Network & Packet Basics](blue-team/blue-team/01-fundamentals/network-basics.md)
    * [MITRE ATT\&CK & Frameworks](blue-team/blue-team/01-fundamentals/frameworks.md)
  * [02. SOC & Detection Engineering](blue-team/blue-team/02-soc-detection/README.md)
    * [Log Sources & Event IDs](blue-team/blue-team/02-soc-detection/log-sources.md)
    * [SIEM Query Cheatsheet](blue-team/blue-team/02-soc-detection/siem-queries.md)
    * [Detection Rules (Sigma / YARA)](blue-team/blue-team/02-soc-detection/detection-rules.md)
    * [Alert Triage Methodology](blue-team/blue-team/02-soc-detection/alert-triage.md)
  * [03. Incident Response & Playbooks](blue-team/blue-team/03-incident-response/README.md)
    * [IR Lifecycle](blue-team/blue-team/03-incident-response/ir-lifecycle.md)
    * [Incident Response Playbooks (All-in-One)](blue-team/blue-team/03-incident-response/ir-playbooks/README.md)
      * [01. Phishing & Malicious Email](blue-team/blue-team/03-incident-response/ir-playbooks/01-phishing.md)
      * [02. Brute-force & Account Compromise](blue-team/blue-team/03-incident-response/ir-playbooks/02-bruteforce.md)
      * [03. Malware Infection & C2 Beaconing](blue-team/blue-team/03-incident-response/ir-playbooks/03-malware-c2.md)
      * [04. Ransomware Outbreak (P1)](blue-team/blue-team/03-incident-response/ir-playbooks/04-ransomware.md)
      * [05. Web Attack & Web Shell](blue-team/blue-team/03-incident-response/ir-playbooks/05-web-attack.md)
      * [06. Lateral Movement & Credential Dumping](blue-team/blue-team/03-incident-response/ir-playbooks/06-lateral-movement.md)
      * [07. Data Exfiltration & Insider Threat](blue-team/blue-team/03-incident-response/ir-playbooks/07-data-exfiltration.md)
    * [Incident Response Playbooks (All-in-One)](blue-team/blue-team/03-incident-response/ir-playbooks-1.md)
  * [04. DFIR (Digital Forensics)](blue-team/blue-team/04-dfir/README.md)
    * [Windows Disk & Artifact Forensics](blue-team/blue-team/04-dfir/windows-artifacts.md)
    * [Linux Forensics](blue-team/blue-team/04-dfir/linux-forensics.md)
    * [Memory Forensics](blue-team/blue-team/04-dfir/memory-forensics.md)
    * [Network Forensics (PCAP)](blue-team/blue-team/04-dfir/network-forensics.md)
    * [Timeline Analysis](blue-team/blue-team/04-dfir/timeline-analysis.md)
  * [05. Threat Hunting & CTI](blue-team/blue-team/05-hunting-cti/README.md)
    * [Threat Hunting Hypotheses](blue-team/blue-team/05-hunting-cti/hunting-hypotheses.md)
    * [CTI & IOC Management](blue-team/blue-team/05-hunting-cti/cti-ioc.md)
    * [Malware Triage Basics](blue-team/blue-team/05-hunting-cti/malware-triage.md)
  * [06. Tools, Automation & Labs](blue-team/blue-team/06-tools-labs/README.md)
    * [Blue Team Toolkit](blue-team/blue-team/06-tools-labs/toolkit.md)
    * [SOAR & Automation](blue-team/blue-team/06-tools-labs/automation.md)
    * [Home Lab & Write-ups](blue-team/blue-team/06-tools-labs/labs-writeups.md)
* [Copy of Forensic](blue-team/copy-of-forensic.md)
* [Copy of Copy of Forensic](blue-team/copy-of-copy-of-forensic.md)
* [Copy of Copy of Copy of Forensic](blue-team/copy-of-copy-of-copy-of-forensic.md)
* [Copy of Copy of Copy of Copy of Forensic](blue-team/copy-of-copy-of-copy-of-copy-of-forensic.md)
* [Copy of Copy of Copy of Copy of Forensic](blue-team/copy-of-copy-of-copy-of-copy-of-forensic-1.md)

## Red Team

* [Core concepts](red-team/core-concepts.md)
* [Workspaces and projects](red-team/workspaces-and-projects.md)
* [Permissions](red-team/permissions.md)

## DevSecOps

* [Guides](devsecops/guides.md)
* [Custom domains](devsecops/custom-domains.md)
* [Automations](devsecops/automations.md)

## GRC

* [Reference](grc/reference.md)
* [Configuration](grc/configuration.md)
* [Glossary](grc/glossary.md)

## ⚔️ RED TEAM

* [Red Team Overview](red-team-1/red-team/README.md)
  * [01. Reconnaissance & OSINT](red-team-1/red-team/01-recon-osint/README.md)
    * [Reconnaissance Methodology](red-team-1/red-team/01-recon-osint/recon-methodology.md)
    * [Attack Surface Mapping](red-team-1/red-team/01-recon-osint/attack-surface-mapping.md)
  * [02. Initial Access & Web Exploitation](red-team-1/red-team/02-initial-access/README.md)
    * [Web Exploitation (OWASP)](red-team-1/red-team/02-initial-access/web-vulnerabilities.md)
    * [Phishing & Payload Delivery](red-team-1/red-team/02-initial-access/phishing-social-engineering.md)
  * [03. Post-Exploitation & Privilege Escalation](red-team-1/red-team/03-post-exploitation/README.md)
    * [Windows Privilege Escalation](red-team-1/red-team/03-post-exploitation/windows-privesc.md)
    * [Linux Privilege Escalation](red-team-1/red-team/03-post-exploitation/linux-privesc.md)
    * [Credential Harvesting](red-team-1/red-team/03-post-exploitation/credential-harvesting.md)
  * [04. Active Directory & Lateral Movement](red-team-1/red-team/04-ad-lateral-movement/README.md)
    * [Active Directory Enumeration](red-team-1/red-team/04-ad-lateral-movement/ad-enumeration.md)
    * [Lateral Movement Techniques](red-team-1/red-team/04-ad-lateral-movement/lateral-movement-techniques.md)
    * [AD Persistence & Domination](red-team-1/red-team/04-ad-lateral-movement/ad-persistence-domination.md)
  * [05. C2 & Defense Evasion](red-team-1/red-team/05-c2-evasion/README.md)
    * [C2 Frameworks & Pivoting](red-team-1/red-team/05-c2-evasion/c2-frameworks-tunneling.md)
    * [AV / EDR & AMSI Evasion](red-team-1/red-team/05-c2-evasion/av-edr-evasion.md)
  * [06. Tools, Reporting & Labs](red-team-1/red-team/06-tools-reporting/README.md)
    * [Red Team Toolkit](red-team-1/red-team/06-tools-reporting/red-team-toolkit.md)
    * [Reporting & Remediation](red-team-1/red-team/06-tools-reporting/reporting-remediation.md)

## ⚙️ DevSecOps

* [⚙️ DevSecOps Overview](devsecops-1/devsecops.md)

## ⚖️ GRC

* [⚖️ GRC Overview](grc-1/grc.md)
