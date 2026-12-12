---
description: "Cẩm nang 7 Playbook Ứng cứu Sự cố (Incident Response Playbooks) thực chiến cho SOC/IR: Phishing, Brute-force & Account Compromise, Malware/C2, Ransomware, Web Attack/Web Shell, Lateral Movement & Credential Dumping, và Data Exfiltration."
---

# Incident Response Playbooks (All-in-One)

Bộ quy trình hành động chuẩn (SOP) dành cho SOC Analyst và Incident Responder. Mỗi Playbook bám sát chu trình **PICERL** (_Identification -> Scoping -> Containment -> Eradication & Recovery_) và đính kèm mã **MITRE ATT\&CK** cùng các câu hỏi điều tra trọng tâm.

***

## Bảng tra cứu nhanh Playbook

|   #   | Kịch bản sự cố                                                  | Mức ưu tiên thường gặp | Hành động cô lập đầu tiên (First Move)                                               |
| :---: | --------------------------------------------------------------- | :--------------------: | ------------------------------------------------------------------------------------ |
| **1** | [Phishing & Malicious Email](01-phishing.md)                    |         P2 – P3        | Xóa email hàng loạt (Purge) + Block Sender/URL + Revoke Session nếu đã nhập mật khẩu |
| **2** | [Brute-force & Account Compromise](02-bruteforce.md)            |         P2 – P3        | Block IP nguồn (nếu chưa lọt) hoặc Disable User + Revoke Session (nếu đã lọt)        |
| **3** | [Malware Infection & C2 Beaconing](03-malware-c2.md)            |           P2           | Network Isolate máy trên EDR + Block C2 IP/Domain & File Hash                        |
| **4** | [Ransomware Outbreak (Khẩn cấp)](04-ransomware.md)              |         **P1**         | Ngắt mạng ngay + Cô lập Backup/DC + Khóa tài khoản Admin bị lạm dụng                 |
| **5** | [Web Attack & Web Shell](05-web-attack.md)                      |         P1 – P2        | Block IP trên WAF + Gỡ server khỏi Load Balancer / Chặn Egress nếu có RCE            |
| **6** | [Lateral Movement & Credential Dumping](06-lateral-movement.md) |         P1 – P2        | Isolate máy nguồn & máy đích + Reset mật khẩu tài khoản bị lộ + Revoke TGT           |
| **7** | [Data Exfiltration & Insider Threat](07-data-exfiltration.md)   |         P1 – P2        | Block đích truyền tải (Cloud/IP) + Thu hồi quyền truy cập & bảo toàn bằng chứng      |

***
