---
description: >-
  Tổng quan kiến thức Red Team & Offensive Security: Quy tắc tác chiến (Rules of
  Engagement), Cyber Kill Chain, ánh xạ MITRE ATT&CK và bản đồ 6 chuyên mục thực
  chiến.
---

# Red Team Overview

Kho lưu trữ phương pháp luận, kỹ thuật tấn công mô phỏng (Adversary Simulation), khai thác lỗ hổng và hậu khai thác phục vụ mục đích **kiểm thử bảo mật hợp pháp**, nâng cao năng lực phát hiện của Blue Team (**Purple Teaming**) và rèn luyện tư duy tấn công có hệ thống.

> **Nguyên tắc đạo đức & Pháp lý (Rules of Engagement — RoE):** Mọi kỹ thuật, câu lệnh và công cụ trong tài liệu này chỉ được phép thực thi trong **môi trường Lab cá nhân**, các nền tảng luyện tập hợp pháp (_Hack The Box, TryHackMe, PortSwigger Web Security Academy_) hoặc hệ thống có **văn bản ủy quyền kiểm thử (Scope & Authorization)** rõ ràng.

***

## 1. Bản đồ Tài liệu Red Team (6 Chuyên mục)

|    #   | Chuyên mục                                                        | Trọng tâm kỹ thuật                                                             | Giai đoạn Kill Chain                    |
| :----: | ----------------------------------------------------------------- | ------------------------------------------------------------------------------ | --------------------------------------- |
| **01** | [Reconnaissance & OSINT](01-recon-osint/)                         | Thu thập thông tin thụ động/chủ động, Subdomain, Port/Service, Dorking.        | Reconnaissance                          |
| **02** | [Initial Access & Web Exploitation](02-initial-access/)           | Khai thác lỗ hổng Web (OWASP), Phishing Infrastructure & Payload Delivery.     | Weaponization & Delivery / Exploitation |
| **03** | [Post-Exploitation & Privilege Escalation](03-post-exploitation/) | Leo thang đặc quyền Windows/Linux, trích xuất mật khẩu/hash/ticket.            | Installation & Privilege Escalation     |
| **04** | [Active Directory & Lateral Movement](04-ad-lateral-movement/)    | Liệt kê AD (BloodHound), PtH/PtT, DCSync, Golden Ticket.                       | Lateral Movement & Domain Domination    |
| **05** | [C2 & Defense Evasion](05-c2-evasion/)                            | Hạ tầng C2, Pivoting (`Ligolo-ng`, `Chisel`), AMSI Bypass, Process Injection.  | Command & Control (C2)                  |
| **06** | [Tools, Reporting & Labs](06-tools-reporting/)                    | Bộ công cụ Red Team chuẩn, quy trình viết báo cáo CVSS & Purple Team handover. | Actions on Objectives & Reporting       |

***

## 2. Quy trình Tác chiến Red Team chuẩn (Engagement Lifecycle)

1. **Pre-Engagement & Scoping:** Xác định phạm vi IP/Domain được phép kiểm thử (`In-Scope`), vùng cấm (`Out-of-Scope`), khung thời gian thực hiện và đầu mối liên hệ khẩn cấp (Deconfliction).
2. **Reconnaissance & Attack Surface Mapping:** Thu thập thông tin công khai (OSINT) trước khi chạm trực tiếp vào hạ tầng mục tiêu để giảm thiểu dấu vết.
3. **Initial Access:** Tìm điểm yếu biên ngoài (Web App, VPN, Edge Device) hoặc kịch bản Social Engineering để thiết lập chỗ đứng ban đầu (Foothold).
4. **Post-Exploitation & Lateral Movement:** Leo thang đặc quyền cục bộ, thu thập thông tin xác thực và mở rộng kiểm soát sang các máy chủ trọng yếu / Domain Controller.
5. **Actions on Objectives:** Chứng minh tác động kinh doanh theo mục tiêu đã thống nhất (truy cập dữ liệu mẫu, chứng minh khả năng kiểm soát hệ thống cốt lõi) mà không làm gián đoạn dịch vụ.
6. **Reporting & Purple Team Handover:** Tổng hợp chuỗi tấn công, đánh giá rủi ro và bàn giao IOC/TTPs cho đội Blue Team viết rule phát hiện.

***

## Liên kết đối chiếu Blue Team (Purple Team Synergy)

* Đối chiếu kỹ thuật phát hiện hành vi tấn công tại: [MITRE ATT\&CK & Frameworks](../../blue-team/blue-team/01-fundamentals/frameworks.md)
* Đối chiếu dấu vết để lại trên Windows/Linux tại: [DFIR (Digital Forensics)](../../blue-team/blue-team/04-dfir/)
