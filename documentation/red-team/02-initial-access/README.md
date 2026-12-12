---
description: "Tổng quan giai đoạn Xâm nhập Ban đầu (Initial Access - MITRE ATT&CK TA0001): các vector xâm nhập biên ngoài phổ biến, quy tắc kiểm chứng lỗ hổng và bản đồ tài liệu mục 02."
---

# 02. Initial Access & Web Exploitation

**Initial Access (MITRE ATT&CK `TA0001`)** là giai đoạn chuyển hóa thông tin thu thập được từ trinh sát thành **chỗ đứng ban đầu (Initial Foothold)** bên trong hạ tầng của tổ chức mục tiêu. Trong tác chiến Red Team hiện đại, hai mũi nhọn hiệu quả nhất là **khai thác ứng dụng lộ biên (Public-Facing Applications)** và **chiến dịch Phishing có chủ đích (Spearphishing)**.

---

## 1. Bản đồ Tài liệu mục 02 (Navigation)

| # | Chuyên đề | Trọng tâm kỹ thuật | MITRE ATT&CK |
| :---: | :--- | :--- | :--- |
| **1** | [Web Exploitation (OWASP)](web-vulnerabilities.md) | Khai thác SQLi, XSS, SSRF, IDOR, LFI/RFI, File Upload, Command Injection, SSTI và nâng cấp lên Web Shell / Reverse Shell. | `T1190`, `T1505.003` |
| **2** | [Phishing & Payload Delivery](phishing-social-engineering.md) | Dựng hạ tầng Phishing chuẩn xác thực (SPF/DKIM/DMARC), Adversary-in-the-Middle (AiTM), HTML Smuggling và container payload (ISO/LNK). | `T1566.001`, `T1566.002`, `T1204` |

---

## 2. Các Vector Xâm nhập Ban đầu Phổ biến (Entry Vectors)

| Vector xâm nhập | Điểm yếu thường gặp | Mục tiêu đầu ra (Foothold) |
| :--- | :--- | :--- |
| **Exploit Public-Facing App (`T1190`)** | Ứng dụng web tự phát triển dính lỗi logic/injection, CMS/Framework cũ chưa vá CVE (Jenkins, Confluence, SharePoint, FortiOS). | Web Shell, RCE dưới quyền service (`www-data`, `IIS APPPOOL`) hoặc lộ DB credentials. |
| **Spearphishing (`T1566`)** | Người dùng mở file container/payload hoặc nhập thông tin đăng nhập + mã MFA vào trang proxy giả mạo. | Beacon C2 chạy trong ngữ cảnh User (`Medium Integrity`) hoặc Session Cookie hợp lệ. |
| **External Remote Services (`T1133`)** | Cổng VPN, Citrix, RDP, SSH hoặc OWA lộ ra Internet thiếu MFA, dùng mật khẩu yếu (Password Spraying) hoặc dùng lại mật khẩu rò rỉ (`T1078`). | Truy cập trực tiếp vào mạng nội bộ hoặc tài khoản miền (Domain User). |
| **Supply Chain / Trusted Relationship (`T1199`)** | Lộ API Key/Token trên GitHub công khai, kho gói phần mềm nội bộ hoặc kết nối VPN từ đối tác bên thứ ba. | Quyền truy cập hợp pháp qua API/Cloud hoặc đường hầm từ mạng đối tác. |

---

## 3. Nguyên tắc Thực chiến khi Khai thác (Pre-Exploitation Rules)

1. **Ưu tiên Proof-of-Concept (PoC) an toàn:** Luôn kiểm chứng lỗ hổng bằng các hành động không gây phá hoại (ví dụ: đọc `/etc/hostname`, `whoami`, `SLEEP(5)`, hoặc gọi DNS callback về Burp Collaborator/Interactsh) trước khi đẩy payload thực thi lệnh.
2. **Tránh gây sập dịch vụ (DoS):** Không chạy công cụ fuzzing/exploitation đa luồng quá mạnh (`sqlmap --threads=10`, `nuclei` full template) lên các hệ thống Production nhạy cảm hoặc cơ sở dữ liệu cũ.
3. **Ghi chép đầy đủ bằng chứng:** Lưu lại toàn bộ HTTP Request/Response gốc, mốc thời gian thực thi (UTC) và payload đã dùng để phục vụ báo cáo bàn giao và đối chiếu log với Blue Team.

---

## Liên kết đối chiếu Blue Team
* Xem Playbook xử lý tấn công Web & Web Shell tại: [05. Web Attack & Web Shell](../../blue-team/03-incident-response/ir-playbooks/05-web-attack.md)
* Xem Playbook xử lý sự cố Phishing tại: [01. Phishing & Malicious Email](../../blue-team/03-incident-response/ir-playbooks/01-phishing.md)