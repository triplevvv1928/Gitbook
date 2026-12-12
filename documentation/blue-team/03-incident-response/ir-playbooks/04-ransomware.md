---
description: "Playbook ứng cứu khẩn cấp sự cố Ransomware mức P1."
---

# Playbook 4: Ransomware Outbreak (Khẩn cấp P1)

* **MITRE ATT&CK:** `T1486` (Data Encrypted for Impact), `T1490` (Inhibit System Recovery)
* **Trigger:** Mã hóa file hàng loạt, xuất hiện ransom note (`README.txt`), lệnh xóa Shadow Copies (`vssadmin delete shadows`, `wbadmin`, `bcdedit`), hoặc nhiều máy cùng lúc báo lỗi dịch vụ.

## 1. Identification & Immediate Triage (5–15 phút đầu)
* Xác nhận nhanh dấu hiệu tiền Ransomware / đang mã hóa:
  * Lệnh: `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit /set {default} recoveryenabled No`.
  * Đổi đuôi file hàng loạt trên ổ đĩa nội bộ hoặc File Share (SMB).
* Xác định tên dòng Ransomware (từ nội dung ransom note / đuôi file) để biết đặc tính lây lan và nguy cơ **Double Extortion** (đánh cắp dữ liệu trước khi mã hóa).

## 2. Emergency Containment (Ưu tiên số 1)
* **Cô lập máy nhiễm ngay lập tức:** Dùng EDR Isolate hoặc ngắt cáp mạng/tắt port Switch. *(Tránh tắt nguồn nóng nếu chưa cần thiết để giữ RAM, nhưng nếu tốc độ mã hóa quá nhanh trên File Server thì ưu tiên cắt mạng ngay).*
* **Bảo vệ Backup & Crown Jewels:** Cô lập ngay hệ thống **Backup (Veeam/NAS/Tape)** và **Domain Controller** nếu có dấu hiệu lây lan qua AD/SMB.
* **Khóa tài khoản bị lạm dụng:** Disable ngay tài khoản Admin/Service đang được attacker dùng để đẩy mã độc (qua GPO, PsExec, WMI).
* **Chặn Lateral Movement tạm thời:** Cân nhắc chặn cổng SMB (`445`), RDP (`3389`), WinRM (`5985/5986`) giữa các VLAN.

## 3. Scoping & Forensics
* Truy tìm **Initial Access** (thường qua VPN/RDP lộ ra Internet không có MFA, lỗ hổng Edge device, hoặc Phishing).
* Xác định **Dwell Time** (thời gian nằm vùng) và kiểm tra log Firewall/Proxy xem có dấu hiệu **Data Exfiltration** (`rclone`, Mega, FTP) trước khi mã hóa không.

## 4. Eradication & Recovery
* Không vội khôi phục khi chưa vá lỗ hổng gốc và chưa dọn sạch Persistence/Backdoor.
* **Rebuild sạch** máy bị mã hóa từ ảnh cài đặt chuẩn; khôi phục dữ liệu từ bản **Backup sạch (Immutable/Offline)**.
* Nếu Active Directory bị xâm nhập toàn diện: Thực hiện **Reset mật khẩu `krbtgt` 2 lần** (cách nhau tối thiểu 10 giờ) và đổi mật khẩu toàn bộ tài khoản đặc quyền.

---
