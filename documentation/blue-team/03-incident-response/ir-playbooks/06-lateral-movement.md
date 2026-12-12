---
description: "Playbook xử lý di chuyển ngang và đánh cắp thông tin xác thực."
---

# Playbook 6: Lateral Movement & Credential Dumping

* **MITRE ATT&CK:** `T1003` (OS Credential Dumping), `T1021` (Remote Services: RDP, SMB, WinRM), `T1550` (Pass-the-Hash/Ticket)
* **Trigger:** Sysmon Event ID 10 truy cập `lsass.exe`, trích xuất `SAM`/`NTDS.dit`, Kerberoasting (`4769` RC4), PsExec/WMI/WinRM bất thường, hoặc 1 máy trạm đăng nhập `4624` Type 3/10 sang hàng loạt máy khác.

## 1. Identification & Triage
* Xác định **Máy nguồn (Source Host)** phát động di chuyển ngang và **Tài khoản bị lạm dụng**.
* Xác định công cụ/kỹ thuật được dùng:
  * **Credential Dumping:** ProcDump, Mimikatz, `comsvcs.dll` MiniDump, `ntdsutil`, `reg save hklm\sam`.
  * **Lateral Movement:** PsExec (Service `PSEXESVC` — Event `7045`), WMI (`wmiprvse.exe` sinh ra `cmd`/`powershell`), WinRM (`wsmprovhost.exe`), RDP (`1149` / `4624` Type 10).

## 2. Scoping
* Lập danh sách **toàn bộ máy đích (Target Hosts)** mà máy nguồn hoặc tài khoản bị lộ đã kết nối/đăng nhập thành công.
* Kiểm tra xem attacker đã chạm tới **Domain Controller** hoặc tài khoản **Domain Admin / Tier 0** chưa.

## 3. Containment
* **Isolate máy nguồn** và các máy đích đã bị thực thi lệnh độc hại.
* **Khóa/Reset mật khẩu ngay lập tức** tài khoản bị lạm dụng (và mọi tài khoản từng lưu phiên đăng nhập trên máy bị dump LSASS).
* Thu hồi toàn bộ Kerberos Tickets đang có hiệu lực.

## 4. Eradication & Recovery
* Xóa các Service/Scheduled Task/File mà attacker đã thả trên các máy đích.
* Tăng cường phòng thủ (Hardening): Bật **Credential Guard**, **LSA Protection (`RunAsPPL`)**, hạn chế NTLM, và áp dụng mô hình phân tầng quản trị (Tiering) — không dùng Domain Admin đăng nhập máy trạm thường.

---
