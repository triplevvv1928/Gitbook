---
description: "Cẩm nang 7 Playbook Ứng cứu Sự cố (Incident Response Playbooks) thực chiến cho SOC/IR: Phishing, Brute-force & Account Compromise, Malware/C2, Ransomware, Web Attack/Web Shell, Lateral Movement & Credential Dumping, và Data Exfiltration."
---

# Incident Response Playbooks (All-in-One)

Bộ quy trình hành động chuẩn (SOP) dành cho SOC Analyst và Incident Responder. Mỗi Playbook bám sát chu trình **PICERL** (*Identification -> Scoping -> Containment -> Eradication & Recovery*) và đính kèm mã **MITRE ATT&CK** cùng các câu hỏi điều tra trọng tâm.

---

## Bảng tra cứu nhanh Playbook

| # | Kịch bản sự cố | Mức ưu tiên thường gặp | Hành động cô lập đầu tiên (First Move) |
| :---: | :--- | :---: | :--- |
| **1** | [Phishing & Malicious Email](#playbook-1-phishing--malicious-email) | P2 – P3 | Xóa email hàng loạt (Purge) + Block Sender/URL + Revoke Session nếu đã nhập mật khẩu |
| **2** | [Brute-force & Account Compromise](#playbook-2-brute-force--account-compromise) | P2 – P3 | Block IP nguồn (nếu chưa lọt) hoặc Disable User + Revoke Session (nếu đã lọt) |
| **3** | [Malware Infection & C2 Beaconing](#playbook-3-malware-infection--c2-beaconing) | P2 | Network Isolate máy trên EDR + Block C2 IP/Domain & File Hash |
| **4** | [Ransomware Outbreak (Khẩn cấp)](#playbook-4-ransomware-outbreak-khẩn-cấp-p1) | **P1** | Ngắt mạng ngay + Cô lập Backup/DC + Khóa tài khoản Admin bị lạm dụng |
| **5** | [Web Attack & Web Shell](#playbook-5-web-attack--web-shell) | P1 – P2 | Block IP trên WAF + Gỡ server khỏi Load Balancer / Chặn Egress nếu có RCE |
| **6** | [Lateral Movement & Credential Dumping](#playbook-6-lateral-movement--credential-dumping) | P1 – P2 | Isolate máy nguồn & máy đích + Reset mật khẩu tài khoản bị lộ + Revoke TGT |
| **7** | [Data Exfiltration & Insider Threat](#playbook-7-data-exfiltration--insider-threat) | P1 – P2 | Block đích truyền tải (Cloud/IP) + Thu hồi quyền truy cập & bảo toàn bằng chứng |

---

## Playbook 1: Phishing & Malicious Email

* **MITRE ATT&CK:** `T1566.001` (Spearphishing Attachment), `T1566.002` (Spearphishing Link), `T1566.003` (Via Service)
* **Trigger:** Người dùng báo cáo email nghi vấn, Email Gateway (SEG) gắn cờ, hoặc Proxy/EDR phát hiện truy cập link giả mạo.

### 1. Identification & Triage
* **Phân tích Header:** Kiểm tra `Return-Path`, `Reply-To`, chuỗi `Received` (IP gửi gốc) và kết quả xác thực **`SPF` / `DKIM` / `DMARC`**.
* **Phân tích URL:** Giải mã link rút gọn/redirect, kiểm tra trên **URLScan.io**, **VirusTotal**, và tuổi tên miền (Whois < 30 ngày là dấu hiệu rủi ro cao).
* **Phân tích File đính kèm:** Lấy `SHA256`, chú ý các định dạng hay bị lạm dụng (`.html`, `.iso`, `.lnk`, `.zip`, `.docm`, `.xlsm`, `.one`), chạy kiểm tra trong Sandbox (**ANY.RUN / Tria.ge**).

### 2. Scoping (Mở rộng phạm vi)
* Truy vấn Email Gateway tìm **toàn bộ người dùng khác** nhận cùng `Sender`, `Subject`, `Message-ID` hoặc `Attachment Hash`.
* Kiểm tra **Proxy / DNS / Firewall Logs:** Ai đã click URL? Có request `POST` (dấu hiệu đã gửi mật khẩu) không?
* Kiểm tra **EDR / Sysmon:** Ai đã mở file đính kèm? Có tiến trình bất thường (`winword.exe` -> `powershell.exe` / `cmd.exe` / `mshta.exe`) sinh ra không?

### 3. Containment
* **Email:** Xóa cứng (Purge) email độc hại khỏi hộp thư của toàn bộ người nhận; chặn `Sender`, `Sending IP`, `Domain` trên Email Gateway.
* **Network:** Chặn URL/Domain phishing trên Web Proxy và DNS Sinkhole.
* **Identity (nếu đã nhập mật khẩu):** Đổi mật khẩu ngay, **Revoke toàn bộ phiên đăng nhập (Sessions/Tokens)** và rà soát thiết bị MFA.
* **Endpoint (nếu đã chạy file độc hại):** Isolate máy trên EDR và chuyển sang **Playbook 3**.

### 4. Eradication & Recovery
* Kiểm tra các **Inbox Rules / Forwarding Rules** ẩn mà attacker có thể đã tạo trong hòm thư nạn nhân.
* Phát cảnh báo nội bộ ngắn gọn nếu chiến dịch phishing nhắm vào nhiều nhân sự.

---

## Playbook 2: Brute-force & Account Compromise

* **MITRE ATT&CK:** `T1110.001` (Password Guessing), `T1110.003` (Password Spraying), `T1078` (Valid Accounts)
* **Trigger:** Nhiều sự kiện đăng nhập thất bại (Windows `4625`, Kerberos `4771`, Linux `Failed password`, VPN/M365), khóa tài khoản (`4740`), hoặc đăng nhập từ vị trí bất thường (Impossible Travel).

### 1. Identification & Triage
* Phân biệt **Brute-force** (1 user bị thử nhiều mật khẩu) với **Password Spraying** (nhiều user bị thử 1–2 mật khẩu phổ biến để né khóa tài khoản).
* Kiểm tra IP nguồn qua **AbuseIPDB / GreyNoise** (IP văn phòng/VPN, ISP nội địa, hay Tor/VPS nước ngoài?).
* **Xác minh điểm mấu chốt:** Có sự kiện **đăng nhập thành công (`4624` / `Accepted password` / VPN Success)** nối tiếp chuỗi thất bại không?

### 2. Scoping
* Nếu đã đăng nhập thành công, kiểm tra toàn bộ hành vi của tài khoản từ thời điểm đó đến hiện tại:
  * Có tạo tài khoản mới (`4720`) hoặc thêm vào nhóm Admin (`4728`, `4732`) không?
  * Có đăng ký thêm phương thức MFA lạ, tạo App Password hoặc OAuth App mới không?
  * Có truy cập VPN, RDP (`Logon Type 10`), SMB (`Logon Type 3`), hoặc tải dữ liệu hàng loạt không?

### 3. Containment
* **Chưa lọt:** Chặn IP nguồn trên Firewall/WAF/VPN.
* **Đã xâm nhập thành công:**
  1. **Disable tài khoản** hoặc đặt lại mật khẩu mạnh ngay lập tức.
  2. **Revoke toàn bộ phiên đang hoạt động** (Active Sessions / Kerberos TGT / VPN).
  3. Xóa thiết bị MFA lạ hoặc khóa SSH (`~/.ssh/authorized_keys`) do attacker cài thêm.

### 4. Eradication & Recovery
* Kiểm tra mật khẩu bị lộ có bị dùng lại trên các hệ thống khác không.
* Đề xuất bật **MFA**, siết chính sách **Account Lockout** và đưa các cổng quản trị (SSH/RDP) về sau VPN/Jumpbox.

---

## Playbook 3: Malware Infection & C2 Beaconing

* **MITRE ATT&CK:** `T1204` (User Execution), `T1059` (Command & Scripting), `T1071` (Application Layer Protocol)
* **Trigger:** Cảnh báo AV/EDR, Sysmon ghi nhận tiến trình bất thường, Firewall/Proxy/IDS báo kết nối C2 hoặc DNS Beaconing.

### 1. Identification & Triage
* Xác định **Tiến trình gốc** gây cảnh báo (`PID`, `Image Path`, `CommandLine`, `ParentImage`, `User`, `SHA256`).
* Kiểm tra kết nối mạng (Sysmon ID 3, 22 / Firewall): Máy đang gọi ra IP/Domain nào? Có chu kỳ Beaconing không?
* Thực hiện [Malware Triage Basics](../05-hunting-cti/malware-triage.md) nhanh trên mẫu file hoặc hash.

### 2. Scoping
* **Tìm Patient Zero:** Kiểm tra `Zone.Identifier`, Browser Downloads, Email hoặc SMB share xem file vào máy từ đâu.
* **Quét ngang (Horizontal Scoping):** Tìm `SHA256`, `C2 IP/Domain`, `Mutex` và tên file trên SIEM/EDR khắp hệ thống xem có máy nào khác bị nhiễm không.
* **Kiểm tra Persistence:** Rà soát Registry `Run` keys, Scheduled Tasks (`4698`), Services (`7045`), Startup folder, WMI Subscriptions (hoặc Cron/Systemd trên Linux).

### 3. Containment
* **Network Isolate** máy bị nhiễm trên EDR (giữ kênh quản trị EDR để thu thập bằng chứng, cắt toàn bộ lưu lượng khác).
* Chặn `C2 IP/Domain` trên Firewall/Proxy/DNS và chặn `SHA256` trên toàn hệ thống EDR.
* **Thu thập bằng chứng trước khi dọn dẹp:** Dump RAM (nếu nghi ngờ fileless/injection) và chạy KAPE/UAC triage.

### 4. Eradication & Recovery
* Xóa mã độc và toàn bộ Persistence (hoặc **Re-image / cài lại máy** nếu là RAT/Infostealer/Rootkit xâm nhập sâu).
* Đổi mật khẩu của **tất cả các tài khoản** từng đăng nhập trên máy bị nhiễm (đặc biệt quan trọng với dòng **Infostealer** vì chúng thường đánh cắp cookie và mật khẩu trình duyệt).

---

## Playbook 4: Ransomware Outbreak (Khẩn cấp P1)

* **MITRE ATT&CK:** `T1486` (Data Encrypted for Impact), `T1490` (Inhibit System Recovery)
* **Trigger:** Mã hóa file hàng loạt, xuất hiện ransom note (`README.txt`), lệnh xóa Shadow Copies (`vssadmin delete shadows`, `wbadmin`, `bcdedit`), hoặc nhiều máy cùng lúc báo lỗi dịch vụ.

### 1. Identification & Immediate Triage (5–15 phút đầu)
* Xác nhận nhanh dấu hiệu tiền Ransomware / đang mã hóa:
  * Lệnh: `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit /set {default} recoveryenabled No`.
  * Đổi đuôi file hàng loạt trên ổ đĩa nội bộ hoặc File Share (SMB).
* Xác định tên dòng Ransomware (từ nội dung ransom note / đuôi file) để biết đặc tính lây lan và nguy cơ **Double Extortion** (đánh cắp dữ liệu trước khi mã hóa).

### 2. Emergency Containment (Ưu tiên số 1)
* **Cô lập máy nhiễm ngay lập tức:** Dùng EDR Isolate hoặc ngắt cáp mạng/tắt port Switch. *(Tránh tắt nguồn nóng nếu chưa cần thiết để giữ RAM, nhưng nếu tốc độ mã hóa quá nhanh trên File Server thì ưu tiên cắt mạng ngay).*
* **Bảo vệ Backup & Crown Jewels:** Cô lập ngay hệ thống **Backup (Veeam/NAS/Tape)** và **Domain Controller** nếu có dấu hiệu lây lan qua AD/SMB.
* **Khóa tài khoản bị lạm dụng:** Disable ngay tài khoản Admin/Service đang được attacker dùng để đẩy mã độc (qua GPO, PsExec, WMI).
* **Chặn Lateral Movement tạm thời:** Cân nhắc chặn cổng SMB (`445`), RDP (`3389`), WinRM (`5985/5986`) giữa các VLAN.

### 3. Scoping & Forensics
* Truy tìm **Initial Access** (thường qua VPN/RDP lộ ra Internet không có MFA, lỗ hổng Edge device, hoặc Phishing).
* Xác định **Dwell Time** (thời gian nằm vùng) và kiểm tra log Firewall/Proxy xem có dấu hiệu **Data Exfiltration** (`rclone`, Mega, FTP) trước khi mã hóa không.

### 4. Eradication & Recovery
* Không vội khôi phục khi chưa vá lỗ hổng gốc và chưa dọn sạch Persistence/Backdoor.
* **Rebuild sạch** máy bị mã hóa từ ảnh cài đặt chuẩn; khôi phục dữ liệu từ bản **Backup sạch (Immutable/Offline)**.
* Nếu Active Directory bị xâm nhập toàn diện: Thực hiện **Reset mật khẩu `krbtgt` 2 lần** (cách nhau tối thiểu 10 giờ) và đổi mật khẩu toàn bộ tài khoản đặc quyền.

---

## Playbook 5: Web Attack & Web Shell

* **MITRE ATT&CK:** `T1190` (Exploit Public-Facing Application), `T1505.003` (Web Shell)
* **Trigger:** Cảnh báo WAF/IDS (SQLi, RCE, Path Traversal, Deserialization), Web Server sinh tiến trình shell (`w3wp.exe`/`nginx`/`apache2` -> `cmd.exe`/`sh`/`whoami`), hoặc file lạ xuất hiện trong thư mục webroot.

### 1. Identification & Triage
* Kiểm tra **WAF & Web Access Logs** (`access.log`, `error.log`):
  * Phân biệt giữa **Quét tự động** bị chặn (`403`/`404`) và **Khai thác thành công** (`200`/`500` kèm payload bất thường, request `POST` vào file lạ).
* Kiểm tra **Process Tree trên Web Server:**
  * Tiến trình web (`w3wp.exe`, `httpd`, `nginx`, `php-fpm`, `java`, `tomcat`) có sinh tiến trình hệ điều hành (`cmd`, `powershell`, `bash`, `sh`, `curl`, `wget`, `python`) không? -> **Dấu hiệu mạnh của RCE / Web Shell.**

### 2. Scoping
* Quét thư mục Webroot tìm file mới tạo/sửa gần đây (`find /var/www -mtime -7`) hoặc quét bằng **YARA rule Web Shell**.
* Kiểm tra xem attacker đã **đọc file cấu hình chứa mật khẩu Database/API Key** (`.env`, `web.config`, `wp-config.php`) hoặc đã kết nối từ Web Server vào mạng nội bộ (Pivoting) chưa.

### 3. Containment
* Chặn IP tấn công trên WAF / Firewall biên.
* Nếu xác nhận có **Web Shell hoặc RCE:** Đưa Web Server ra khỏi Load Balancer / chuyển sang chế độ bảo trì, hoặc chặn kết nối chiều đi (Egress) từ Web Server ra Internet và vào mạng nội bộ.

### 4. Eradication & Recovery
* Xóa bỏ Web Shell, backdoor, tài khoản ẩn và **vá triệt để lỗ hổng ứng dụng/framework** trước khi mở lại dịch vụ.
* **Xoay vòng toàn bộ Secrets (Rotate Credentials):** Đổi mật khẩu Database, API Keys, JWT Secret và mật khẩu quản trị ứng dụng.

---

## Playbook 6: Lateral Movement & Credential Dumping

* **MITRE ATT&CK:** `T1003` (OS Credential Dumping), `T1021` (Remote Services: RDP, SMB, WinRM), `T1550` (Pass-the-Hash/Ticket)
* **Trigger:** Sysmon Event ID 10 truy cập `lsass.exe`, trích xuất `SAM`/`NTDS.dit`, Kerberoasting (`4769` RC4), PsExec/WMI/WinRM bất thường, hoặc 1 máy trạm đăng nhập `4624` Type 3/10 sang hàng loạt máy khác.

### 1. Identification & Triage
* Xác định **Máy nguồn (Source Host)** phát động di chuyển ngang và **Tài khoản bị lạm dụng**.
* Xác định công cụ/kỹ thuật được dùng:
  * **Credential Dumping:** ProcDump, Mimikatz, `comsvcs.dll` MiniDump, `ntdsutil`, `reg save hklm\sam`.
  * **Lateral Movement:** PsExec (Service `PSEXESVC` — Event `7045`), WMI (`wmiprvse.exe` sinh ra `cmd`/`powershell`), WinRM (`wsmprovhost.exe`), RDP (`1149` / `4624` Type 10).

### 2. Scoping
* Lập danh sách **toàn bộ máy đích (Target Hosts)** mà máy nguồn hoặc tài khoản bị lộ đã kết nối/đăng nhập thành công.
* Kiểm tra xem attacker đã chạm tới **Domain Controller** hoặc tài khoản **Domain Admin / Tier 0** chưa.

### 3. Containment
* **Isolate máy nguồn** và các máy đích đã bị thực thi lệnh độc hại.
* **Khóa/Reset mật khẩu ngay lập tức** tài khoản bị lạm dụng (và mọi tài khoản từng lưu phiên đăng nhập trên máy bị dump LSASS).
* Thu hồi toàn bộ Kerberos Tickets đang có hiệu lực.

### 4. Eradication & Recovery
* Xóa các Service/Scheduled Task/File mà attacker đã thả trên các máy đích.
* Tăng cường phòng thủ (Hardening): Bật **Credential Guard**, **LSA Protection (`RunAsPPL`)**, hạn chế NTLM, và áp dụng mô hình phân tầng quản trị (Tiering) — không dùng Domain Admin đăng nhập máy trạm thường.

---

## Playbook 7: Data Exfiltration & Insider Threat

* **MITRE ATT&CK:** `T1560` (Archive Collected Data), `T1041` (Exfiltration Over C2), `T1567` (Exfiltration Over Web Service)
* **Trigger:** DLP cảnh báo tải dữ liệu nhạy cảm, Firewall/NetFlow báo `bytes_out` tăng đột biến bất thường, nén file hàng loạt (`7z`, `rar`, `zip`) ở thư mục tạm, hoặc cắm USB trái phép.

### 1. Identification & Triage
* Xác định **Ai (User)**, **Máy nào (Host)**, **Dữ liệu gì** đang bị truy cập/nén và **Đẩy đi đâu** (Cloud cá nhân như Google Drive/Mega/Dropbox, FTP/SSH ngoài, Email cá nhân, hay USB?).
* Phân biệt giữa **Tài khoản bị chiếm đoạt (External Attacker)** và **Nhân sự nội bộ (Insider Threat)**. *(Lưu ý: Nếu nghi ngờ Insider Threat, giữ bí mật điều tra và phối hợp với HR/Pháp chế — không liên hệ trực tiếp hỏi user khi chưa có chỉ đạo).*

### 2. Scoping
* Kiểm tra lịch sử hoạt động trong **7–30 ngày gần nhất**:
  * **Endpoint:** LNK files, Shellbags, Browser Uploads, lệnh `rclone`/`7z`/`robocopy`, SRUM (`SRUDB.dat` xem tổng byte gửi theo ứng dụng) và lịch sử thiết bị USB (`USBSTOR`).
  * **Cloud / M365 / File Server:** Log tải xuống hàng loạt (Mass Download) trên SharePoint/OneDrive/Google Drive hoặc SMB (`5140`/`5145`).

### 3. Containment
* Chặn điểm đích (IP, Domain, Cloud Storage cá nhân) trên Firewall/Proxy.
* Nếu là **External Attacker:** Isolate máy và khóa tài khoản ngay.
* Nếu là **Insider Threat:** Thu hồi quyền truy cập kho dữ liệu nhạy cảm theo phê duyệt của Quản lý/HR/Pháp chế và bảo toàn nguyên trạng bằng chứng (ảnh đĩa, log) phục vụ pháp lý.

### 4. Eradication & Recovery
* Đánh giá phân loại dữ liệu đã rò rỉ (PII, thông tin khách hàng, mã nguồn, tài chính) để thực hiện nghĩa vụ thông báo theo quy định pháp luật nếu cần.
* Rà soát lại chính sách **DLP**, nguyên tắc đặc quyền tối thiểu (**Least Privilege**) và chính sách quản lý cổng USB.

---

## Liên kết chéo trong GitBook
* Xem quy trình tổng thể 6 pha PICERL và mẫu Báo cáo IR tại: [IR Lifecycle](ir-lifecycle.md)
* Xem quy trình phân loại cảnh báo ban đầu tại: [Alert Triage Methodology](../02-soc-detection/alert-triage.md)
* Xem các truy vấn SIEM hỗ trợ Scoping nhanh tại: [SIEM Query Cheatsheet](../02-soc-detection/siem-queries.md)
* Xem hướng dẫn điều tra chuyên sâu sau khi cô lập tại: [Windows Disk & Artifact Forensics](../04-dfir/windows-artifacts.md)
