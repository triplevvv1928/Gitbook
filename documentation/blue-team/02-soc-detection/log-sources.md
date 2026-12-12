---
description: Bảng tra cứu nhanh các nguồn log trọng yếu và Windows/Sysmon/Linux Event IDs dành cho SOC Analyst, Detection Engineer và DFIR.
---

# Log Sources & Event IDs

Bảng tra cứu tập trung các nguồn log (Telemetry) và mã sự kiện (Event ID) quan trọng nhất trong giám sát an ninh mạng (SOC) và điều tra sự cố (IR/DFIR).

***

## 1. Windows Security Event IDs

Đường dẫn mặc định: `C:\Windows\System32\winevt\Logs\Security.evtx`

### 1.1. Xác thực & Đăng nhập (Authentication & Logon)

|       Event ID      | Mô tả sự kiện                                                  | Trọng tâm giám sát & Dấu hiệu bất thường                                                                                             |
| :-----------------: | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
|      **`4624`**     | An account was successfully logged on                          | Chú ý **Logon Type** (`3` = Network/Lateral Movement, `9` = NewCredentials, `10` = RDP) và IP nguồn.                                 |
|      **`4625`**     | An account failed to log on                                    | Phát hiện **Brute-force / Password Spraying (`T1110`)**. Kiểm tra mã `SubStatus` (VD: `0xC000006A` sai pass, `0xC0000064` sai user). |
| **`4634` / `4647`** | Account logoff / User initiated logoff                         | Dùng kết hợp với `4624` (qua `Logon ID`) để xác định thời lượng phiên làm việc.                                                      |
|      **`4648`**     | A logon was attempted using explicit credentials               | Chạy `runas` hoặc RDP từ máy này sang máy khác bằng tài khoản khác. Hay gặp trong Lateral Movement.                                  |
|      **`4672`**     | Special privileges assigned to new logon                       | Tài khoản có đặc quyền cao (Admin/SYSTEM) vừa đăng nhập.                                                                             |
|      **`4768`**     | A Kerberos authentication ticket (TGT) was requested           | Xác thực Kerberos trên DC. Chú ý mã lỗi hoặc kiểu mã hóa yếu (`0x17` = RC4) trong **AS-REP Roasting**.                               |
|      **`4769`**     | A Kerberos service ticket (TGS) was requested                  | Phát hiện **Kerberoasting (`T1558.003`)**: nhiều request TGS mã hóa RC4 (`0x17`) từ một máy trạm trong thời gian ngắn.               |
|      **`4771`**     | Kerberos pre-authentication failed                             | Dấu hiệu Brute-force / Password Spraying qua Kerberos trên Domain Controller.                                                        |
|      **`4776`**     | The domain controller attempted to validate credentials (NTLM) | Theo dõi xác thực NTLM, hỗ trợ phát hiện Pass-the-Hash hoặc Brute-force.                                                             |

### 1.2. Quản trị Tài khoản & Nhóm quyền (Account & Group Management)

|           Event ID           | Mô tả sự kiện                                                               | Trọng tâm giám sát & Dấu hiệu bất thường                                                            |
| :--------------------------: | --------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
|          **`4720`**          | A user account was created                                                  | Phát hiện tạo tài khoản backdoor (`T1136`).                                                         |
|      **`4722` / `4725`**     | User account enabled / disabled                                             | Kích hoạt lại tài khoản cũ không sử dụng.                                                           |
|          **`4724`**          | An attempt was made to reset an account's password                          | Thay đổi mật khẩu trái phép.                                                                        |
| **`4728` / `4732` / `4756`** | A member was added to a security-enabled group (Global / Local / Universal) | Phát hiện thêm user vào nhóm đặc quyền (`Administrators`, `Domain Admins`, `Remote Desktop Users`). |
|          **`4740`**          | A user account was locked out                                               | Dấu hiệu bị Brute-force hoặc ứng dụng cấu hình sai mật khẩu cũ.                                     |

### 1.3. Thực thi, Persistence & Xóa dấu vết (Execution, Persistence & Evasion)

|       Event ID      | Mô tả sự kiện                                 | Trọng tâm giám sát & Dấu hiệu bất thường                                                |
| :-----------------: | --------------------------------------------- | --------------------------------------------------------------------------------------- |
|      **`4688`**     | A new process has been created                | Cần bật GPO _Include command line in process creation events_ để xem tham số dòng lệnh. |
|      **`4697`**     | A service was installed in the system         | Phát hiện cài đặt service độc hại (PsExec, malware persistence — `T1543.003`).          |
| **`4698` / `4702`** | A scheduled task was created / updated        | Phát hiện tạo/sửa Scheduled Task duy trì quyền truy cập (`T1053.005`).                  |
| **`5140` / `5145`** | A network share object was accessed / checked | Theo dõi truy cập `ADMIN$`, `C$`, `IPC$` trong Lateral Movement và thu thập dữ liệu.    |
|      **`1102`**     | The audit log was cleared                     | **Cảnh báo mức độ cao:** Xóa Security Event Log để che giấu dấu vết (`T1070.001`).      |

***

## 2. Sysmon Event IDs (System Monitor)

Đường dẫn: `Microsoft-Windows-Sysmon/Operational.evtx`. Sysmon cung cấp telemetry chi tiết hơn rất nhiều so với Windows Event Log mặc định (kèm Hash, Parent Process, CommandLine).

|        Event ID        | Tên sự kiện                                          | Ứng dụng phát hiện (Detection Use Cases)                                                                                                  |
| :--------------------: | ---------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
|         **`1`**        | **Process Creation**                                 | Quan trọng nhất. Ghi đầy đủ `Image`, `CommandLine`, `ParentImage`, `Hashes`. Săn LOLBins, PowerShell độc hại, quan hệ cha-con bất thường. |
|         **`3`**        | **Network Connection**                               | Ánh xạ trực tiếp **Tiến trình -> IP/Port đích**. Săn kết nối C2, Reverse Shell từ `powershell.exe`, `cmd.exe`, `rundll32.exe`.            |
|         **`7`**        | **Image Loaded (DLL)**                               | Phát hiện **DLL Hijacking / Sideloading (`T1574.001`)** hoặc nạp DLL không có chữ ký số từ thư mục lạ.                                    |
|         **`8`**        | **CreateRemoteThread**                               | Phát hiện **Process Injection (`T1055`)** khi tiến trình này tạo luồng thực thi bên trong tiến trình khác.                                |
|        **`10`**        | **ProcessAccess**                                    | Phát hiện đọc bộ nhớ tiến trình nhạy cảm, đặc biệt là **`TargetImage` kết thúc bằng `lsass.exe`** (`T1003.001` — Mimikatz, ProcDump).     |
|        **`11`**        | **FileCreate**                                       | Phát hiện thả mã độc (Dropper), tạo file vào thư mục `Startup`, `Temp`, hoặc tạo file ransom note.                                        |
| **`12` / `13` / `14`** | **RegistryEvent** (Create/Delete, Value Set, Rename) | Phát hiện ghi Persistence vào Registry `Run` Keys, thay đổi dịch vụ hoặc vô hiệu hóa công cụ bảo mật.                                     |
|        **`15`**        | **FileCreateStreamHash**                             | Phát hiện Alternate Data Streams (ADS) và Mark-of-the-Web (`Zone.Identifier`) — biết file được tải từ Internet.                           |
| **`19` / `20` / `21`** | **WmiEvent** (Filter, Consumer, Binding)             | Phát hiện **WMI Event Subscription** (Fileless Persistence — `T1546.003`).                                                                |
|        **`22`**        | **DNSEvent (DNS Query)**                             | Ánh xạ **Tiến trình -> Tên miền truy vấn**. Cực kỳ hữu ích để săn C2 domain và DGA.                                                       |
|     **`23` / `26`**    | **FileDelete** (Archived / Detected)                 | Phát hiện hành vi tự xóa payload sau khi chạy (Defense Evasion).                                                                          |
|        **`25`**        | **ProcessTampering**                                 | Phát hiện kỹ thuật **Process Hollowing** hoặc **Process Herpaderping**.                                                                   |

***

## 3. Các Windows Event Logs quan trọng khác

| Log Channel                                  |          Event ID         | Ý nghĩa & Bối cảnh điều tra                                                                                           |
| -------------------------------------------- | :-----------------------: | --------------------------------------------------------------------------------------------------------------------- |
| **System** (`System.evtx`)                   |         **`7045`**        | Một Windows Service mới được cài đặt (tương tự `4697` nhưng bật sẵn mặc định).                                        |
| **System** (`System.evtx`)                   |         **`104`**         | Event Log hệ thống (System/Application...) bị xóa (`T1070.001`).                                                      |
| **PowerShell Operational**                   |         **`4104`**        | **Script Block Logging:** Ghi lại toàn bộ nội dung script PowerShell thực thi (kể cả sau khi đã giải mã obfuscation). |
| **PowerShell Operational**                   |         **`4103`**        | Module Logging: Ghi chi tiết các lệnh pipeline thực thi.                                                              |
| **Windows Defender**                         |    **`1116` / `1117`**    | Phát hiện mã độc (`1116`) và hành động xử lý/cách ly (`1117`).                                                        |
| **Windows Defender**                         |    **`5001` / `5007`**    | Real-time Protection bị tắt (`5001`) hoặc cấu hình Defender bị thay đổi/thêm Exclusion (`5007`).                      |
| **TerminalServices-RemoteConnectionManager** |         **`1149`**        | Xác thực mạng thành công qua RDP (ghi lại IP nguồn ngay cả trước khi đăng nhập hoàn tất).                             |
| **TaskScheduler Operational**                | **`106` / `200` / `201`** | Scheduled Task được đăng ký (`106`), bắt đầu chạy (`200`) và hoàn tất (`201`).                                        |

***

## 4. Linux Log Sources (Tra cứu nhanh)

| Nguồn Log             | Đường dẫn (Debian/Ubuntu)   | Đường dẫn (RHEL/CentOS)     | Mục đích giám sát chính                                                                                      |
| --------------------- | --------------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------ |
| **Auth / SSH / Sudo** | `/var/log/auth.log`         | `/var/log/secure`           | Brute-force SSH, đăng nhập thành công, leo thang `sudo`/`su`, tạo user mới.                                  |
| **System / Daemon**   | `/var/log/syslog`           | `/var/log/messages`         | Hoạt động của `cron`, `systemd`, dịch vụ khởi động/dừng bất thường.                                          |
| **Linux Auditd**      | `/var/log/audit/audit.log`  | `/var/log/audit/audit.log`  | Ghi nhận lệnh thực thi (`type=EXECVE`), thay đổi file nhạy cảm (`/etc/passwd`, `/etc/sudoers`), gọi syscall. |
| **Web Server**        | `/var/log/nginx/access.log` | `/var/log/httpd/access_log` | Phát hiện SQLi, LFI/RFI, RCE, Web Shell, quét lỗ hổng (Nikto, Gobuster).                                     |

***

## 5. Network, Perimeter & Cloud Telemetry

Trong vận hành SOC thực tế, log Endpoint luôn cần đối chiếu chéo (correlate) với log mạng và biên:

* **Firewall Logs:** `src_ip`, `dst_ip`, `dst_port`, `action` (Allow/Deny), `bytes_in/out`. Dùng để phát hiện Port Scan, kết nối ra C2 bị chặn/cho phép và Exfiltration.
* **Web Proxy / Secure Web Gateway:** URL đầy đủ, HTTP Method, `User-Agent`, HTTP Status Code, danh mục web. Dùng để săn Phishing click, tải payload và HTTP C2.
* **DNS Logs:** Domain truy vấn, loại bản ghi (`A`, `AAAA`, `TXT`, `CNAME`), mã phản hồi (`NXDOMAIN` nhiều bất thường là dấu hiệu DGA).
* **Email Gateway (SEG):** `Sender`, `Recipient`, `Subject`, `SPF/DKIM/DMARC`, tên và hash file đính kèm, URL trong email.
* **EDR Telemetry:** Cung cấp góc nhìn hợp nhất về Process Tree, File, Registry, Network và hỗ trợ cô lập máy (Host Isolation) tức thì.

***

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu chính thống

* **Windows Event IDs:** [Ultimate Windows Security – Windows Security Log Events](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/) — Từ điển tra cứu chi tiết từng Windows Event ID.
* **Sysmon Official Docs:** [Microsoft Learn – Sysmon (Sysinternals)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) & cấu hình cộng đồng chuẩn [SwiftOnSecurity / Olaf Hartong Sysmon Modular](https://github.com/olafhartong/sysmon-modular).
* **Microsoft Auditing Guide:** [Microsoft Learn – Advanced Security Audit Policy Settings](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/advanced-security-audit-policy-settings).

### 2. Liên kết chéo trong GitBook

* Xem ý nghĩa các tiến trình và Logon Types tại: [Windows Internals & Auth](../01-fundamentals/windows-internals.md)
* Xem cách viết truy vấn SIEM lọc các Event ID này tại: [SIEM Query Cheatsheet](siem-queries.md)
* Xem cách viết rule phát hiện chuẩn hóa tại: [Detection Rules (Sigma / YARA)](detection-rules.md)

## Window Log source

