---
description: Tài liệu nền tảng về kiến trúc, tiến trình hệ thống chuẩn, cơ chế xác thực và persistence của Windows dành cho Blue Team (SOC, IR, DFIR).
---

# Windows Internals & Authentication

Tài liệu nền tảng về kiến trúc, tiến trình chuẩn và cơ chế xác thực của Windows dưới góc nhìn Blue Team. Mục tiêu chính là nắm rõ **trạng thái bình thường (Baseline)** của hệ thống để nhanh chóng nhận diện dấu hiệu bất thường khi điều tra sự cố.

---

## 1. Core System Processes (Tiến trình hệ thống chuẩn)

Hiểu rõ cây tiến trình mặc định giúp phát hiện nhanh các kỹ thuật **Process Masquerading** (`T1036`), **Process Injection** (`T1055`) hoặc thực thi mã độc từ đường dẫn lạ.

### Bảng tra cứu tiến trình cốt lõi

| Tiến trình | Đường dẫn chuẩn | Parent Process chuẩn | User chạy mặc định | Số lượng & Dấu hiệu bất thường cần chú ý |
| :--- | :--- | :--- | :--- | :--- |
| **`System`** | N/A (PID thường là `4`) | None | `NT AUTHORITY\SYSTEM` | Chỉ có 1 instance. Không có đường dẫn file trên ổ đĩa. |
| **`smss.exe`** | `C:\Windows\System32\smss.exe` | `System` | `SYSTEM` | Session Manager. Thường có 1 master process (tạo ra `csrss.exe` và `wininit.exe` cho Session 0, `winlogon.exe` cho Session 1). |
| **`csrss.exe`** | `C:\Windows\System32\csrss.exe` | `smss.exe` *(đã thoát)* | `SYSTEM` | Thường có từ 2 instance trở lên (1 cho Session 0, 1 cho mỗi user session). Chú ý tên giả mạo như `csrs.exe`, `cssrs.exe`. |
| **`wininit.exe`** | `C:\Windows\System32\wininit.exe` | `smss.exe` *(đã thoát)* | `SYSTEM` | Chỉ có 1 instance (Session 0). Sinh ra `services.exe`, `lsass.exe` và `lsm.exe`. |
| **`services.exe`** | `C:\Windows\System32\services.exe` | `wininit.exe` | `SYSTEM` | Service Control Manager (SCM). Chỉ có 1 instance. Là parent chuẩn của `svchost.exe`, `dllhost.exe`, `taskhostw.exe`. |
| **`svchost.exe`** | `C:\Windows\System32\svchost.exe` | `services.exe` | `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE` | Nhiều instance. Thường chạy kèm tham số `-k <ServiceGroup>`. Đáng ngờ nếu không có `-k` hoặc chạy ngoài `System32`. |
| **`lsass.exe`** | `C:\Windows\System32\lsass.exe` | `wininit.exe` | `SYSTEM` | Chỉ có 1 instance. Quản lý xác thực và lưu credential trong RAM. Đáng ngờ nếu tiến trình lạ mở handle truy cập vào `lsass.exe` (Sysmon Event ID 10 — `T1003.001`). |
| **`winlogon.exe`** | `C:\Windows\System32\winlogon.exe` | `smss.exe` *(đã thoát)* | `SYSTEM` | Quản lý đăng nhập/đăng xuất của user (`Ctrl+Alt+Del`). Sinh ra `userinit.exe`. |
| **`explorer.exe`** | `C:\Windows\explorer.exe` | `userinit.exe` *(đã thoát)* | User đang đăng nhập | Thường có 1 bản cho mỗi user session. Đáng ngờ nếu tạo kết nối mạng bất thường hoặc sinh ra `cmd.exe`/`powershell.exe` liên tục. |

> **Mẹo kiểm tra nhanh (Quick Triage):**
> 1. **Image Path:** Tiến trình hệ thống chạy từ `C:\Users\`, `C:\Temp\`, `C:\ProgramData\` thường là dấu hiệu bất thường.
> 2. **Parent-Child Relationship:** Ví dụ `winword.exe` -> `powershell.exe`, hoặc `svchost.exe` không có cha là `services.exe`.
> 3. **Digital Signature:** Tiến trình hệ thống chuẩn phải có chữ ký số hợp lệ của Microsoft.

---

## 2. Windows Authentication & Active Directory

### 2.1. Local Authentication vs. Domain Authentication

* **Local Authentication:** Thông tin tài khoản nội bộ được lưu dạng hash (NTLM) trong Registry Hive `SAM` (`C:\Windows\System32\config\SAM`), mã hóa bằng khóa trong `SYSTEM`. Quá trình xác thực do `lsass.exe` xử lý trực tiếp trên máy.
* **Domain Authentication (Active Directory):** Xác thực tập trung qua **Domain Controller (DC)** sử dụng 2 giao thức chính:

| Tiêu chí | NTLM (NT LAN Manager) | Kerberos (Mặc định trong AD) |
| :--- | :--- | :--- |
| **Cơ chế** | Challenge-Response 3 bước. | Dùng Ticket (TGT, TGS) có thời hạn, xác thực 2 chiều. |
| **Cổng mạng** | Thường đi kèm SMB (`445`), HTTP/HTTPS, WinRM. | TCP/UDP **`88`** (KDC). |
| **Khi nào dùng** | Truy cập bằng **IP trực tiếp**, máy ngoài domain, hoặc ứng dụng cũ. | Truy cập bằng **Hostname/FQDN** trong môi trường Domain. |
| **Kỹ thuật tấn công phổ biến** | Pass-the-Hash (`T1550.002`), NTLM Relay (`T1557.001`), Password Spraying (`T1110.003`). | Kerberoasting (`T1558.003`), AS-REP Roasting (`T1558.004`), Pass-the-Ticket (`T1550.003`), Golden/Silver Ticket (`T1558.001`/`.002`). |

### 2.2. Bảng tra cứu Windows Logon Types

Dùng để phân tích **Event ID 4624** (Logon Success) và **4625** (Logon Failure):

| Logon Type | Tên gọi | Ý nghĩa & Bối cảnh điều tra |
| :---: | :--- | :--- |
| **2** | Interactive | Đăng nhập trực tiếp tại bàn phím/màn hình máy tính (Console). |
| **3** | Network | Truy cập tài nguyên qua mạng (SMB, File Share, PsExec, WMI, WinRM). **Rất hay gặp trong Lateral Movement.** |
| **4** | Batch | Chạy bởi Scheduled Task. |
| **5** | Service | Chạy bởi Windows Service. |
| **7** | Unlock | Mở khóa màn hình từ trạng thái Lock/Screensaver. |
| **8** | NetworkCleartext | Đăng nhập mạng gửi mật khẩu dạng rõ (ví dụ: IIS Basic Auth). |
| **9** | NewCredentials | Chạy lệnh `runas /netonly`. **Dấu hiệu phổ biến khi attacker dùng tool (như Rubeus, Mimikatz) với credential đánh cắp.** |
| **10** | RemoteInteractive | Đăng nhập từ xa qua **RDP** (Remote Desktop Protocol). |
| **11** | CachedInteractive | Đăng nhập bằng thông tin lưu đệm (Cached Credentials) khi máy không kết nối được với Domain Controller. |

### 2.3. SID, Access Tokens & Privileges

* **SID (Security Identifier):** Mã định danh duy nhất cho user, group hoặc máy tính.
  * `S-1-5-18`: `LOCAL SYSTEM`
  * `S-1-5-19`: `LOCAL SERVICE`
  * `S-1-5-20`: `NETWORK SERVICE`
  * Đuôi `-500`: Tài khoản Built-in `Administrator` (dù đổi tên vẫn giữ đuôi `-500`).
  * Đuôi `-501`: Tài khoản `Guest`.
* **Integrity Levels (UAC):** Chia làm 4 mức chính: `Low` (trình duyệt sandbox), `Medium` (user thường), `High` (Admin đã qua UAC), `System`.
* **Các quyền (Privileges) nguy hiểm dễ bị leo thang đặc quyền (`T1134`):**
  * `SeDebugPrivilege`: Cho phép đọc/ghi bộ nhớ tiến trình khác (dump `lsass.exe`).
  * `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege`: Cho phép giả mạo token (thường bị khai thác bởi nhóm tool Potato trên tài khoản Service/IIS).
  * `SeBackupPrivilege` / `SeRestorePrivilege`: Đọc/ghi mọi file bất kể phân quyền ACL (trích xuất `SAM`, `SYSTEM`, `NTDS.dit`).

---

## 3. Windows Architecture & Memory Basics

Hiểu ranh giới giữa User Mode và Kernel Mode giúp phân tích sâu hơn khi làm Memory Forensics và Malware Triage.

```text
+-------------------------------------------------------+
|  USER MODE (Ring 3)                                   |
|  [Ứng dụng / Malware]                                 |
|          |  gọi Windows API (kernel32.dll, advapi32)  |
|          v                                            |
|  [ntdll.dll] (Native API - chuyển thành Syscall)      |
+----------|--------------------------------------------+
           |  System Call (Transition Ring 3 -> Ring 0)
+----------v--------------------------------------------+
|  KERNEL MODE (Ring 0)                                 |
|  [ntoskrnl.exe] (Windows Kernel & Executive)          |
|  [Drivers (.sys)] -> Phần cứng (CPU, RAM, Disk)       |
+-------------------------------------------------------+
```

* **User Mode (Ring 3):** Mọi ứng dụng người dùng chạy ở đây, mỗi tiến trình có không gian địa chỉ bộ nhớ ảo (Virtual Memory) riêng biệt.
* **Kernel Mode (Ring 0):** Chạy nhân hệ điều hành (`ntoskrnl.exe`) và các driver (`.sys`). Truy cập trực tiếp phần cứng và bộ nhớ toàn hệ thống.
* **4 khái niệm cốt lõi khi phân tích bộ nhớ:**
  * **Process:** Một container chứa không gian địa chỉ bộ nhớ, tài nguyên và Access Token (bản thân Process không tự chạy code).
  * **Thread:** Đơn vị thực thi thực sự nằm bên trong Process. Một Process có thể có nhiều Thread.
  * **DLL (Dynamic Link Library):** Thư viện mã chia sẻ được nạp vào bộ nhớ của Process. Là mục tiêu của **DLL Hijacking** (`T1574.001`) và **Reflective DLL Injection**.
  * **Handle:** Con trỏ đại diện cho tài nguyên mà Process đang mở (file, registry key, mutex, tiến trình khác).

---

## 4. Registry, Services & Persistence Mechanisms

### 4.1. Cấu trúc Windows Registry

Registry là cơ sở dữ liệu phân cấp lưu cấu hình hệ điều hành và phần mềm. 5 nhánh gốc (Root Keys) chính:

* `HKEY_LOCAL_MACHINE (HKLM)`: Cấu hình toàn hệ thống.
* `HKEY_CURRENT_USER (HKCU)`: Cấu hình của user đang đăng nhập.
* `HKEY_CLASSES_ROOT (HKCR)`: Định nghĩa đuôi file và COM objects.
* `HKEY_USERS (HKU)`: Cấu hình của tất cả các user profile trên máy.
* `HKEY_CURRENT_CONFIG (HKCC)`: Cấu hình phần cứng hiện tại.

**Ánh xạ ra file vật lý trên ổ đĩa (Dùng cho DFIR):**

* `HKLM\SAM`, `SYSTEM`, `SOFTWARE`, `SECURITY` -> `C:\Windows\System32\config\`
* `HKCU` -> `C:\Users\<Username>\NTUSER.DAT` và `C:\Users\<Username>\AppData\Local\Microsoft\Windows\UsrClass.dat`

### 4.2. Các vị trí Persistence phổ biến cần nắm

Kẻ tấn công thường lạm dụng các cơ chế sau để duy trì quyền truy cập sau khi máy khởi động lại:

1. **Registry Run Keys (`T1547.001`):**
   * `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` (và `RunOnce`)
   * `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (và `RunOnce`)
2. **Startup Folder (`T1547.001`):**
   * `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp` (All Users)
   * `C:\Users\<Username>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup` (Current User)
3. **Windows Services (`T1543.003`):**
   * Lưu tại `HKLM\SYSTEM\CurrentControlSet\Services\`.
   * Log liên quan: **Event ID 7045** (System Log - New Service Installed), **Event ID 4697** (Security Log).
4. **Scheduled Tasks (`T1053.005`):**
   * Lưu dưới dạng file XML tại `C:\Windows\System32\Tasks\`.
   * Log liên quan: **Event ID 4698** (Task Created), **106** (TaskScheduler Operational Log).
5. **WMI Event Subscription (`T1546.003` — Fileless Persistence):**
   * Gồm 3 thành phần: `EventFilter` (điều kiện kích hoạt), `EventConsumer` (hành động thực thi), và `FilterToConsumerBinding` (liên kết 2 phần trên).
   * Log liên quan: Sysmon **Event ID 19, 20, 21**.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu chính thống từ Microsoft, SANS & MITRE
* **Core System Processes (Baseline):** [SANS Poster: Hunt Evil – Know Normal](https://www.sans.org/posters/hunt-evil) — Poster kinh điển của SANS giúp tra cứu nhanh đường dẫn, Parent Process và hành vi chuẩn của các tiến trình Windows.
* **Windows Logon Types & Event 4624:** [Microsoft Learn – Event ID 4624 (An account was successfully logged on)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) — Tài liệu gốc giải thích chi tiết từng Logon Type và các trường dữ liệu trong Security Log.
* **Kerberos & AD Authentication:** [Microsoft Learn – Kerberos Authentication Overview in Windows Server](https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-authentication-overview) — Tổng quan kiến trúc, cơ chế ticket và delegation của Kerberos trong Active Directory.
* **Persistence Techniques:** [MITRE ATT&CK – Boot or Logon Autostart Execution (T1547)](https://attack.mitre.org/techniques/T1547/) — Danh mục đầy đủ các kỹ thuật duy trì quyền truy cập qua Registry Run Keys, Startup Folder và chiến lược phát hiện tương ứng.

### 2. Sách & Công cụ thực hành
* **Sách nền tảng:** *Windows Internals (7th Edition, Part 1 & Part 2)* — Pavel Yosifovich, Mark Russinovich, David Solomon, Alex Ionescu.
* **Bộ công cụ quan sát trực tiếp:** Microsoft Sysinternals Suite (*Process Explorer*, *Process Monitor*, *Autoruns*).

### 3. Liên kết chéo trong GitBook
* Xem chi tiết các Event ID tương ứng tại: [Log Sources & Event IDs](../02-soc-detection/log-sources.md)
* Xem cách trích xuất và phân tích Registry/Artifact tại: [Windows Disk & Artifact Forensics](../04-dfir/windows-artifacts.md)