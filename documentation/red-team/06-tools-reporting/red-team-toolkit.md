---
description: "Danh mục công cụ Red Team thực chiến phân loại theo 6 giai đoạn tác chiến: Recon/OSINT, Web & Phishing, PrivEsc & Credential Harvesting, Active Directory, C2 & Pivoting, và Evasion."
---

# Red Team Toolkit

Danh mục tổng hợp các công cụ mã nguồn mở và bộ khung tác chiến tiêu chuẩn thường dùng trên máy tấn công (**Attack Box — Kali Linux / Ubuntu VPS**) và máy mục tiêu.

---

## 1. Giai đoạn 01: Reconnaissance & OSINT

| Công cụ | Ngôn ngữ / Nền tảng | Chức năng chính | Ghi chú thực chiến |
| :--- | :--- | :--- | :--- |
| **`subfinder` / `amass`** | Go | Liệt kê Subdomain thụ động & chủ động từ nhiều nguồn CT Logs / API. | Kết hợp `dnsx` để lọc bản ghi sống và loại bỏ Wildcard DNS. |
| **`httpx` / `gowitness`** | Go | Kiểm tra dịch vụ HTTP/HTTPS sống, nhận diện Tech Stack và chụp ảnh màn hình hàng loạt. | Giúp khoanh vùng nhanh các trang đăng nhập và dashboard quản trị. |
| **`naabu` / `nmap`** | Go / C++ | Quét cổng tốc độ cao (`naabu`) và nhận diện phiên bản dịch vụ (`nmap -sV -sC`). | Quét cổng mở bằng `naabu` trước rồi mới chạy `nmap` chi tiết. |
| **`ffuf` / `feroxbuster`** | Go / Rust | Dò thư mục, file sao lưu, Virtual Host và tham số ẩn. | Luôn giới hạn `--rate-limit` để tránh bị WAF chặn IP nguồn. |
| **`TruffleHog` / `Gitleaks`** | Go | Quét API Key, mật khẩu và token rò rỉ trong lịch sử commit GitHub/GitLab. | Hỗ trợ xác thực tự động xem key tìm thấy còn hiệu lực hay không. |

---

## 2. Giai đoạn 02: Web Exploitation & Phishing

| Công cụ | Ngôn ngữ / Nền tảng | Chức năng chính | Ghi chú thực chiến |
| :--- | :--- | :--- | :--- |
| **`Burp Suite Pro / Caido`** | Java / Rust | Chặn bắt, phân tích, chỉnh sửa HTTP/HTTPS traffic và fuzzing tham số. | Công cụ trung tâm cho mọi bài kiểm thử ứng dụng Web & API. |
| **`sqlmap`** | Python | Tự động hóa phát hiện và khai thác lỗ hổng SQL Injection. | Xuất raw request từ Burp (`-r req.txt`) để kiểm soát chính xác tham số. |
| **`Nuclei`** | Go | Quét lỗ hổng theo template YAML cộng đồng (CVE, Misconfigurations, Exposed Panels). | Nên chạy chọn lọc theo tag (`-tags cve,panel`) thay vì chạy toàn bộ kho template. |
| **`GoPhish`** | Go | Quản lý chiến dịch gửi email Phishing, theo dõi tỷ lệ mở thư và thu thập dữ liệu form. | Cần chỉnh sửa mã nguồn bỏ header mặc định trước khi triển khai. |
| **`Evilginx2`** | Go | Reverse Proxy Phishing thực hiện tấn công Adversary-in-the-Middle (AiTM) đánh cắp Session Cookie. | Dùng để đánh giá hiệu quả của các cơ chế MFA truyền thống (OTP/Push). |

---

## 3. Giai đoạn 03: Privilege Escalation & Credential Harvesting

| Công cụ | Ngôn ngữ / Nền tảng | Chức năng chính | Ghi chú thực chiến |
| :--- | :--- | :--- | :--- |
| **`WinPEAS` / `LinPEAS`** | C# / Shell | Rà soát tự động các điểm yếu cấu hình leo thang đặc quyền trên Windows và Linux. | Tạo nhiều tiếng ồn trên Endpoint; ưu tiên kiểm tra thủ công trước. |
| **`Seatbelt`** | C# (.NET) | Thu thập thông tin cấu hình bảo mật, lịch sử lệnh và thông tin nhạy cảm trên Windows. | Nạp trực tiếp trên bộ nhớ qua `execute-assembly` của C2. |
| **`GodPotato` / `PrintSpoofer`** | C# / C++ | Lạm dụng đặc quyền `SeImpersonatePrivilege` để leo thang từ tài khoản dịch vụ lên `SYSTEM`. | Hiệu quả trên Windows Server 2019/2022 và Windows 10/11. |
| **`pspy`** | Go | Giám sát tiến trình và Cron Job chạy ngầm trên Linux mà không cần quyền `root`. | Rất hữu ích để phát hiện tác vụ định kỳ của `root` bị cấu hình sai. |
| **`Mimikatz` / `pypykatz`** | C / Python | Trích xuất NTLM Hash, Kerberos Ticket và mật khẩu từ bộ nhớ `lsass.exe` hoặc file minidump. | Dùng `pypykatz` để phân tích offline file `lsass.dmp` trên máy tấn công Linux. |

---

## 4. Giai đoạn 04: Active Directory & Lateral Movement

| Công cụ | Ngôn ngữ / Nền tảng | Chức năng chính | Ghi chú thực chiến |
| :--- | :--- | :--- | :--- |
| **`BloodHound` / `SharpHound`** | TypeScript / C# | Thu thập và trực quan hóa đồ thị đường dẫn tấn công quyền ACL/Session trong AD. | Dùng chế độ `-c DCOnly` nếu cần hạn chế quét SMB/RPC tới máy trạm. |
| **`NetExec` (nxc)** | Python | Bộ công cụ đa năng quét và khai thác SMB, WinRM, LDAP, MSSQL, WMI, RDP trong mạng nội bộ. | Bản kế thừa duy trì tích cực của *CrackMapExec*. |
| **`Impacket`** | Python | Bộ thư viện giao thức mạng Windows (`secretsdump`, `wmiexec`, `GetUserSPNs`, `ntlmrelayx`, `ticketer`). | Xương sống cho hầu hết thao tác tấn công AD từ máy tấn công Linux. |
| **`Rubeus`** | C# (.NET) | Tương tác, yêu cầu, trích xuất và giả mạo vé Kerberos (Kerberoasting, AS-REP, PtT, S4U). | Chạy trên bộ nhớ từ máy trạm Windows đã gia nhập miền. |
| **`Certipy` / `Certify`** | Python / C# | Rà soát và khai thác các lỗ hổng cấu hình trong Active Directory Certificate Services (ESC1–ESC8). | Cho phép leo thang trực tiếp lên Domain Admin nếu mẫu chứng chỉ cấu hình lỏng lẻo. |
| **`Evil-WinRM`** | Ruby | Shell tương tác qua giao thức WinRM hỗ trợ truyền file và nạp script PowerShell trên bộ nhớ. | Hỗ trợ xác thực bằng mật khẩu rõ, NTLM Hash (`-H`) hoặc vé Kerberos. |

---

## 5. Giai đoạn 05: C2 Frameworks, Pivoting & Evasion

| Công cụ | Ngôn ngữ / Nền tảng | Chức năng chính | Ghi chú thực chiến |
| :--- | :--- | :--- | :--- |
| **`Sliver` / `Havoc` / `Mythic`** | Go / C++ / Python | Nền tảng Command & Control quản lý Beacon/Session, hỗ trợ BOF và nạp assembly trên bộ nhớ. | Luôn đặt sau HTTP/HTTPS Redirector để bảo vệ địa chỉ IP Team Server. |
| **`Ligolo-ng`** | Go | Công cụ Pivoting tạo card mạng ảo `TUN` định tuyến trực tiếp vào mạng nội bộ. | Tốc độ cao và ổn định hơn nhiều so với đường hầm SOCKS truyền thống. |
| **`Chisel`** | Go | Tạo đường hầm TCP/SOCKS5 mã hóa qua giao thức HTTP/WebSocket. | Phù hợp khi lưu lượng mạng nội bộ bắt buộc đi qua HTTP Proxy. |
| **`SysWhispers3` / `Donut`** | Python / C | Sinh mã gọi Direct/Indirect Syscalls (`SysWhispers3`) và chuyển đổi `.exe`/`.dll`/`.NET` sang Shellcode (`Donut`). | Dùng trong quy trình xây dựng Custom Loader né tránh AV/EDR. |

---

## 6. Checklist Cài đặt Nhanh Máy Tấn công Linux (Attack Box)

```bash
# Cài đặt các công cụ cốt lõi từ kho gói chuẩn trên Kali / Ubuntu
sudo apt update && sudo apt install -y \
  nmap ffuf feroxbuster seclists sqlmap \
  python3-impacket netexec bloodhound neo4j \
  proxychains4 chisel xfreerdp3 jq

# Cài đặt Certipy & bloodhound-python qua pipx (cô lập môi trường Python)
pipx install certipy-ad
pipx install bloodhound
```