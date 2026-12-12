---
description: "Playbook xử lý tấn công ứng dụng Web và Web Shell."
---

# Playbook 5: Web Attack & Web Shell

* **MITRE ATT&CK:** `T1190` (Exploit Public-Facing Application), `T1505.003` (Web Shell)
* **Trigger:** Cảnh báo WAF/IDS (SQLi, RCE, Path Traversal, Deserialization), Web Server sinh tiến trình shell (`w3wp.exe`/`nginx`/`apache2` -> `cmd.exe`/`sh`/`whoami`), hoặc file lạ xuất hiện trong thư mục webroot.

## 1. Identification & Triage
* Kiểm tra **WAF & Web Access Logs** (`access.log`, `error.log`):
  * Phân biệt giữa **Quét tự động** bị chặn (`403`/`404`) và **Khai thác thành công** (`200`/`500` kèm payload bất thường, request `POST` vào file lạ).
* Kiểm tra **Process Tree trên Web Server:**
  * Tiến trình web (`w3wp.exe`, `httpd`, `nginx`, `php-fpm`, `java`, `tomcat`) có sinh tiến trình hệ điều hành (`cmd`, `powershell`, `bash`, `sh`, `curl`, `wget`, `python`) không? -> **Dấu hiệu mạnh của RCE / Web Shell.**

## 2. Scoping
* Quét thư mục Webroot tìm file mới tạo/sửa gần đây (`find /var/www -mtime -7`) hoặc quét bằng **YARA rule Web Shell**.
* Kiểm tra xem attacker đã **đọc file cấu hình chứa mật khẩu Database/API Key** (`.env`, `web.config`, `wp-config.php`) hoặc đã kết nối từ Web Server vào mạng nội bộ (Pivoting) chưa.

## 3. Containment
* Chặn IP tấn công trên WAF / Firewall biên.
* Nếu xác nhận có **Web Shell hoặc RCE:** Đưa Web Server ra khỏi Load Balancer / chuyển sang chế độ bảo trì, hoặc chặn kết nối chiều đi (Egress) từ Web Server ra Internet và vào mạng nội bộ.

## 4. Eradication & Recovery
* Xóa bỏ Web Shell, backdoor, tài khoản ẩn và **vá triệt để lỗ hổng ứng dụng/framework** trước khi mở lại dịch vụ.
* **Xoay vòng toàn bộ Secrets (Rotate Credentials):** Đổi mật khẩu Database, API Keys, JWT Secret và mật khẩu quản trị ứng dụng.

---
