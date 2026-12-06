---
description: Tài liệu nền tảng về kiến trúc hệ thống, tiến trình chuẩn, phân quyền, hệ thống log và các kỹ thuật persistence trên Linux dành cho Blue Team (SOC, IR, DFIR).
---

# Linux Internals & Logs

Tài liệu nền tảng về cấu trúc hệ thống, cơ chế xác thực và nhật ký (logging) của Linux dưới góc nhìn Blue Team. Mục tiêu là nắm vững **trạng thái bình thường (Baseline)** để nhanh chóng phát hiện hành vi bất thường, leo thang đặc quyền và duy trì quyền truy cập trên máy chủ Linux.

---

## 1. Linux Filesystem & Core Processes (Baseline)

### 1.1. Các thư mục trọng yếu cần chú ý khi điều tra

| Thư mục | Vai trò hệ thống | Lưu ý điều tra (Blue Team) |
| :--- | :--- | :--- |
| **`/etc`** | Lưu toàn bộ file cấu hình hệ thống và dịch vụ. | Kiểm tra thay đổi gần đây ở `passwd`, `shadow`, `sudoers`, `crontab`, `ssh/sshd_config`, `ld.so.preload`. |
| **`/var/log`** | Nơi tập trung log hệ thống, xác thực và ứng dụng. | Kiểm tra log bị xóa, bị làm rỗng (size = 0) hoặc bị sửa timestamp (`T1070.002`). |
| **`/proc`** | Hệ thống file ảo lưu thông tin tiến trình đang chạy trong RAM. | Rất hữu ích cho Live Forensics: `/proc/<PID>/cmdline`, `/proc/<PID>/exe` (phát hiện file đã bị xóa `(deleted)` nhưng vẫn chạy trong RAM). |
| **`/tmp` & `/dev/shm`** | Thư mục tạm (mọi user đều có quyền ghi). `/dev/shm` nằm trên RAM. | **Vị trí ưa thích của attacker** để tải payload, script hoặc chạy mã độc fileless. |
| **`/home` & `/root`** | Thư mục cá nhân của user và tài khoản `root`. | Kiểm tra `.bash_history`, `.ssh/authorized_keys`, `.bashrc`. |

### 1.2. Tiến trình hệ thống cốt lõi

* **`systemd` (hoặc `init`) — PID `1`:** Tiến trình cha khởi nguồn của toàn bộ tiến trình ở User Space.
* **`kthreadd` — PID `2`:** Tiến trình cha của mọi Kernel Thread (hiển thị trong ngoặc vuông `[...]` khi chạy `ps aux`).
  * *Dấu hiệu bất thường:* Tiến trình giả mạo tên trong ngoặc vuông `[kworker/...]` nhưng **PPID không phải `2`** (kỹ thuật Process Masquerading — `T1036`).
* **`sshd`:** Dịch vụ SSH. Chú ý các phiên `sshd` con sinh ra shell bất thường hoặc kết nối từ IP lạ.
* **`cron` / `crond`:** Quản lý tác vụ định kỳ.
* **`rsyslogd` / `systemd-journald` / `auditd`:** Các tiến trình thu thập và ghi log. Nếu các dịch vụ này bị dừng đột ngột, khả năng cao có hành vi xóa dấu vết.

---

## 2. Users, Permissions & Authentication

### 2.1. Các file quản lý tài khoản cốt lõi

* **`/etc/passwd`**: Danh sách user, UID, GID, thư mục home và login shell.
  * *Dấu hiệu bất thường:* Xuất hiện tài khoản lạ có **UID = `0`** (ngang quyền `root`) hoặc tài khoản dịch vụ (`www-data`, `nobody`) bị đổi shell sang `/bin/bash`.
* **`/etc/shadow`**: Lưu password hash (chỉ `root` đọc được).
* **`/etc/group`**: Danh sách nhóm quyền (chú ý nhóm `sudo`, `wheel`, `docker`, `adm`).
* **`/etc/sudoers` & `/etc/sudoers.d/`**: Cấu hình quyền chạy lệnh `sudo` (chú ý các dòng `NOPASSWD: ALL`).

### 2.2. Quyền đặc biệt & Leo thang đặc quyền (`T1548`)

* **SUID (`4000`) & SGID (`2000`):** Cho phép file thực thi chạy dưới quyền của **chủ sở hữu file** (thường là `root`) thay vì user hiện tại.
  * Lệnh săn file SUID: `find / -perm -4000 -type f 2>/dev/null`
* **Linux Capabilities:** Chia nhỏ quyền `root` thành các quyền lẻ gán trực tiếp cho binary (ví dụ `cap_setuid+ep` trên `python3` có thể dùng để leo lên `root`).
  * Lệnh kiểm tra: `getcap -r / 2>/dev/null`
* **SSH Authentication:**
  * File cấu hình: `/etc/ssh/sshd_config` (kiểm tra `PermitRootLogin`, `PasswordAuthentication`).
  * Khóa công khai cho phép đăng nhập không cần mật khẩu: `~/.ssh/authorized_keys`.

---

## 3. Linux Logging Architecture & Key Log Files

Hệ thống Linux hiện đại thường dùng kết hợp 3 cơ chế ghi log:
1. **`rsyslog` / `syslog-ng`**: Ghi log dạng văn bản thuần (plain text) vào `/var/log/`.
2. **`systemd-journald`**: Ghi log dạng nhị phân (binary), tra cứu bằng lệnh `journalctl`.
3. **`auditd` (Linux Audit Framework)**: Ghi nhận chi tiết ở mức Kernel (syscall, truy cập file, thực thi lệnh `execve`), là nguồn telemetry giá trị nhất cho SOC/DFIR.

### 3.1. Bảng tra cứu các file log quan trọng

| Loại Log | Debian / Ubuntu | RHEL / CentOS / Rocky | Nội dung & Mục đích điều tra |
| :--- | :--- | :--- | :--- |
| **Authentication** | `/var/log/auth.log` | `/var/log/secure` | Đăng nhập SSH thành công/thất bại, sử dụng `sudo`, `su`, tạo/sửa user. **Quan trọng nhất khi săn Brute-force.** |
| **System General** | `/var/log/syslog` | `/var/log/messages` | Sự kiện hệ thống chung, dịch vụ khởi động/dừng, lỗi kernel/daemon. |
| **Kernel & Boot** | `/var/log/kern.log` | `/var/log/dmesg` | Hoạt động của kernel, nạp module (LKM), phần cứng. |
| **Audit Logs** | `/var/log/audit/audit.log` | `/var/log/audit/audit.log` | Log từ `auditd`: giám sát lệnh thực thi (`EXECVE`), thay đổi file nhạy cảm, gọi syscall. |
| **Login History (Binary)** | `/var/log/wtmp` | `/var/log/wtmp` | Lịch sử đăng nhập thành công (đọc bằng lệnh `last`). |
| **Failed Logins (Binary)** | `/var/log/btmp` | `/var/log/btmp` | Lịch sử đăng nhập thất bại (đọc bằng lệnh `lastb`). |
| **Last Login (Binary)** | `/var/log/lastlog` | `/var/log/lastlog` | Lần đăng nhập gần nhất của từng user (đọc bằng lệnh `lastlog`). |
| **Web Server** | `/var/log/nginx/` hoặc `/var/log/apache2/` | `/var/log/nginx/` hoặc `/var/log/httpd/` | Truy vết Web Attack (SQLi, RCE, Web Shell, Directory Traversal). |

### 3.2. Các lệnh tra cứu log nhanh

```bash
# Xem log dịch vụ SSH trong 1 giờ gần nhất bằng journalctl
journalctl -u ssh --since "1 hour ago"

# Xem lịch sử đăng nhập thành công và thất bại
last -a -n 20
lastb -a -n 20

# Tìm các sự kiện thực thi lệnh trong auditd (nếu đã bật rule)
ausearch -m EXECVE -ts recent

# Thống kê nhanh IP brute-force SSH trên Ubuntu/Debian
grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head -n 10
```

---

## 4. Các vị trí Persistence phổ biến trên Linux

Kẻ tấn công thường cài cắm tại các vị trí sau để giữ quyền truy cập sau khi reboot:

1. **Cron Jobs (`T1053.003`):**
   * `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.daily/`, `/etc/cron.hourly/`
   * Crontab riêng của từng user: `/var/spool/cron/crontabs/` (Debian/Ubuntu) hoặc `/var/spool/cron/` (RHEL).
2. **Systemd Services & Timers (`T1543.002`):**
   * `/etc/systemd/system/*.service` (và `.timer`)
   * `/lib/systemd/system/` hoặc `~/.config/systemd/user/`
3. **Shell Initialization Files (`T1546.004`):**
   * Toàn hệ thống: `/etc/profile`, `/etc/profile.d/`, `/etc/bash.bashrc`
   * Theo user: `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`
4. **SSH Authorized Keys (`T1098.004`):**
   * Chèn khóa công khai của attacker vào `/root/.ssh/authorized_keys` hoặc `/home/<user>/.ssh/authorized_keys`.
5. **Dynamic Linker Hijacking (`T1574.006`):**
   * Chèn thư viện `.so` độc hại vào `/etc/ld.so.preload` hoặc biến môi trường `LD_PRELOAD` để móc nối (hook) vào mọi tiến trình.
6. **Loadable Kernel Modules / Rootkits (`T1014`):**
   * Kiểm tra module đang nạp bằng `lsmod` và cấu hình tự nạp tại `/etc/modules` hoặc `/etc/modules-load.d/`.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu chính thống & Chuẩn ngành
* **Linux Audit Framework:** [Red Hat – Auditing the System (auditd)](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening) — Hướng dẫn chi tiết cách cấu hình rule và phân tích log `auditd`.
* **MITRE ATT&CK (Linux Matrix):** [MITRE ATT&CK – Enterprise Matrix for Linux](https://attack.mitre.org/matrices/enterprise/linux/) — Toàn bộ chiến thuật và kỹ thuật tấn công đặc thù trên nền tảng Linux.
* **Privilege Escalation Reference:** [GTFOBins](https://gtfobins.github.io/) — Danh mục các binary Unix/Linux hợp pháp có thể bị lạm dụng để leo thang đặc quyền (SUID, Sudo, Capabilities).
* **Baseline & Triage:** [SANS Linux Forensics & Incident Response](https://www.sans.org/posters/) — Các tài liệu poster và cheatsheet chuẩn cho điều tra Linux.

### 2. Liên kết chéo trong GitBook
* Xem chi tiết cách cấu hình và thu thập log tại: [Log Sources & Event IDs](../02-soc-detection/log-sources.md)
* Xem quy trình điều tra chuyên sâu trên Linux tại: [Linux Forensics](../04-dfir/linux-forensics.md)