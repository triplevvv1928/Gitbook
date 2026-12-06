---
description: "Quy trình điều tra số trên hệ thống Linux (Linux Forensics): thu thập dữ liệu dễ bay hơi (Live Triage), truy vết thực thi, săn Persistence/Backdoor và thu thập tự động bằng UAC."
---

# Linux Forensics

Tài liệu thực chiến về điều tra số trên máy chủ Linux (DFIR). Khác với Windows có nhiều file artifact đặc thù (Prefetch, Registry, Shimcache), điều tra Linux tập trung mạnh vào **Live Triage (`/proc`)**, **Log hệ thống (`auditd`, `auth.log`)**, **Shell History**, **Persistence** và **MACB Timestamps** trên hệ thống tệp (`ext4`/`xfs`).

---

## 1. Live Triage & Volatile Data (Dữ liệu dễ bay hơi)

Thực hiện ngay khi máy chủ vẫn đang chạy (ưu tiên theo *Order of Volatility*) để bắt các mã độc chạy trên RAM hoặc fileless malware trước khi chúng biến mất.

### 1.1. Kiểm tra Tiến trình & `/proc` Forensics

```bash
# Xem cây tiến trình đầy đủ (PPID, User, CommandLine)
ps auxwf

# Tìm các tiến trình đang chạy từ file đã bị xóa trên đĩa (Dấu hiệu rất mạnh của mã độc)
ls -la /proc/*/exe 2>/dev/null | grep "(deleted)"

# Khôi phục trực tiếp binary đã bị xóa từ RAM (nếu tiến trình vẫn đang chạy)
cp /proc/<PID>/exe /tmp/recovered_malware.bin

# Xem biến môi trường và thư mục làm việc hiện tại của tiến trình nghi vấn
tr '\0' '\n' < /proc/<PID>/environ
ls -la /proc/<PID>/cwd
```

### 1.2. Kiểm tra Kết nối Mạng & File đang mở

```bash
# Liệt kê toàn bộ cổng đang mở và kết nối đang thiết lập kèm PID/Tên tiến trình
ss -tunap

# Tìm các file đã bị xóa nhưng vẫn đang bị tiến trình giữ mở (thường là log bị xóa hoặc payload)
lsof +L1

# Xem toàn bộ kết nối mạng của một PID cụ thể
lsof -p <PID> -i
```

---

## 2. User Activity & Evidence of Execution

Truy vết xem kẻ tấn công đã đăng nhập bằng tài khoản nào, từ IP nào và đã gõ những lệnh gì trên hệ thống.

| Artifact / Vị trí | Mục đích điều tra | Lệnh kiểm tra nhanh |
| :--- | :--- | :--- |
| **Shell History** (`~/.bash_history`, `~/.zsh_history`, `/root/.bash_history`) | Xem lịch sử lệnh đã gõ. *(Chú ý kiểm tra kích thước file = 0 hoặc bị symlink sang `/dev/null` — dấu hiệu xóa dấu vết `T1070.003`).* | `cat /home/*/.bash_history /root/.bash_history` |
| **Login Binary Logs** (`/var/log/wtmp`, `btmp`, `utmp`) | Lịch sử đăng nhập thành công (`wtmp`), thất bại (`btmp`) và phiên đang hoạt động (`utmp`). | `last -a -F` / `lastb -a -F` / `who -a` |
| **Auth / Sudo Logs** (`/var/log/auth.log` hoặc `/var/log/secure`) | Truy vết SSH Brute-force, phiên `sudo`/`su`, tạo user mới. | `grep -E "Accepted|Failed|sudo" /var/log/auth.log` |
| **Linux Auditd** (`/var/log/audit/audit.log`) | Bằng chứng thực thi lệnh (`EXECVE`) ở mức Kernel (không bị ảnh hưởng nếu user xóa `.bash_history`). | `ausearch -m EXECVE -i` |
| **App History** (`~/.viminfo`, `~/.mysql_history`, `~/.python_history`) | Lưu lại các file từng sửa bằng Vim hoặc truy vấn database kẻ tấn công đã chạy. | `ls -la /root/.*_history /home/*/.*_history` |

---

## 3. Persistence & Backdoor Hunting (Truy vết Cài cắm)

Danh sách kiểm tra nhanh các vị trí kẻ tấn công thường dùng để giữ quyền truy cập trên Linux:

```bash
# 1. Kiểm tra tài khoản có UID = 0 (ngang quyền root)
awk -F: '($3 == "0") {print}' /etc/passwd

# 2. Kiểm tra toàn bộ SSH Authorized Keys trên hệ thống
find / -name "authorized_keys" -exec ls -la {} \; -exec cat {} \; 2>/dev/null

# 3. Kiểm tra Cron Jobs hệ thống và từng user
cat /etc/crontab
ls -la /etc/cron.* /var/spool/cron/crontabs/ 2>/dev/null

# 4. Tìm các Systemd Service mới tạo hoặc sửa gần đây (trong 7 ngày)
find /etc/systemd/system/ /lib/systemd/system/ -name "*.service" -mtime -7 -ls 2>/dev/null

# 5. Kiểm tra LD_PRELOAD hijacking (Rootkit Userland)
cat /etc/ld.so.preload 2>/dev/null

# 6. Tìm các file SUID mới hoặc bất thường
find / -perm -4000 -type f -mtime -30 2>/dev/null

# 7. Kiểm tra file thực thi / script trong các thư mục tạm hay bị lạm dụng
ls -laR /tmp /var/tmp /dev/shm
```

---

## 4. Filesystem & Timestamps Analysis (MACB)

Trên hệ thống tệp Linux (`ext4`), lệnh `stat <file>` trả về 4 mốc thời gian quan trọng:

* **`Access` (atime):** Lần đọc file gần nhất.
* **`Modify` (mtime):** Lần sửa đổi **nội dung** file gần nhất (dễ bị giả mạo bằng lệnh `touch -d`).
* **`Change` (ctime):** Lần sửa đổi **metadata/inode** gần nhất (quyền, chủ sở hữu, tên file). **Không thể sửa trực tiếp bằng `touch`** — nếu `ctime` mới hơn `mtime` rất nhiều, có thể là dấu hiệu **Timestomping (`T1070.006`)**.
* **`Birth` (crtime):** Thời điểm tạo file (được hỗ trợ trên `ext4` và kernel hiện đại).

### Lệnh tìm file thay đổi quanh thời điểm sự cố

```bash
# Tìm các file bị sửa đổi nội dung trong vòng 24 giờ qua (bỏ qua /proc, /sys)
find / -path /proc -prune -o -path /sys -prune -o -mtime -1 -type f -ls 2>/dev/null

# Tìm các Web Shell (file .php/.jsp/.aspx) mới tạo/sửa trong thư mục webroot
find /var/www/html -type f \( -name "*.php" -o -name "*.jsp" \) -mtime -7 -ls
```

---

## 5. Thu thập Artifact tự động bằng UAC (Unix-like Artifacts Collector)

Trong thực tế DFIR, thay vì chạy tay từng lệnh dễ sót, bạn nên dùng **UAC** (tương đương KAPE trên Windows) — công cụ viết bằng shell script thuần, không cần cài đặt phụ thuộc, chạy trực tiếp trên máy chủ mục tiêu:

```bash
# Chạy UAC thu thập bộ artifact chuẩn (ir_triage) và nén ra file .tar.gz
sudo ./uac -p ir_triage /tmp/output_case01
```

*Sau khi thu thập xong, chuyển file `.tar.gz` về máy phân tích (SIFT Workstation / Remnux) để bóc tách và dựng Timeline bằng Plaso (`log2timeline`).*

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu & Công cụ chuẩn ngành
* **Công cụ thu thập chuẩn:** [UAC (Unix-like Artifacts Collector)](https://github.com/tclahr/uac) — Chuẩn thu thập artifact DFIR cho Linux/macOS/Unix.
* **Máy ảo phân tích DFIR:** [SANS SIFT Workstation](https://www.sans.org/tools/sift-workstation/).
* **Cheatsheet & Methodology:** [SANS Linux Forensics & Incident Response Posters](https://www.sans.org/posters/) & [HackTricks – Linux Forensics](https://book.hacktricks.xyz/generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics).

### 2. Liên kết chéo trong GitBook
* Xem lại kiến trúc hệ thống và các file log chuẩn tại: [Linux Internals & Logs](../01-fundamentals/linux-internals.md)
* Xem kỹ thuật phân tích bộ nhớ RAM (Linux & Windows) tại: [Memory Forensics](memory-forensics.md)
* Xem cách gom các artifact thành dòng thời gian tổng hợp tại: [Timeline Analysis](timeline-analysis.md)