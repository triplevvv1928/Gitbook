---
description: "Phương pháp luận săn mối đe dọa chủ động (Threat Hunting), mô hình PEAK/TaHiTI, cách xây dựng giả thuyết theo MITRE ATT&CK, thư viện giả thuyết thực chiến và mẫu ghi chép Hunt."
---

# Threat Hunting Hypotheses

**Threat Hunting** là quá trình chủ động truy tìm các mối đe dọa ẩn giấu trong hệ thống — những kẻ tấn công đã vượt qua lớp phòng thủ tự động (AV/EDR/SIEM) và đang âm thầm hoạt động bên trong mạng. Khác với **Alert Triage** (bị động chờ cảnh báo nổ), Threat Hunting bắt đầu từ **Giả thuyết (Hypothesis)** và dữ liệu thô.

---

## 1. Quy trình Threat Hunting 4 bước (Hunting Loop)

```text
[1. Hypothesis] -> [2. Investigate] -> [3. Uncover & Escalate] -> [4. Enrich & Automate]
       ▲                                                                     │
       └─────────────────────────── (Lặp lại) ───────────────────────────────┘
```

1. **Create Hypothesis (Xây dựng giả thuyết):** Dựa trên CTI (nhóm APT mới nhắm vào ngành), kỹ thuật MITRE ATT&CK (TTPs), hoặc điểm yếu nội bộ (Crown Jewels).
2. **Investigate (Điều tra qua Telemetry):** Viết truy vấn trên SIEM/EDR/Zeek để tìm kiếm hành vi bất thường, lọc nhiễu (Stacking/Least Frequency of Occurrence).
3. **Uncover Patterns / Escalate (Phát hiện & Leo thang):**
   * Nếu phát hiện xâm nhập thật -> kích hoạt ngay quy trình **Incident Response**.
   * Nếu không phát hiện xâm nhập -> vẫn ghi nhận các điểm mù về log (Visibility Gaps) hoặc cấu hình sai (Misconfigurations).
4. **Inform & Enrich (Tự động hóa):** Chuyển hóa các truy vấn săn tìm hiệu quả thành **Detection Rule (Sigma/SIEM)** để hệ thống tự động phát hiện trong tương lai, không phải săn thủ công lại.

---

## 2. Ba phương pháp tạo Giả thuyết (PEAK Framework)

Theo mô hình **PEAK** (Splunk), các chiến dịch săn tìm thường chia thành 3 loại:

* **Hypothesis-Driven Hunt (Theo giả thuyết — Phổ biến nhất):** Xuất phát từ một hành vi/kỹ thuật cụ thể (VD: *"Kẻ tấn công đang sử dụng LOLBins như `certutil.exe` hoặc `mshta.exe` để tải payload"*).
* **Baseline Hunt (Theo dữ liệu nền — EDA):** Không giả định kỹ thuật cụ thể, mà dùng thống kê tìm điểm dị biệt (Outliers) trên dữ liệu bình thường (VD: *Liệt kê các tiến trình hiếm gặp nhất chạy từ `C:\Users\Public\` trong 30 ngày qua*).
* **Model-Assisted Threat Hunting (M-ATH):** Kết hợp Machine Learning / hành vi người dùng (UEBA) để gom cụm các bất thường rồi điều tra thủ công.

---

## 3. Kỹ thuật phân tích cốt lõi khi Hunting

| Kỹ thuật | Mô tả | Ví dụ áp dụng thực tế |
| :--- | :--- | :--- |
| **Stacking (Frequency Analysis)** | Đếm tần suất xuất hiện và sắp xếp từ **ít nhất đến nhiều nhất** (Least Frequency of Occurrence — LFO). | Đếm `ParentImage -> Image` trên toàn bộ máy trạm; những cặp chỉ xuất hiện 1–2 lần thường là nơi ẩn giấu mã độc. |
| **Grouping / Clustering** | Nhóm các thực thể có chung đặc điểm (thời gian, subnet, nhóm user) để tìm hành vi đồng loạt. | Gom nhóm các máy cùng kết nối ra một IP lạ trong cùng khung giờ 2–4 giờ sáng. |
| **Searching (Targeted)** | Tìm kiếm chính xác dựa trên IOC hoặc hành vi cụ thể đã biết từ CTI. | Tìm các chuỗi lệnh đặc trưng của công cụ tấn công mới công bố (`SharpHound`, `Rubeus`, `Impacket`). |

---

## 4. Thư viện Giả thuyết Hunting thực chiến (Theo MITRE ATT&CK)

| # | Giả thuyết (Hypothesis) | MITRE ATT&CK | Nguồn Telemetry cần có | Cách kiểm chứng (Hunting Logic) |
| :---: | :--- | :---: | :--- | :--- |
| **1** | Attacker dùng **LOLBins** (`mshta`, `certutil`, `rundll32`, `regsvr32`) kết nối Internet tải payload. | `T1218` / `T1105` | Sysmon ID 1, 3, 22; EDR | Lọc các tiến trình LOLBins có kết nối mạng chiều đi (`DestinationIp` ngoài dải nội bộ) hoặc `CommandLine` chứa `http://`, `https://`, `urlcache`. |
| **2** | Attacker duy trì quyền truy cập bằng **Scheduled Task** hoặc **Service** trỏ tới thư mục user/temp. | `T1053.005` / `T1543.003` | Security 4698, System 7045, Sysmon 1 | Stacking toàn bộ Task/Service mới tạo trong 14 ngày; lọc đường dẫn thực thi nằm trong `C:\Users\`, `C:\ProgramData\`, `C:\Temp\`, hoặc gọi `powershell`/`cmd`. |
| **3** | Attacker thực hiện **Kerberoasting** để bẻ khóa mật khẩu tài khoản Service. | `T1558.003` | Windows Security 4769 (trên DC) | Tìm 1 tài khoản/IP yêu cầu nhiều vé TGS (`4769`) với mã hóa RC4 (`TicketEncryptionType = 0x17`) tới nhiều `ServiceName` khác nhau trong thời gian ngắn (loại trừ tài khoản máy `$`). |
| **4** | Attacker đánh cắp thông tin xác thực từ **LSASS** mà không dùng tên `mimikatz.exe`. | `T1003.001` | Sysmon ID 10 (ProcessAccess) | Lọc `TargetImage` kết thúc bằng `\lsass.exe` với `GrantedAccess` chứa quyền đọc bộ nhớ (`0x1010`, `0x1410`, `0x1438`, `0x1FFFFF`), loại trừ các tiến trình hệ thống/EDR hợp lệ. |
| **5** | Attacker dùng **DNS Tunneling** để giao tiếp C2 hoặc tuồn dữ liệu ra ngoài. | `T1071.004` | DNS Logs, Zeek `dns.log`, Sysmon 22 | Thống kê độ dài tên miền truy vấn (`len(query) > 50`), số lượng subdomain duy nhất trên mỗi root domain, hoặc tỷ lệ truy vấn bản ghi `TXT`/`NULL` cao bất thường. |
| **6** | Attacker ẩn mình trên Linux bằng **Fileless Execution** hoặc chạy từ `/tmp`, `/dev/shm`. | `T1059.004` / `T1620` | Linux `auditd` (`EXECVE`), EDR | Tìm các sự kiện thực thi có đường dẫn từ `/tmp/`, `/dev/shm/`, `/var/tmp/`, hoặc tiến trình có `/proc/<PID>/exe` gắn nhãn `(deleted)`. |

---

## 5. Mẫu Tài liệu hóa một chiến dịch Hunt (Hunt Report Template)

Mọi chiến dịch Hunting (kể cả khi **không tìm thấy kẻ tấn công**) đều cần được ghi chép lại để chứng minh giá trị của Blue Team và tích lũy tri thức:

```markdown
# Hunt ID: HUNT-2026-001 — [Tên ngắn gọn]

- **Hunter:** [Tên Analyst]
- **Thời gian thực hiện:** [Ngày bắt đầu - Ngày kết thúc]
- **Phạm vi dữ liệu:** [VD: 30 ngày gần nhất — Toàn bộ Windows Workstations]
- **MITRE ATT&CK:** [VD: T1218.005 - Mshta]

## 1. Giả thuyết (Hypothesis)
> "Kẻ tấn công có thể đang lợi dụng `mshta.exe` để thực thi mã độc từ xa (HTML Application) nhằm né tránh cơ chế chặn PowerShell."

## 2. Nguồn dữ liệu & Truy vấn (Telemetry & Queries)
- **Data Sources:** Sysmon Event ID 1, 3, 22.
- **Query đã dùng:** [Dán câu SPL / KQL / AQL]

## 3. Kết quả phát hiện (Findings)
- **True Positives (Sự cố thật):** [Có / Không — nếu có, link tới Ticket IR]
- **Anomalies / Misconfigurations:** [VD: Phát hiện 2 máy IT chạy script cũ không an toàn]
- **Visibility Gaps (Thiếu log):** [VD: 15% máy trạm chưa bật Sysmon Event ID 22]

## 4. Hành động tiếp theo (Outcomes & Automation)
- [ ] Đã chuyển hóa query thành Sigma Rule (ID: ...) và đẩy lên SIEM.
- [ ] Đã gửi yêu cầu bổ sung cấu hình Sysmon cho nhóm Endpoint.
```

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu & Kho giả thuyết chuẩn ngành
* **PEAK Framework:** [Splunk – PEAK Threat Hunting Framework](https://www.splunk.com/en_us/blog/security/peak-threat-hunting-framework.html).
* **Kho kịch bản Hunting mở:** [ThreatHunter Playbook (OTRF)](https://threathunterplaybook.com/) — Kho tổng hợp hàng trăm giả thuyết săn tìm kèm dataset thực hành.
* **SANS Threat Hunting:** [SANS FOR508 / Threat Hunting Resources](https://www.sans.org/posters/) & [TaHiTI Methodology](https://www.betaalvereniging.nl/en/safety/tahiti/).

### 2. Liên kết chéo trong GitBook
* Lấy cú pháp truy vấn SIEM để chạy giả thuyết tại: [SIEM Query Cheatsheet](../02-soc-detection/siem-queries.md)
* Chuyển hóa kết quả Hunt thành Rule tự động tại: [Detection Rules (Sigma / YARA)](../02-soc-detection/detection-rules.md)
* Lấy nguồn tình báo CTI để xây dựng giả thuyết tại: [CTI & IOC Management](cti-ioc.md)