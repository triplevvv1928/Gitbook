---
description: Cheatsheet truy vấn SIEM thực chiến cho 3 nền tảng phổ biến nhất trong SOC: Splunk (SPL), Elastic/ELK (KQL & EQL) và IBM QRadar (AQL).
---

# SIEM Query Cheatsheet (Splunk / ELK / QRadar)

Tổng hợp cú pháp nền tảng và các câu truy vấn điều tra thực chiến trên **Splunk (SPL)**, **Elastic Stack / ELK (KQL & EQL)** và **IBM QRadar (AQL)**.

> **Lưu ý:** Tên trường (field names) thực tế có thể khác nhau tùy theo chuẩn chuẩn hóa dữ liệu (Splunk CIM, Elastic ECS, QRadar DSM/Custom Properties) tại từng hệ thống.

---

## 1. Bảng so sánh cú pháp nhanh

| Thao tác | Splunk (SPL) | Elastic / ELK (KQL) | IBM QRadar (AQL) |
| :--- | :--- | :--- | :--- |
| **Lọc điều kiện cơ bản** | `index=win EventCode=4625` | `event.code: "4625"` | `SELECT * FROM events WHERE QID = 5000837` |
| **Toán tử logic** | `AND`, `OR`, `NOT` | `and`, `or`, `not` | `AND`, `OR`, `NOT` |
| **Wildcard / Tìm chuỗi** | `CommandLine="*powershell*"` | `process.command_line: *powershell*` | `CommandLine ILIKE '%powershell%'` |
| **Regex** | `\| regex field="pattern"` | *(Dùng Lucene hoặc EQL)* | `WHERE field IMATCHES 'pattern'` |
| **Thống kê / Đếm** | `\| stats count by src_ip` | *(Dùng Lens / Aggregation / ESQL)* | `GROUP BY sourceip` |
| **Sắp xếp & Giới hạn** | `\| sort -count \| head 10` | *(Chỉnh trên UI Discover/Lens)* | `ORDER BY cnt DESC LIMIT 10` |
| **Khoảng thời gian** | Chọn ở Time Picker hoặc `earliest=-24h` | Chọn ở Time Picker trên Kibana | `LAST 24 HOURS` / `START '...' STOP '...'` |

---

## 2. Splunk (SPL — Search Processing Language)

### 2.1. Các lệnh cốt lõi hay dùng nhất
* `stats`: Thống kê (`count`, `dc(field)` — đếm giá trị duy nhất, `values(field)`, `earliest(_time)`, `latest(_time)`).
* `eval`: Tạo trường mới hoặc tính toán biểu thức.
* `table` / `fields`: Chỉ hiển thị các cột cần thiết cho gọn.
* `dedup`: Loại bỏ các bản ghi trùng lặp.
* `rex`: Trích xuất trường bằng Regex ngay trong lúc search.
* `tstats`: Truy vấn siêu nhanh trên Data Model đã tăng tốc (Accelerated).

### 2.2. Truy vấn thực chiến (Splunk SPL)

#### 1. Phát hiện Brute-force / Password Spraying (Windows 4625)
```spl
index=windows sourcetype=WinEventLog:Security EventCode=4625
| stats count as failed_attempts, dc(Account_Name) as unique_users, values(Account_Name) as target_users by Source_Network_Address, ComputerName
| where failed_attempts > 10 OR unique_users > 5
| sort -failed_attempts
```

#### 2. Săn PowerShell mã hóa hoặc tải payload (Sysmon Event ID 1)
```spl
index=sysmon EventCode=1 Image="*\\powershell.exe"
| search CommandLine IN ("*-enc*", "*-encodedcommand*", "*IEX*", "*DownloadString*", "*FromBase64String*", "*-w hidden*")
| table _time, ComputerName, User, ParentImage, Image, CommandLine
| sort -_time
```

#### 3. Phát hiện đọc bộ nhớ `lsass.exe` (Sysmon Event ID 10 — Credential Dumping)
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
| where NOT match(SourceImage, "(?i)svchost\.exe|csrss\.exe|wininit\.exe|MsMpEng\.exe")
| stats count, values(GrantedAccess) as access_masks by ComputerName, SourceImage, TargetImage
| sort -count
```

#### 4. Phát hiện Lateral Movement qua Network Logon / RDP (4624 Type 3 & 10)
```spl
index=windows sourcetype=WinEventLog:Security EventCode=4624 (Logon_Type=3 OR Logon_Type=10)
| where Source_Network_Address!="-" AND Source_Network_Address!="127.0.0.1"
| stats count, dc(ComputerName) as target_hosts, values(ComputerName) as hosts by Account_Name, Source_Network_Address, Logon_Type
| where target_hosts > 3
```

#### 5. Săn C2 Beaconing / Lưu lượng Exfiltration trên Firewall
```spl
index=firewall action=allowed
| stats count, sum(bytes_out) as total_bytes_out, dc(dest_port) as ports by src_ip, dest_ip
| eval mb_out=round(total_bytes_out/1024/1024, 2)
| where mb_out > 100 OR count > 500
| sort -mb_out
```

---

## 3. Elastic Stack / ELK (KQL & EQL)

Elastic sử dụng chuẩn đặt tên trường **ECS (Elastic Common Schema)** như `source.ip`, `destination.ip`, `process.name`, `user.name`, `event.code`.

### 3.1. KQL (Kibana Query Language — Dùng trong Discover)

#### 1. Tìm đăng nhập Windows thất bại (Event ID 4625)
```kql
event.code: "4625" and not source.ip: ("127.0.0.1" or "::1")
```

#### 2. Săn LOLBins thực thi từ tiến trình Office (Phishing Macro)
```kql
event.category: "process" and event.type: "start"
and process.parent.name: ("winword.exe" or "excel.exe" or "powerpnt.exe" or "outlook.exe")
and process.name: ("cmd.exe" or "powershell.exe" or "wscript.exe" or "mshta.exe" or "certutil.exe" or "rundll32.exe")
```

#### 3. Săn lệnh PowerShell đáng ngờ
```kql
process.name: "powershell.exe" and process.command_line: (*-enc* or *-nop* or *bypass* or *DownloadString* or *IEX*)
```

#### 4. Săn tạo Persistence qua Scheduled Task hoặc Service (4698 / 7045)
```kql
event.code: ("4698" or "7045" or "4697")
```

#### 5. Săn Web Attack cơ bản trên Access Log (SQLi / Path Traversal / Web Shell)
```kql
http.request.method: ("GET" or "POST")
and url.original: (*union*select* or *../../* or *cmd=* or *whoami* or */etc/passwd*)
```

### 3.2. EQL (Event Query Language — Dùng cho Correlation & Detection Rules)
EQL cho phép xâu chuỗi các sự kiện xảy ra tuần tự theo thời gian (`sequence`).

#### Ví dụ: Phát hiện Brute-force thành công (Nhiều lần 4625 sau đó là 4624 cùng User & IP trong 5 phút)
```eql
sequence by user.name, source.ip with maxspan=5m
  [authentication where event.code == "4625"] with runs=5
  [authentication where event.code == "4624"]
```

---

## 4. IBM QRadar (AQL — Ariel Query Language)

QRadar sử dụng **AQL** có cú pháp gần giống SQL. Các hàm hay dùng nhất là `QIDNAME(qid)`, `LOGSOURCENAME(logsourceid)`, `CATEGORYNAME(category)` và `DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss')`.

### 4.1. Các hàm AQL cốt lõi
* `SELECT ... FROM events` (truy vấn log) hoặc `FROM flows` (truy vấn lưu lượng mạng NetFlow).
* `ILIKE '%abc%'`: Tìm chuỗi không phân biệt hoa thường.
* `UTF8(payload)`: Đọc trực tiếp nội dung raw log (dùng khi log chưa có Custom Property).
* `LONG(starttime)`: Thời gian sự kiện.

### 4.2. Truy vấn thực chiến (QRadar AQL)

#### 1. Phát hiện Brute-force / Đăng nhập thất bại nhiều lần
```sql
SELECT sourceip, username, COUNT(*) AS failed_count, UNIQUECOUNT(destinationip) AS target_hosts
FROM events
WHERE QIDNAME(qid) ILIKE '%Failed%' OR eventid = '4625'
GROUP BY sourceip, username
HAVING failed_count > 10
ORDER BY failed_count DESC
LAST 24 HOURS
```

#### 2. Săn PowerShell mã hóa trong raw payload (khi chưa tách hết Custom Property)
```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       LOGSOURCENAME(logsourceid) AS log_source,
       username,
       sourceip,
       UTF8(payload) AS raw_log
FROM events
WHERE UTF8(payload) ILIKE '%powershell%'
  AND (UTF8(payload) ILIKE '%-enc%' OR UTF8(payload) ILIKE '%DownloadString%' OR UTF8(payload) ILIKE '%FromBase64String%')
ORDER BY starttime DESC
LAST 12 HOURS
```

#### 3. Theo dõi các hành động tạo User hoặc thêm vào nhóm Admin (4720 / 4732 / 4728)
```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS event_time,
       LOGSOURCENAME(logsourceid) AS host,
       QIDNAME(qid) AS event_name,
       username
FROM events
WHERE eventid IN ('4720', '4728', '4732', '4756')
ORDER BY starttime DESC
LAST 7 DAYS
```

#### 4. Săn quét cổng (Port Scan) hoặc Exfiltration trên bảng `flows`
```sql
SELECT sourceip, destinationip,
       UNIQUECOUNT(destinationport) AS unique_ports,
       SUM(sourcebytes) / 1048576 AS mb_sent
FROM flows
GROUP BY sourceip, destinationip
HAVING unique_ports > 20 OR mb_sent > 100
ORDER BY mb_sent DESC
LAST 6 HOURS
```

#### 5. Thống kê Top Event gây nhiễu (Dùng cho SOC Tuning)
```sql
SELECT QIDNAME(qid) AS event_name,
       LOGSOURCENAME(logsourceid) AS log_source,
       COUNT(*) AS total_events
FROM events
GROUP BY qid, logsourceid
ORDER BY total_events DESC
LIMIT 20
LAST 24 HOURS
```

---

## 5. Quy tắc tối ưu truy vấn SIEM (Best Practices)

1. **Thu hẹp thời gian trước (Time Range First):** Luôn giới hạn khoảng thời gian nhỏ nhất có thể (`LAST 1 HOURS`, `-15m`) trước khi mở rộng ra `7 DAYS` hay `30 DAYS`.
2. **Lọc bằng trường đã đánh chỉ mục (Indexed Fields):** Ưu tiên lọc `index`, `sourcetype`, `event.code`, `logsourceid`, `sourceip` trước khi dùng tìm kiếm chuỗi (`*wildcard*` hay `UTF8(payload) ILIKE`).
3. **Tránh Wildcard đầu chuỗi nếu có thể:** `*powershell*` chậm hơn nhiều so với `powershell*`.
4. **Dùng Sigma để chuyển đổi chéo:** Khi viết rule phát hiện, hãy viết chuẩn **Sigma** rồi chuyển đổi sang SPL, KQL, AQL bằng `sigma-cli` hoặc `uncoder.io` để không phải viết tay lại cho từng SIEM.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu chính thống
* **Splunk:** [Splunk Docs – Search Reference (SPL)](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual) & [Splunk Security Content](https://research.splunk.com/).
* **Elastic / ELK:** [Elastic Docs – KQL Syntax](https://www.elastic.co/guide/en/kibana/current/kuery-query.html) & [Elastic Common Schema (ECS) Reference](https://www.elastic.co/guide/en/ecs/current/index.html).
* **IBM QRadar:** [IBM Docs – Ariel Query Language (AQL) Reference](https://www.ibm.com/docs/en/qsip/7.5?topic=language-ariel-query-aql).
* **Công cụ chuyển đổi Query:** [Uncoder.IO (SOC Prime)](https://uncoder.io/) — Chuyển đổi nhanh giữa Sigma, Splunk SPL, Elastic KQL/EQL và QRadar AQL.

### 2. Liên kết chéo trong GitBook
* Tra cứu các mã Event ID dùng trong query tại: [Log Sources & Event IDs](log-sources.md)
* Xem cách đóng gói các query này thành rule phát hiện chuẩn tại: [Detection Rules (Sigma / YARA)](detection-rules.md)
* Xem quy trình xử lý khi query/rule phát ra cảnh báo tại: [Alert Triage Methodology](alert-triage.md)