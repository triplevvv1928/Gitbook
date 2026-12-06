---
description: Quy trình phân loại, làm giàu dữ liệu (Enrichment), đánh giá mức độ ưu tiên và leo thang cảnh báo (Alert Triage) chuẩn thực chiến cho SOC Analyst (Tier 1 & Tier 2).
---

# Alert Triage Methodology

**Alert Triage** là bước phân loại và xác minh ban đầu khi SIEM/EDR phát sinh cảnh báo. Mục tiêu của Triage là nhanh chóng trả lời 3 câu hỏi cốt lõi: **Cảnh báo này là thật hay giả?** — **Mức độ nghiêm trọng ra sao?** — **Cần đóng ticket, tinh chỉnh rule hay leo thang ứng cứu (Escalate) ngay?**

---

## 1. Quy trình Alert Triage 5 bước (Standard Workflow)

```text
[1. Context] -> [2. Enrichment] -> [3. Scope & Timeline] -> [4. Verdict] -> [5. Action / Escalate]
```

### Bước 1: Đọc hiểu ngữ cảnh cảnh báo (Initial Context — 5W1H)
Trước khi vội kết luận, hãy thu thập đủ các trường cơ bản từ alert:
* **Who:** Tài khoản (`User`), máy tính (`Hostname`), phòng ban/vai trò (User thường, IT Admin, hay Executive?).
* **What:** Hành vi gì vừa xảy ra? (Chạy tiến trình gì, lệnh gì, kết nối đi đâu, file hash nào?).
* **When:** Thời điểm xảy ra (trong hay ngoài giờ hành chính? có trùng lịch bảo trì/quét lỗ hổng không?).
* **Where:** Nguồn (`Source IP/Host`) và Đích (`Destination IP/Host`, máy chủ quan trọng hay máy trạm thường?).
* **How:** Chuỗi tiến trình cha-con (`Parent -> Child`), nguồn gốc file (tải từ trình duyệt, email hay USB?).

### Bước 2: Làm giàu dữ liệu (Enrichment & Threat Intel)
Kiểm tra các chỉ dấu (IOCs) qua nguồn nội bộ và bên ngoài:
* **IP / Domain / URL:** Kiểm tra độ uy tín trên VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise (lọc nhiễu scanner Internet), Whois (domain mới tạo < 30 ngày rất đáng ngờ).
* **File Hash / Binary:** Kiểm tra chữ ký số (Signed by Microsoft/Vendor uy tín?), đường dẫn chạy chuẩn, tra cứu VirusTotal / MalwareBazaar / Hybrid Analysis.
* **Nội bộ (Asset & User Context):** Kiểm tra CMDB/AD xem máy đó có phải server chạy tool quản trị, vulnerability scanner hay tài khoản service hợp lệ không.

### Bước 3: Mở rộng phạm vi & Dựng dòng thời gian (Scoping & Pivoting)
Không bao giờ chỉ nhìn đúng 1 dòng log của cảnh báo. Hãy mở rộng khung thời gian **±15 đến 30 phút** xung quanh sự kiện:
* **Trước cảnh báo:** User vừa mở email/link gì? Có đăng nhập bất thường nào trước đó không?
* **Sau cảnh báo:** Tiến trình đó có tạo kết nối mạng (Sysmon ID 3), truy vấn DNS (Sysmon ID 22), thả file mới (Sysmon ID 11) hay tạo Persistence (Registry/Scheduled Task) không?
* **Chiều ngang (Horizontal Scope):** Có máy tính hoặc tài khoản nào khác trong tổ chức cũng xuất hiện cùng IOC (IP, Domain, Hash, CommandLine) này không?

### Bước 4: Đưa ra kết luận (Verdict Classification)

| Kết luận (Verdict) | Ý nghĩa | Hành động tương ứng |
| :--- | :--- | :--- |
| **True Positive (TP) — Malicious** | Hành vi tấn công / mã độc thực sự. | **Escalate ngay** lên Tier 2 / IR, kích hoạt Playbook, cô lập (Contain) nếu đủ thẩm quyền. |
| **Benign True Positive (BTP)** | Rule hoạt động đúng (phát hiện đúng hành vi đó), nhưng do người dùng/IT thực hiện hợp pháp (VD: Pentest, Admin chạy script quản trị). | Xác nhận lại với chủ sở hữu/IT (qua kênh chính thức), lưu bằng chứng xác nhận, đóng ticket. |
| **False Positive (FP)** | Rule nhận diện sai do logic quá rộng hoặc lỗi parser log. | Đóng ticket và tạo yêu cầu **Tuning Rule** cho Detection Engineering. |

### Bước 5: Hành động & Ghi chép (Action & Documentation)
* Ghi lại đầy đủ bằng chứng, câu query đã chạy, kết quả Enrichment và lý do kết luận vào ticket (SOAR/Case Management).
* Nếu là **TP**, bàn giao (Handover) ngắn gọn, rõ ràng cho đội IR kèm danh sách Host/User/IOC đã xác định.

---

## 2. Checklist Triage nhanh theo 4 nhóm cảnh báo phổ biến

### 2.1. Cảnh báo Endpoint / Process Execution (EDR / Sysmon)
* Kiểm tra **Parent Process** -> **Child Process** (VD: `winword.exe` -> `powershell.exe` là dấu hiệu rất mạnh).
* Giải mã toàn bộ chuỗi obfuscation (Base64, URL encode, XOR) trong `CommandLine`.
* Kiểm tra đường dẫn file (`C:\Windows\System32\` vs `C:\Users\Public\` / `C:\Temp\`).
* Xem các sự kiện đi kèm của cùng `ProcessGuid`: Network, DNS, File Creation, Registry.

### 2.2. Cảnh báo Xác thực (Brute-force / Impossible Travel / Suspicious Login)
* Kiểm tra **Logon Type** (`3`, `10`, `9`...) và **Status/SubStatus** (sai pass hay user không tồn tại?).
* Kiểm tra có sự kiện **đăng nhập thành công (`4624`)** nối tiếp sau chuỗi thất bại (`4625`) không.
* Kiểm tra IP nguồn: IP nội bộ, VPN công ty, hay IP nước ngoài / Tor / Residential Proxy?
* Kiểm tra tài khoản mục tiêu có bật **MFA** không và có hành động bất thường sau khi đăng nhập (tạo rule forward mail, thêm user vào nhóm Admin) không.

### 2.3. Cảnh báo Mạng (C2 Beaconing / DNS Tunneling / Exfiltration)
* Xác định tiến trình nào trên Endpoint tạo ra kết nối đó (đối chiếu qua EDR hoặc Sysmon Event ID 3/22).
* Kiểm tra chu kỳ kết nối (Beaconing đều đặn?), tỷ lệ `bytes_out / bytes_in` và tổng dung lượng đẩy ra ngoài.
* Kiểm tra `User-Agent`, HTTP Method (`POST` lặp lại), và chứng chỉ TLS (Self-signed, mới cấp).

### 2.4. Cảnh báo Email / Phishing
* Kiểm tra Header: `Return-Path`, `Reply-To`, kết quả xác thực `SPF / DKIM / DMARC`, IP gửi gốc.
* Kiểm tra URL (đã qua rút gọn link hay redirect?) và file đính kèm (`.html`, `.iso`, `.lnk`, `.zip`, Office có Macro) trong Sandbox.
* **Quan trọng nhất:** Kiểm tra Proxy/EDR xem user **đã click vào link hoặc mở file đính kèm chưa**, và có bao nhiêu người khác trong công ty nhận cùng email này.

---

## 3. Tiêu chí Leo thang khẩn cấp (Escalation Criteria)

Cần **Escalate ngay lập tức** lên Tier 2 / Incident Response (không chờ đợi) khi gặp bất kỳ dấu hiệu nào sau đây:

1. **Xâm nhập đã xác nhận trên tài sản trọng yếu (Crown Jewels):** Domain Controller, máy chủ Database, Backup Server, Firewall/VPN Gateway, hoặc tài khoản Domain Admin.
2. **Dấu hiệu hành vi hậu khai thác (Post-Exploitation):**
   * Đọc/dump bộ nhớ `lsass.exe` hoặc trích xuất `NTDS.dit` / `SAM`.
   * Vô hiệu hóa AV/EDR hoặc xóa Event Log (`1102`, `104`).
   * Xóa Volume Shadow Copies (`vssadmin delete shadows`) — dấu hiệu tiền Ransomware.
   * Di chuyển ngang (Lateral Movement) sang nhiều máy khác nhau.
3. **Phạm vi lây lan rộng:** Cùng một mã độc/C2 xuất hiện trên từ 2 máy trở lên.
4. **Dấu hiệu rò rỉ dữ liệu (Exfiltration):** Nén dữ liệu nhạy cảm hàng loạt và đẩy ra IP/Cloud lạ.

---

## 4. Mẫu ghi chú điều tra chuẩn (Investigation Notes Template)

Dùng mẫu này để ghi vào Ticket/Case Management nhằm đảm bảo bàn giao rõ ràng giữa các ca trực SOC:

```markdown
### 1. Tóm tắt cảnh báo (Alert Summary)
- **Alert Name:** [Tên Rule / Cảnh báo]
- **Time (UTC/+7):** [Thời gian xảy ra]
- **Host / User:** [Hostname] | [Username] | [IP nội bộ]
- **MITRE ATT&CK:** [VD: T1059.001 - PowerShell]

### 2. Phân tích & Bằng chứng (Analysis & Evidence)
- **Process / Activity:** [Mô tả chuỗi Parent -> Child, CommandLine hoặc hành vi mạng]
- **Enrichment (CTI):** [Kết quả check VirusTotal, AbuseIPDB, Asset Owner...]
- **Scoping:** [Đã kiểm tra ±30 phút và các máy khác chưa? Kết quả thế nào?]

### 3. Kết luận & Hành động (Verdict & Actions)
- **Verdict:** [True Positive / Benign True Positive / False Positive]
- **Actions Taken:** [VD: Đã liên hệ user xác nhận / Đã isolate host / Đã block IP]
- **Next Steps / Recommendations:** [VD: Escalate lên IR / Đề xuất tuning rule loại trừ...]
```

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu & Công cụ hỗ trợ Triage
* **CTI & Enrichment miễn phí:** [VirusTotal](https://www.virustotal.com/), [AbuseIPDB](https://www.abuseipdb.com/), [GreyNoise](https://viz.greynoise.io/), [AlienVault OTX](https://otx.alienvault.com/), [URLScan.io](https://urlscan.io/).
* **Giải mã nhanh (Decoding):** [CyberChef (GCHQ)](https://gchq.github.io/CyberChef/) — Công cụ không thể thiếu để giải mã Base64, Hex, URL, Gzip trong CommandLine.
* **Khung vận hành SOC:** [MITRE – Ten Strategies of a World-Class Cybersecurity Operations Center](https://www.mitre.org/news-insights/publication/11-strategies-world-class-cybersecurity-operations-center).

### 2. Liên kết chéo trong GitBook
* Tra cứu các mã Event ID khi Triage tại: [Log Sources & Event IDs](log-sources.md)
* Lấy mẫu truy vấn để Scoping trên SIEM tại: [SIEM Query Cheatsheet](siem-queries.md)
* Chuyển sang xử lý khi xác nhận True Positive tại: [IR Lifecycle](../03-incident-response/ir-lifecycle.md)