---
description: >-
  Quy trình Vòng đời Ứng cứu Sự cố An ninh mạng (Incident Response Lifecycle)
  theo chuẩn SANS (PICERL) và NIST SP 800-61, kèm bảng phân loại mức độ nghiêm
  trọng và mẫu báo cáo IR.
---

# Incident Response Playbooks (All-in-One)

**Incident Response (IR)** là quy trình có cấu trúc nhằm phát hiện, cô lập, xử lý và khôi phục hệ thống khi xảy ra sự cố an ninh mạng, đồng thời rút ra bài học để ngăn chặn tái diễn.

***

## 1. Hai khung chuẩn IR phổ biến nhất

Trong thực tế vận hành SOC/IR, hai mô hình **SANS (PICERL — 6 giai đoạn)** và **NIST SP 800-61 (4 giai đoạn)** thường được dùng song song vì bản chất hoàn toàn tương đương nhau:

| Giai đoạn | SANS (PICERL — 6 pha)          | NIST SP 800-61 (4 pha)                  | Mục tiêu cốt lõi                                                                       |
| :-------: | ------------------------------ | --------------------------------------- | -------------------------------------------------------------------------------------- |
|   **1**   | **Preparation** (Chuẩn bị)     | **Preparation**                         | Sẵn sàng công cụ, log, quy trình và con người trước khi sự cố xảy ra.                  |
|   **2**   | **Identification** (Nhận diện) | **Detection & Analysis**                | Xác minh sự cố thật (TP), đánh giá phạm vi ảnh hưởng (Scoping) và mức độ nghiêm trọng. |
|   **3**   | **Containment** (Cô lập)       | **Containment, Eradication & Recovery** | Ngăn chặn mã độc/kẻ tấn công lây lan rộng hơn, bảo toàn bằng chứng.                    |
|   **4**   | **Eradication** (Loại bỏ)      | _(gộp trong pha 3)_                     | Dọn sạch mã độc, persistence, tài khoản backdoor và vá lỗ hổng gốc (Root Cause).       |
|   **5**   | **Recovery** (Khôi phục)       | _(gộp trong pha 3)_                     | Đưa hệ thống sạch trở lại hoạt động và giám sát chặt chẽ sau khôi phục.                |
|   **6**   | **Lessons Learned** (Bài học)  | **Post-Incident Activity**              | Viết báo cáo tổng kết, cập nhật Detection Rule và Playbook.                            |

***

## 2. Chi tiết từng giai đoạn (PICERL Actionable Checklist)

### Pha 1: Preparation (Chuẩn bị)

Chuẩn bị tốt quyết định phần lớn tốc độ ứng cứu khi sự cố thực sự xảy ra.

* **Visibility & Telemetry:** Đảm bảo log trọng yếu (Windows Security, Sysmon, PowerShell 4104, Linux Auditd, Firewall, Proxy, DNS) được đẩy tập trung về SIEM và lưu trữ đủ lâu.
* **Công cụ & Môi trường:** Chuẩn bị sẵn EDR, công cụ thu thập bằng chứng từ xa (Velociraptor, KAPE, Eric Zimmerman Tools), Jumpbox sạch và kênh liên lạc dự phòng (Out-of-Band Communication — dùng khi Email/Chat nội bộ bị xâm nhập).
* **Tài liệu & Phân quyền:** Xây dựng Playbook cho từng kịch bản, danh sách liên hệ khẩn cấp (IT, Pháp chế, Ban lãnh đạo) và phân quyền sẵn cho đội IR (quyền isolate host, disable AD account, block IP).

### Pha 2: Identification / Detection & Analysis (Nhận diện & Phân tích)

* **Xác minh sự cố:** Thực hiện Triage cảnh báo để xác nhận **True Positive** (tham khảo [Alert Triage Methodology](../02-soc-detection/alert-triage.md)).
* **Xác định phạm vi (Scoping):** Trả lời nhanh 4 câu hỏi:
  1. Có bao nhiêu máy tính / máy chủ bị ảnh hưởng?
  2. Tài khoản nào đã bị xâm nhập (đặc biệt là tài khoản Admin/Service)?
  3. Điểm xâm nhập ban đầu (**Patient Zero** / Initial Access) là ở đâu?
  4. Kẻ tấn công đang ở giai đoạn nào của chuỗi tấn công?
* **Thu thập bằng chứng (Evidence Preservation):** Ưu tiên thu thập dữ liệu dễ bay hơi (**Order of Volatility**: RAM -> Network Connections -> Running Processes -> Disk/Event Logs) trước khi tắt máy hoặc xóa file.

### Pha 3: Containment (Cô lập)

* **Cô lập ngắn hạn (Short-term Containment — Thực hiện ngay):**
  * Dùng EDR **Network Isolate** máy bị nhiễm (vẫn giữ kênh điều khiển EDR để điều tra, cắt toàn bộ lưu lượng mạng khác).
  * Vô hiệu hóa (Disable) hoặc đặt lại mật khẩu tài khoản bị lộ, thu hồi toàn bộ phiên đăng nhập (Revoke Sessions / Kerberos TGT).
  * Chặn IP/Domain C2 trên Firewall, Proxy, DNS Sinkhole.
* **Cô lập dài hạn (Long-term Containment):** Dựng hệ thống tạm thời sạch để duy trì nghiệp vụ nếu hệ thống chính cần giữ nguyên hiện trường phục vụ DFIR.
* **Lưu ý quan trọng:** Tránh tắt nguồn đột ngột (Power off) máy đang nhiễm mã độc nếu chưa dump RAM, vì có thể làm mất bằng chứng fileless hoặc khóa giải mã đang nằm trong bộ nhớ.

### Pha 4: Eradication (Loại bỏ triệt để)

Chỉ bắt đầu khi đã nắm rõ toàn bộ phạm vi ảnh hưởng và nguyên nhân gốc (Root Cause).

* Xóa bỏ hoàn toàn mã độc, Web Shell, tài khoản giả mạo và mọi cơ chế **Persistence** (Registry Run Keys, Scheduled Tasks, Services, WMI, Cron, SSH Keys).
* Vá lỗ hổng bị khai thác (Patch hệ điều hành, ứng dụng web, đóng cổng quản trị mở ra Internet).
* Với các máy bị xâm nhập sâu (như Ransomware hoặc Rootkit), biện pháp an toàn nhất thường là **Rebuild / Re-image** từ bản cài sạch thay vì cố gắng xóa tay từng file.

### Pha 5: Recovery (Khôi phục)

* Khôi phục dữ liệu từ bản **Backup sạch** (đã quét kiểm tra không chứa mã độc trước khi đưa vào sử dụng).
* Đổi toàn bộ mật khẩu liên quan (đặc biệt là tài khoản quản trị; nếu Domain bị xâm nhập toàn diện cần thực hiện **Reset mật khẩu `krbtgt` 2 lần** cách nhau ít nhất 10 giờ).
* Đưa hệ thống trở lại môi trường Production từng bước và **giám sát tăng cường** (Enhanced Monitoring) trong vài ngày đến vài tuần để chắc chắn kẻ tấn công không quay lại.

### Pha 6: Lessons Learned (Bài học kinh nghiệm)

Thực hiện họp rút kinh nghiệm (Post-Mortem) trong vòng **1–2 tuần** sau khi đóng sự cố, theo tinh thần **Blameless** (tập trung sửa quy trình và hệ thống, không đổ lỗi cá nhân):

* Hoàn thiện báo cáo sự cố (Incident Report) kèm dòng thời gian chi tiết (Timeline).
* Chuyển hóa các IOC và hành vi (TTPs) vừa phát hiện thành **Sigma / YARA / SIEM Rule** mới.
* Cập nhật lại Playbook và khắc phục các lỗ hổng về Visibility (nơi thiếu log) đã lộ ra trong quá trình điều tra.

***

## 3. Phân loại Mức độ Nghiêm trọng (Severity Matrix)

_Lưu ý: Thời gian phản hồi (SLA) dưới đây là mức tham khảo phổ biến trong các SOC doanh nghiệp và có thể điều chỉnh tùy theo quy định nội bộ._

| Mức độ | Phân loại    | Ví dụ điển hình                                                                                                                    | SLA phản hồi tham khảo |
| :----: | ------------ | ---------------------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| **P1** | **Critical** | Ransomware đang lây lan, xâm nhập Domain Controller / Database chính, rò rỉ dữ liệu khách hàng quy mô lớn.                         | 15 phút (Xử lý 24/7)   |
| **P2** | **High**     | Xác nhận mã độc/C2 trên 1 máy trạm nội bộ, xâm nhập tài khoản Admin, Web Shell trên máy chủ Internet-facing.                       | 30 phút – 1 giờ        |
| **P3** | **Medium**   | Phishing có người dùng click nhưng chưa bị cài mã độc, Brute-force chưa thành công nhưng cường độ cao, vi phạm chính sách bảo mật. | 2 – 4 giờ              |
| **P4** | **Low**      | Quét cổng từ Internet bị Firewall chặn, PUP/Adware đơn lẻ đã bị AV tự động cách ly.                                                | Trong ngày làm việc    |

***

## 4. Phân vai trong đội Ứng cứu Sự cố (IR Roles)

* **Incident Commander (IR Lead):** Điều phối chung, phân công nhiệm vụ, quyết định các hành động tác động lớn (như cắt mạng phân vùng, tắt server) và báo cáo lãnh đạo.
* **SOC / IR Analyst:** Triage, truy vấn SIEM/EDR, mở rộng phạm vi (Scoping), trích xuất IOC và thực thi Playbook.
* **DFIR Specialist:** Thu thập bằng chứng chuyên sâu (RAM, Disk, Registry, PCAP), phân tích mã độc và dựng Timeline chi tiết.
* **IT / System & Network Ops:** Hỗ trợ thực thi kỹ thuật hạ tầng (chặn Firewall, cô lập VLAN, vá lỗ hổng, khôi phục Backup).
* **Legal / PR / Management:** Xử lý nghĩa vụ báo cáo cơ quan quản lý, thông báo khách hàng và truyền thông khủng hoảng (khi có rò rỉ dữ liệu).

***

## 5. Mẫu Báo cáo Sự cố nhanh (Incident Report Template)

```markdown
# Incident Report: [Mã sự cố - Tên ngắn gọn]

## 1. Tóm tắt điều hành (Executive Summary)
- **Mức độ nghiêm trọng:** [P1 / P2 / P3 / P4]
- **Thời gian phát hiện / Đóng sự cố:** [Timestamp]
- **Tác động chính:** [Hệ thống bị ảnh hưởng, có rò rỉ dữ liệu hay gián đoạn dịch vụ không?]
- **Nguyên nhân gốc (Root Cause):** [VD: Phishing email / Lỗ hổng CVE-xxxx / Lộ mật khẩu VPN]

## 2. Dòng thời gian sự cố (Incident Timeline - UTC/+7)
| Thời gian | Sự kiện | Nguồn bằng chứng |
| :--- | :--- | :--- |
| YYYY-MM-DD HH:MM | [Mô tả sự kiện] | [SIEM / EDR / Firewall] |

## 3. Phân tích kỹ thuật & Chỉ dấu (IOCs & TTPs)
- **MITRE ATT&CK:** [VD: T1566.001, T1059.001, T1021.002]
- **Hosts / Users bị ảnh hưởng:** [Danh sách]
- **IOCs (IP / Domain / Hash):** [Danh sách đã defang, VD: `185[.]x[.]x[.]x`]

## 4. Các hành động đã thực hiện
- **Containment:** [...]
- **Eradication:** [...]
- **Recovery:** [...]

## 5. Đề xuất cải thiện (Action Items / Lessons Learned)
- [ ] [Cập nhật rule phát hiện mới trên SIEM/EDR]
- [ ] [Vá lỗ hổng / Bật MFA / Siết phân quyền]
```

***

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu chính thống

* **NIST IR Guide:** [NIST SP 800-61 Rev. 2 – Computer Security Incident Handling Guide](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final) (và bản cập nhật Rev. 3 gắn kết với NIST CSF 2.0).
* **SANS Incident Handler's Handbook:** [SANS Institute – Incident Handler's Handbook (PICERL)](https://www.sans.org/white-papers/33901/).
* **Playbook cộng đồng:** [IncidentResponse.com](https://www.incidentresponse.com/) & [CISA Cybersecurity Incident & Vulnerability Response Playbooks](https://www.cisa.gov/resources-tools/resources/incident-response-playbooks).

### 2. Liên kết chéo trong GitBook

* [Playbook: Phishing](../../03-incident-response/pb-phishing.md)
* [Playbook: Brute-force & Account Compromise](../../03-incident-response/pb-bruteforce.md)
* [Playbook: Malware / Ransomware](../../03-incident-response/pb-malware.md)
* [Playbook: Web Attack](../../03-incident-response/pb-web-attack.md)
* [Windows Disk & Artifact Forensics](../04-dfir/windows-artifacts.md)
