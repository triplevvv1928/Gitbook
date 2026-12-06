---
description: Tổng hợp các khung chuẩn bảo mật cốt lõi dành cho Blue Team: MITRE ATT&CK, Cyber Kill Chain, Pyramid of Pain, Diamond Model và NIST IR Lifecycle.
---

# MITRE ATT&CK & Security Frameworks

Tài liệu tổng hợp các khung chuẩn (Frameworks) và mô hình tư duy cốt lõi giúp Blue Team (SOC, Detection Engineering, IR, Threat Hunting) chuẩn hóa ngôn ngữ mô tả tấn công, đánh giá độ phủ phát hiện (Detection Coverage) và xây dựng giả thuyết điều tra bài bản.

---

## 1. MITRE ATT&CK Framework

**MITRE ATT&CK** (*Adversarial Tactics, Techniques, and Common Knowledge*) là cơ sở tri thức chuẩn ngành mô tả hành vi thực tế của kẻ tấn công dựa trên các quan sát ngoài thực địa.

### 1.1. Cấu trúc phân cấp (TTPs)
* **Tactics (Chiến thuật — "Tại sao?"):** Mục tiêu kỹ thuật mà kẻ tấn công muốn đạt được (ví dụ: `TA0006` — Credential Access).
* **Techniques (Kỹ thuật — "Bằng cách nào?"):** Phương pháp thực hiện chiến thuật đó (ví dụ: `T1003` — OS Credential Dumping).
* **Sub-techniques (Kỹ thuật con):** Chi tiết cụ thể hơn của kỹ thuật (ví dụ: `T1003.001` — LSASS Memory).
* **Procedures (Quy trình thực thi):** Cách một nhóm APT hoặc công cụ cụ thể triển khai kỹ thuật đó (ví dụ: dùng `procdump.exe -ma lsass.exe`).

### 1.2. 14 Tactics trong MITRE ATT&CK Enterprise Matrix

| Mã | Tactic (Chiến thuật) | Mục tiêu của Attacker | Trọng tâm giám sát của Blue Team |
| :---: | :--- | :--- | :--- |
| `TA0043` | **Reconnaissance** | Thu thập thông tin mục tiêu trước khi tấn công. | External Attack Surface, Web/DNS scan, Threat Intel. |
| `TA0042` | **Resource Development** | Chuẩn bị hạ tầng (mua domain, tạo C2, thuê VPS). | CTI, giám sát domain giả mạo (Typosquatting). |
| `TA0001` | **Initial Access** | Xâm nhập lần đầu vào hệ thống (Phishing, Exploit). | Email Gateway, WAF, VPN/RDP logs, Endpoint EDR. |
| `TA0002` | **Execution** | Chạy mã độc hoặc lệnh trên máy nạn nhân. | Sysmon Event ID 1, PowerShell (4104), Command-line logging. |
| `TA0003` | **Persistence** | Duy trì quyền truy cập sau khi khởi động lại. | Registry Run Keys, Services (7045), Scheduled Tasks (4698), Cron. |
| `TA0004` | **Privilege Escalation** | Nâng quyền lên Admin / `SYSTEM` / `root`. | UAC bypass, Token manipulation, SUID/Sudo logs. |
| `TA0005` | **Defense Evasion** | Né tránh AV/EDR, xóa log, giả mạo tiến trình. | Clearing Event Logs (1102/104), Process Injection, Timestomping. |
| `TA0006` | **Credential Access** | Đánh cắp mật khẩu, hash, ticket. | Truy cập `lsass.exe` (Sysmon 10), Kerberoasting (4769), Brute-force. |
| `TA0007` | **Discovery** | Do thám nội bộ (mạng, user, AD, phần mềm). | Lệnh `whoami`, `nltest`, `net user`, BloodHound/LDAP queries. |
| `TA0008` | **Lateral Movement** | Di chuyển sang các máy khác trong mạng nội bộ. | Logon Type 3/10 (4624), SMB (445), WinRM, PsExec, RDP. |
| `TA0009` | **Collection** | Gom dữ liệu mục tiêu (nén file, chụp màn hình). | Nén file hàng loạt (`7z`, `rar`) ở thư mục tạm, truy cập share lạ. |
| `TA0011` | **Command & Control** | Giao tiếp điều khiển giữa máy nhiễm và server C2. | DNS/HTTP Beaconing, TLS JA3/JA4, Proxy & Firewall logs. |
| `TA0010` | **Exfiltration** | Tuồn dữ liệu ra khỏi tổ chức. | Lưu lượng `bytes_out` bất thường, DNS Tunneling, Cloud storage lạ. |
| `TA0040` | **Impact** | Phá hoại, mã hóa dữ liệu (Ransomware), làm gián đoạn. | Xóa Shadow Copies (`vssadmin`), mã hóa file hàng loạt, DDoS. |

### 1.3. Cách Blue Team ứng dụng MITRE ATT&CK
1. **Alert & Rule Mapping:** Gắn mã kỹ thuật (như `T1059.001`) vào mọi Sigma/SIEM rule và Playbook để dễ tra cứu chéo.
2. **Gap Analysis (Đánh giá độ phủ):** Dùng **ATT&CK Navigator** tô màu các kỹ thuật đã có rule phát hiện để nhìn rõ lỗ hổng phòng thủ.
3. **Threat Hunting:** Chọn một kỹ thuật phổ biến của nhóm APT nhắm vào ngành của mình để đặt giả thuyết săn mối đe dọa.

---

## 2. Pyramid of Pain (Kim tự tháp Đau đớn)

Mô hình của David Bianco minh họa mức độ "đau đớn" (khó khăn) mà kẻ tấn công gặp phải nếu Blue Team chặn hoặc phát hiện được từng loại chỉ dấu (IOC):

```text
                  /\
                 /  \        6. TTPs (Tough!)          <- Hành vi cốt lõi (MITRE ATT&CK)
                /----\
               /      \      5. Tools (Challenging)    <- Mimikatz, Cobalt Strike, Sliver
              /--------\
             /          \    4. Network/Host Artifacts <- User-Agent, Registry Key, Mutex
            /------------\
           /              \  3. Domain Names (Simple)  <- C2 Domain
          /----------------\
         /                  \ 2. IP Addresses (Easy)   <- C2 IP
        /--------------------\
       /                      \ 1. Hash Values (Trivial) <- MD5 / SHA256
      /------------------------\
```

* **Tầng đáy (Hash, IP, Domain):** Dễ phát hiện và dễ block, nhưng kẻ tấn công cũng đổi được trong vài giây (chỉ cần thêm 1 byte vào file là đổi hash, đổi VPS là đổi IP).
* **Tầng đỉnh (Artifacts, Tools, TTPs):** Khó viết rule hơn nhưng mang lại giá trị phòng thủ bền vững nhất. Nếu phát hiện được **hành vi (TTPs)**, kẻ tấn công buộc phải viết lại toàn bộ cách tấn công.

---

## 3. Cyber Kill Chain (Lockheed Martin)

Mô hình tuyến tính gồm **7 giai đoạn** của một cuộc tấn công mạng, thường dùng để giải thích chuỗi sự kiện cho cấp quản lý và xác định điểm cắt đứt (Break the Chain):

1. **Reconnaissance** (Do thám)
2. **Weaponization** (Vũ khí hóa — đóng gói exploit + payload)
3. **Delivery** (Phát tán — gửi email phishing, USB, web drive-by)
4. **Exploitation** (Khai thác lỗ hổng)
5. **Installation** (Cài đặt mã độc / Persistence)
6. **Command & Control (C2)** (Thiết lập kênh điều khiển)
7. **Actions on Objectives** (Thực hiện mục tiêu cuối: đánh cắp dữ liệu, mã hóa)

> **So sánh nhanh:** Cyber Kill Chain mạnh về góc nhìn **tổng thể theo dòng thời gian** (từ ngoài vào trong), còn **MITRE ATT&CK** đi sâu vào chi tiết **hành vi kỹ thuật bên trong hệ thống** (không bắt buộc theo thứ tự tuyến tính).

---

## 4. Diamond Model of Intrusion Analysis

Mô hình dùng trong **Incident Response** và **CTI** để phân tích mối quan hệ giữa 4 đỉnh của một sự cố, giúp điều tra viên mở rộng phạm vi truy vết (Pivoting):

* **Adversary (Kẻ tấn công):** Ai đứng sau? (Nhóm APT, Ransomware group, Insider).
* **Capability (Năng lực/Công cụ):** Dùng mã độc, exploit, hay kỹ thuật gì?
* **Infrastructure (Hạ tầng):** Dùng IP, Domain, Email server, chứng chỉ SSL nào?
* **Victim (Nạn nhân):** Máy chủ, tài khoản, phòng ban hoặc tài sản nào bị nhắm tới?

*Ví dụ Pivoting:* Từ một **Victim** bị nhiễm -> tìm ra file mã độc (**Capability**) -> trích xuất C2 IP (**Infrastructure**) -> tìm thêm các máy **Victim** khác trong mạng cũng kết nối tới IP đó.

---

## 5. NIST Incident Response Lifecycle (SP 800-61)

Khung quy trình chuẩn cho hoạt động Ứng cứu sự cố gồm 4 pha lặp lại:

1. **Preparation (Chuẩn bị):** Bật log (Sysmon, Auditd), chuẩn bị công cụ, xây dựng Playbook và kênh liên lạc.
2. **Detection & Analysis (Phát hiện & Phân tích):** Triage alert, xác định phạm vi ảnh hưởng (Scoping), phân tích IOC/Artifact.
3. **Containment, Eradication & Recovery (Cô lập, Loại bỏ & Khôi phục):** Cách ly máy nhiễm, xóa persistence/mã độc, vá lỗ hổng và đưa hệ thống hoạt động lại.
4. **Post-Incident Activity (Bài học kinh nghiệm):** Viết báo cáo IR, cập nhật rule phát hiện mới để không lặp lại sự cố tương tự.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu chính thống
* **MITRE ATT&CK:** [MITRE ATT&CK Enterprise Matrix](https://attack.mitre.org/matrices/enterprise/) & công cụ [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
* **Cyber Kill Chain:** [Lockheed Martin – The Cyber Kill Chain](https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html).
* **Incident Response:** [NIST SP 800-61 – Computer Security Incident Handling Guide](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final).
* **Diamond Model:** [The Diamond Model of Intrusion Analysis (Caltagirone et al.)](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf).

### 2. Liên kết chéo trong GitBook
* Xem chi tiết cách viết rule theo hành vi (TTPs) tại: [Detection Rules (Sigma / YARA)](../02-soc-detection/detection-rules.md)
* Xem quy trình ứng cứu sự cố chi tiết tại: [IR Lifecycle](../03-incident-response/ir-lifecycle.md)
* Xem cách đặt giả thuyết săn mối đe dọa theo MITRE tại: [Threat Hunting Hypotheses](../05-hunting-cti/hunting-hypotheses.md)