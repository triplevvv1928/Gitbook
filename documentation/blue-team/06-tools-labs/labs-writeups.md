---
description: "Hướng dẫn thiết lập Blue Team Home Lab (SOC, Detection & DFIR), danh sách nền tảng thực hành trực tuyến uy tín và mẫu Write-up chuẩn để lưu trữ quá trình thực chiến."
---

# Home Lab & Write-ups

Tài liệu hướng dẫn xây dựng môi trường **Home Lab** gọn nhẹ để thực hành SOC, Detection Engineering và DFIR, kèm danh sách nền tảng luyện tập trực tuyến và mẫu **Write-up** chuẩn để lưu trữ kiến thức sau mỗi bài thực hành.

---

## 1. Kiến trúc Blue Team Home Lab cơ bản

Một Home Lab hiệu quả không cần cấu hình quá nặng — chỉ cần mô phỏng đúng luồng: **Giả lập tấn công -> Sinh Log/Artifact -> Thu thập & Phát hiện -> Điều tra DFIR**.

```text
[ Host-Only / Internal Network: 192.168.56.0/24 ]
        │
        ├── 1. Windows Victim (Windows 10/11 VM)
        │      • Cài Sysmon (SwiftOnSecurity / Olaf Hartong config)
        │      • Bật PowerShell Script Block Logging (4104)
        │      • Cài Wazuh Agent / Elastic Agent (đẩy log về SIEM)
        │      • Bộ công cụ: KAPE, Eric Zimmerman Tools, Atomic Red Team
        │
        ├── 2. SIEM / Management Server (Ubuntu Server VM)
        │      • Wazuh (All-in-One) hoặc Elastic Stack (ELK)
        │      • (Tùy chọn) Velociraptor Server, n8n / Shuffle SOAR
        │
        └── 3. Attacker / Analysis VM (Kali Linux hoặc REMnux / SIFT)
               • Giả lập tấn công (Nmap, Impacket, Sliver/Metasploit)
               • Phân tích DFIR (Volatility 3, Plaso, Wireshark, Zeek)
```

### Cấu hình tham khảo (Chạy ổn định trên máy 16GB–32GB RAM)

| Máy ảo (VM) | Hệ điều hành | RAM tối thiểu | Ổ cứng | Vai trò |
| :--- | :--- | :---: | :---: | :--- |
| **Victim / DFIR Lab** | Windows 10 / 11 | 4 GB | 50 GB | Chạy Atomic Red Team, sinh artifact, thực hành KAPE & EZ Tools. |
| **SIEM Server** | Ubuntu Server 22.04/24.04 | 4–8 GB | 60 GB | Chạy Wazuh / ELK để nhận log, viết query và kiểm thử Sigma Rule. |
| **Analysis / Attacker** | SIFT / REMnux / Kali | 4 GB | 40 GB | Phân tích RAM/PCAP/Timeline hoặc giả lập tấn công. |

---

## 2. Checklist dựng nhanh Lab Windows DFIR & Detection (Trong 30 phút)

1. **Cô lập mạng:** Cấu hình card mạng VM ở chế độ **Host-Only** (hoặc NAT khi tải công cụ, sau đó chuyển về Host-Only trước khi chạy mẫu mã độc/tấn công).
2. **Bật Telemetry cốt lõi trên Windows Victim:**
   * Cài **Sysmon** với file cấu hình chuẩn cộng đồng (`sysmon64.exe -accepteula -i sysmonconfig-export.xml`).
   * Bật **Command Line in Process Creation Events** (Event ID `4688`) và **PowerShell Script Block Logging** (Event ID `4104`) qua Group Policy (`gpedit.msc`).
3. **Chụp Baseline Snapshot:** Tạo một bản Snapshot sạch ngay sau khi cài xong công cụ để dễ dàng **Revert** sau mỗi bài tập.
4. **Kiểm chứng nhanh (Smoke Test):**
   * Chạy 1 bài kiểm thử nhẹ từ **Atomic Red Team** (VD: `T1059.001` PowerShell hoặc `T1053.005` Scheduled Task).
   * Kiểm tra log nổ trên SIEM hoặc trích xuất `$MFT` / `Prefetch` bằng `MFTECmd` / `PECmd` để xác nhận toàn bộ pipeline hoạt động.

---

## 3. Nền tảng thực hành Blue Team & DFIR uy tín

| Nền tảng | Trọng tâm chính | Phù hợp cho |
| :--- | :--- | :--- |
| **Hack The Box (Sherlocks & CDSA)** | DFIR, Memory Forensics, Event Logs, PCAP, Incident Response | Luyện tập điều tra thực chiến và thi chứng chỉ Blue Team. |
| **CyberDefenders** | SOC, DFIR, Threat Hunting, Malware Analysis, Network Forensics | Nhiều bài lab miễn phí chất lượng cao (PCAP, Disk, RAM, SIEM). |
| **Blue Team Labs Online (BTLO)** | SOC Triage, Splunk/ELK, Phishing, DFIR | Giao diện thân thiện, bài tập bám sát ca trực SOC thực tế. |
| **LetsDefend** | Mô phỏng SOC Tier 1/2 (SIEM, EDR, Playbook, Case Management) | Thực hành quy trình Alert Triage và xử lý Playbook hàng ngày. |
| **Malware-Traffic-Analysis.net** | Phân tích PCAP thực tế (Phishing, C2, Ransomware) | Rèn luyện kỹ năng Wireshark, TShark và Zeek. |

---

## 4. Mẫu Write-up chuẩn (DFIR / SOC Lab Template)

Lưu lại mỗi bài lab đã giải theo cấu trúc chuẩn dưới đây giúp bạn củng cố tư duy điều tra và dễ dàng tra cứu lại khi đi làm hoặc phỏng vấn:

```markdown
# Write-up: [Tên bài Lab / Challenge]

- **Nền tảng:** [HTB Sherlocks / CyberDefenders / BTLO / Home Lab]
- **Chủ đề:** [VD: Windows Forensics, Memory Analysis, PCAP, SIEM]
- **Độ khó:** [Easy / Medium / Hard]
- **MITRE ATT&CK:** [VD: T1566.001, T1059.001, T1003.001]

## 1. Bối cảnh sự cố (Scenario)
> Tóm tắt ngắn gọn tình huống và mục tiêu điều tra của bài lab.

## 2. Công cụ sử dụng (Tools Used)
- [VD: Volatility 3, Wireshark, Eric Zimmerman Tools (PECmd, MFTECmd), CyberChef]

## 3. Quá trình điều tra (Investigation Steps)
### Bước 1: [Tên bước — VD: Xác định Initial Access]
- **Hành động / Lệnh đã chạy:**
  ```bash
  # Dán lệnh hoặc query SIEM đã dùng
  ```
- **Phát hiện:** [Mô tả bằng chứng tìm được, mốc thời gian UTC]

### Bước 2: [Tên bước — VD: Truy vết Persistence & C2]
- ...

## 4. Dòng thời gian tóm tắt (Attack Timeline)
| Thời gian (UTC) | Hành vi | Bằng chứng / Artifact |
| :--- | :--- | :--- |
| YYYY-MM-DD HH:MM:SS | [Mô tả] | [Prefetch / Sysmon 1 / PCAP] |

## 5. Danh sách IOCs (Đã Defang)
- **IP / Domain:** `185[.]x[.]x[.]x`, `evil[.]example[.]com`
- **File Hash (SHA256):** `...`
- **Persistence / Artifact:** `HKCU\...\Run\Updater`

## 6. Bài học rút ra (Key Takeaways)
- Ghi lại 2–3 kỹ thuật mới học được hoặc câu lệnh hay dùng để áp dụng cho thực tế.
```

---

## 5. Mục lục Write-ups cá nhân (Cập nhật dần)

* `[ ]` **Lab 01:** *(Thêm link bài Write-up đầu tiên của bạn tại đây)*
* `[ ]` **Lab 02:** *(Thêm link bài Write-up tiếp theo tại đây)*

---

## Liên kết chéo trong GitBook
* Xem danh sách đầy đủ công cụ cài cho Home Lab tại: [Blue Team Toolkit](toolkit.md)
* Xem cách kết nối Home Lab với workflow tự động hóa tại: [SOAR & Automation](automation.md)
* Xem quy trình phân tích các Windows Artifacts sinh ra trong Lab tại: [Windows Disk & Artifact Forensics](../04-dfir/windows-artifacts.md)