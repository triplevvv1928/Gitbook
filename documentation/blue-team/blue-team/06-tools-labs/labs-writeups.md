---
description: "Hướng dẫn thiết lập Blue Team Home Lab (SOC, Detection & DFIR), cấu hình Telemetry chi tiết, danh sách nền tảng thực hành trực tuyến, kho Dataset mẫu và Template Write-up chuẩn."
---

# Home Lab & Write-ups

Tài liệu hướng dẫn xây dựng môi trường **Home Lab** thực chiến cho SOC, Detection Engineering và DFIR, kèm danh sách nền tảng luyện tập, kho dữ liệu mẫu (Datasets) và **Template Write-up chuẩn** để lưu trữ tri thức sau mỗi bài thực hành.

---

## 1. Kiến trúc Blue Team Home Lab

Một Home Lab hiệu quả mô phỏng trọn vẹn luồng tác chiến thực tế: **Giả lập tấn công -> Sinh Telemetry/Artifact -> Thu thập về SIEM -> Phát hiện & Điều tra DFIR**.

```text
[ Mạng cô lập Host-Only / Internal: 192.168.56.0/24 ]
        │
        ├── 1. Windows Victim / DFIR Lab (Windows 10/11)
        │      • Telemetry: Sysmon + Audit Policy + PowerShell 4104
        │      • Agent: Wazuh Agent / Elastic Agent (đẩy log về SIEM)
        │      • DFIR & Attack Sim: KAPE, Eric Zimmerman Tools, Atomic Red Team
        │
        ├── 2. SIEM & Automation Server (Ubuntu Server 22.04/24.04)
        │      • SIEM: Wazuh (All-in-One) hoặc Elastic Stack (ELK)
        │      • NSM / SOAR (Tùy chọn): Zeek, Suricata, Velociraptor, n8n / Shuffle
        │
        └── 3. Analysis / Attacker VM (SIFT / REMnux / Kali Linux)
               • DFIR & Malware: Volatility 3, Plaso, Wireshark, TShark, FLOSS
               • Red Team Sim: Nmap, Impacket, Sliver / Metasploit
```

### Cấu hình tài nguyên khuyến nghị (Cho máy Host 16GB–32GB RAM)

| Máy ảo (VM) | Hệ điều hành | RAM tối thiểu | Ổ cứng | Nhiệm vụ chính |
| :--- | :--- | :---: | :---: | :--- |
| **Victim / DFIR Lab** | Windows 10 / 11 | 4 GB | 60 GB | Chạy Atomic Red Team, sinh artifact, thực hành KAPE & EZ Tools. |
| **SIEM Server** | Ubuntu Server LTS | 6–8 GB | 80 GB | Chạy Wazuh / ELK nhận log, viết query săn tìm và kiểm thử Sigma Rule. |
| **Analysis / Attacker** | SIFT / REMnux / Kali | 4 GB | 50 GB | Phân tích RAM, PCAP, Timeline và giả lập hành vi tấn công. |

---

## 2. Quy trình dựng nhanh Lab Windows & Kiểm chứng (4 Bước)

### Bước 1: Cô lập mạng an toàn
* Gắn 2 card mạng cho máy ảo: **Adapter 1 (NAT)** chỉ bật tạm thời khi tải công cụ/cập nhật, sau đó tắt đi; **Adapter 2 (Host-Only / Internal Network)** dùng để giao tiếp nội bộ giữa các VM trong lab.

### Bước 2: Bật đầy đủ Telemetry trên Windows Victim
Mở **PowerShell (Run as Administrator)** và thực hiện:

1. **Cài Sysmon** với cấu hình chuẩn cộng đồng (SwiftOnSecurity hoặc Olaf Hartong):

```powershell
sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

2. **Bật ghi log Command Line (Event ID 4688) & PowerShell Script Block (Event ID 4104):**

```powershell
# Bật Command Line trong Process Creation (4688)
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# Bật PowerShell Script Block Logging (4104)
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f
```

### Bước 3: Tạo Baseline Snapshot
* Tắt hoặc tạm dừng máy ảo ngay sau khi cài xong bộ công cụ (**Sysmon, KAPE, Eric Zimmerman Tools, Atomic Red Team**) và tạo một **Snapshot sạch (`Clean_Baseline`)** để khôi phục (Revert) chỉ trong vài giây sau mỗi bài thực hành.

### Bước 4: Smoke Test đường ống Log & Artifact
* Chạy một kỹ thuật mô phỏng an toàn từ **Atomic Red Team** (ví dụ `T1053.005` — tạo Scheduled Task hoặc `T1059.001` — chạy lệnh PowerShell encoded).
* Xác nhận log xuất hiện trên SIEM (Sysmon Event ID `1` / Security `4698`) và thử trích xuất Prefetch bằng `PECmd.exe` để đảm bảo toàn bộ lab hoạt động trơn tru.

---

## 3. Nền tảng thực hành & Kho Dataset DFIR miễn phí

### 3.1. Nền tảng Lab tương tác (Hands-on Platforms)

| Nền tảng | Thế mạnh chuyên môn | Mức độ phù hợp |
| :--- | :--- | :--- |
| **Hack The Box (Sherlocks & CDSA)** | DFIR, Memory Forensics, Windows/Linux Event Logs, PCAP, IR | Luyện điều tra chuyên sâu theo kịch bản thực tế & ôn thi chứng chỉ Blue Team. |
| **CyberDefenders** | SOC Triage, DFIR, Threat Hunting, Malware Analysis, Network Forensics | Nhiều bài lab miễn phí chất lượng cao (PCAP, Disk Image, RAM Dump, SIEM). |
| **Blue Team Labs Online (BTLO)** | Splunk/ELK, Phishing Analysis, Digital Forensics, Incident Response | Giao diện trực quan, bài tập bám sát quy trình xử lý sự cố hàng ngày. |
| **LetsDefend** | Mô phỏng môi trường SOC Tier 1/2 (SIEM, EDR, Playbook, Case Management) | Luyện tập quy trình Alert Triage và ra quyết định theo Playbook. |

### 3.2. Kho Dataset & PCAP thực tế (Tải về phân tích Offline)
* **Malware-Traffic-Analysis.net (Brad Duncan):** Kho bài tập kèm file `.pcap` về Phishing, Exploit Kit, C2 và Ransomware có đáp án chi tiết.
* **OTRF Security Datasets (Mordor):** Tập hợp dữ liệu log JSON (Sysmon, Windows Security) được ghi lại từ các kịch bản tấn công MITRE ATT&CK thực tế.
* **DFIR Madness & The DFIR Report:** Các báo cáo phân tích chuỗi tấn công xâm nhập thực tế từ Initial Access đến Ransomware.

---

## 4. Mẫu Write-up chuẩn (DFIR / SOC Lab Template)

Sao chép nguyên khung dưới đây cho mỗi bài lab bạn hoàn thành để lưu thành một trang riêng trong GitBook:

````markdown
# Write-up: [Tên bài Lab / Challenge]

- **Nền tảng:** [HTB Sherlocks / CyberDefenders / BTLO / Home Lab]
- **Chủ đề:** [Windows Forensics / Memory Analysis / PCAP / SIEM]
- **Độ khó:** [Easy / Medium / Hard]
- **MITRE ATT&CK:** [VD: T1566.001, T1059.001, T1003.001]

## 1. Bối cảnh sự cố (Scenario)
> Tóm tắt ngắn gọn tình huống ban đầu, hệ thống bị ảnh hưởng và mục tiêu điều tra.

## 2. Công cụ sử dụng (Tools Used)
- [VD: Volatility 3, Wireshark, Eric Zimmerman Tools (PECmd, MFTECmd), CyberChef]

## 3. Quá trình điều tra (Investigation Steps)

### Bước 1: Xác định điểm xâm nhập ban đầu (Initial Access)
- **Hành động / Lệnh đã chạy:**

~~~bash
# Dán câu lệnh CLI hoặc truy vấn SIEM đã sử dụng tại đây
~~~

- **Bằng chứng phát hiện:** [Ghi rõ tên file, PID, đường dẫn, mốc thời gian UTC]

### Bước 2: Truy vết thực thi, Persistence & C2
- **Hành động / Lệnh đã chạy:**

~~~bash
# Dán câu lệnh phân tích tiếp theo
~~~

- **Bằng chứng phát hiện:** [Ghi rõ Registry Key, Scheduled Task, IP/Domain C2]

## 4. Dòng thời gian tóm tắt (Attack Timeline — UTC)

| Thời gian (UTC) | Hành vi của Attacker | Bằng chứng / Artifact |
| :--- | :--- | :--- |
| `YYYY-MM-DD HH:MM:SS` | [Mô tả hành vi 1] | [Prefetch / Sysmon ID 1 / PCAP] |
| `YYYY-MM-DD HH:MM:SS` | [Mô tả hành vi 2] | [Amcache / Sysmon ID 3 / Registry] |

## 5. Danh sách IOCs (Đã Defang)
- **Network IOCs:** `185[.]x[.]x[.]x`, `c2[.]example[.]com`
- **File Hash (SHA256):** `...`
- **Host Artifacts:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`

## 6. Bài học rút ra & Khuyến nghị phòng thủ
- **Kỹ thuật mới học được:** [Tóm tắt 1–2 điểm đắt giá nhất]
- **Detection / Hardening:** [Đề xuất Sigma Rule hoặc cấu hình ngăn chặn tái diễn]
````

---

## 5. Nhật ký thực hành cá nhân (Lab Tracker)

| # | Tên bài Lab / Sherlock | Nền tảng | Chủ đề chính | Trạng thái |
| :---: | :--- | :--- | :--- | :---: |
| **01** | *(Thêm tên bài Lab 1 của bạn)* | HTB Sherlocks | Windows DFIR | `[ ]` |
| **02** | *(Thêm tên bài Lab 2 của bạn)* | CyberDefenders | Network / PCAP | `[ ]` |
| **03** | *(Thêm tên bài Lab 3 của bạn)* | Home Lab | Atomic Red Team + SIEM | `[ ]` |

---

## Liên kết chéo trong GitBook
* Xem danh sách đầy đủ công cụ cài cho Home Lab tại: [Blue Team Toolkit](toolkit.md)
* Xem cách kết nối Home Lab với workflow tự động hóa tại: [SOAR & Automation](automation.md)
* Xem quy trình phân tích các Windows Artifacts sinh ra trong Lab tại: [Windows Disk & Artifact Forensics](../04-dfir/windows-artifacts.md)