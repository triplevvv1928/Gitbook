---
description: "Danh mục công cụ thực chiến thiết yếu cho Blue Team (SOC, IR, DFIR, Threat Hunting, Malware Triage) được phân loại theo từng mảng tác chiến."
---

# Blue Team Toolkit

Tổng hợp các công cụ cốt lõi (ưu tiên mã nguồn mở và miễn phí phổ biến trong ngành) dành cho SOC Analyst, Incident Responder, DFIR Specialist và Detection Engineer.

---

## 1. SIEM, Log Management & Telemetry

| Công cụ | Vai trò chính | Ghi chú thực chiến |
| :--- | :--- | :--- |
| **Wazuh** | SIEM + XDR mã nguồn mở | Rất phổ biến cho Home Lab và SMB; tích hợp sẵn FIM, SCA, quét lỗ hổng và nhận log Sysmon/Auditd. |
| **Elastic Stack (ELK)** | SIEM & Log Analytics (Elasticsearch, Logstash, Kibana) | Mạnh về tìm kiếm tốc độ cao, trực quan hóa và viết rule bằng KQL/EQL theo chuẩn ECS. |
| **Splunk** | Enterprise SIEM | Chuẩn ngành doanh nghiệp lớn; bản Splunk Free / Developer hỗ trợ tốt cho việc học SPL và dựng lab. |
| **Sysmon (Sysinternals)** | Endpoint Telemetry cho Windows | Bổ sung log chi tiết (Process, Network, DNS, Registry, ProcessAccess) mà Windows Event Log mặc định không có. |
| **Linux Auditd** | Kernel-level Auditing cho Linux | Ghi nhận syscall, thực thi lệnh (`EXECVE`) và truy cập file nhạy cảm trên máy chủ Linux. |

---

## 2. DFIR & Live Response (Endpoint & Memory)

### 2.1. Windows DFIR
* **KAPE (Kroll Artifact Parser and Extractor):** Thu thập và phân tích nhanh các Windows Artifacts trọng yếu (Triage Acquisition) chỉ trong vài phút.
* **Eric Zimmerman's Tools:** Bộ công cụ CLI/GUI chuẩn ngành cho Windows DFIR (`MFTECmd`, `PECmd`, `AmcacheParser`, `AppCompatCacheParser`, `LECmd`, `SBECmd`, `RECmd`, `Timeline Explorer`, `Registry Explorer`).
* **Velociraptor:** Nền tảng DFIR & Endpoint Visibility quy mô lớn (sử dụng ngôn ngữ truy vấn VQL), cho phép săn IOC và thu thập bằng chứng từ xa trên hàng nghìn máy cùng lúc.
* **Sysinternals Suite:** Bộ công cụ Live Triage không thể thiếu trên Windows (*Process Explorer*, *Process Monitor*, *Autoruns*, *TCPView*).

### 2.2. Linux DFIR & Timeline
* **UAC (Unix-like Artifacts Collector):** Công cụ thu thập artifact tự động cho Linux/Unix (tương đương KAPE trên Windows), không cần cài đặt phụ thuộc.
* **Plaso (`log2timeline` / `psort`):** Công cụ chuẩn để trích xuất và dựng **Super Timeline** từ ảnh đĩa hoặc gói triage.
* **Timesketch:** Nền tảng web mã nguồn mở (của Google) để trực quan hóa, tìm kiếm và cộng tác phân tích Timeline theo nhóm.
* **SANS SIFT Workstation:** Máy ảo Ubuntu được cài sẵn toàn bộ bộ công cụ DFIR phổ biến.

### 2.3. Memory Forensics
* **Volatility 3:** Framework mã nguồn mở hàng đầu để phân tích RAM dump (Windows, Linux, macOS).
* **WinPmem / DumpIt / FTK Imager:** Công cụ thu thập ảnh RAM (Memory Acquisition) trên Windows.
* **AVML (Microsoft) / LiME:** Công cụ thu thập ảnh RAM trên máy chủ Linux.

---

## 3. Network Analysis & NSM (Network Security Monitoring)

| Công cụ | Vai trò chính | Ghi chú thực chiến |
| :--- | :--- | :--- |
| **Wireshark & TShark** | Phân tích gói tin (PCAP) | Wireshark mạnh về giao diện phân tích sâu; `tshark` cực nhanh khi lọc và trích xuất dữ liệu từ PCAP lớn qua CLI. |
| **Zeek** | Network Security Monitor | Biến lưu lượng mạng / PCAP thành các file log có cấu trúc (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `files.log`). |
| **Suricata** | NIDS / NIPS | Quét lưu lượng mạng theo bộ rule chữ ký (Emerging Threats) để phát hiện exploit, mã độc và C2. |
| **NetworkMiner** | Network Forensic Analysis Tool (NFAT) | Tự động bóc tách file, hình ảnh, thông tin host và credentials từ file PCAP rất nhanh. |
| **RITA** | Săn C2 Beaconing & DNS Tunneling | Đọc log của Zeek để chấm điểm các kết nối có tính chu kỳ (Beaconing) và kết nối kéo dài bất thường. |
| **Security Onion** | Nền tảng NSM / SOC All-in-One | Tích hợp sẵn Elastic, Zeek, Suricata, CyberChef trong một bản phân phối duy nhất, rất tốt cho Lab. |

---

## 4. CTI, Enrichment & Decoding (SOC Triage)

* **CyberChef (GCHQ):** "Con dao Thụy Sĩ" để giải mã nhanh Base64, Hex, XOR, Gzip, URL Encode, trích xuất IP/URL và phân tích chuỗi PowerShell bị làm rối.
* **MISP & OpenCTI:** Nền tảng quản lý tình báo mối đe dọa (TIP) mã nguồn mở, hỗ trợ chuẩn STIX/TAXII và đồng bộ IOC về SIEM/Firewall.
* **Enrichment & Reputation (Web/API):**
  * **Hash / File / URL:** VirusTotal, MalwareBazaar (abuse.ch), URLhaus, URLScan.io.
  * **IP / Scanner / Hạ tầng:** AbuseIPDB, GreyNoise (lọc nhiễu Internet scanner), Shodan, Censys, AlienVault OTX.
  * **Lỗ hổng:** CISA KEV (Known Exploited Vulnerabilities).

---

## 5. Malware Triage & Sandboxes

* **FLARE-VM (Mandiant):** Môi trường máy ảo Windows cài sẵn bộ công cụ phân tích mã độc.
* **REMnux:** Môi trường máy ảo Linux chuyên dụng cho Static Analysis (phân tích Office Macro, PDF, ELF, giải mã script).
* **Static Analysis:** `PEstudio`, `Detect It Easy (DIE)`, `FLOSS` (trích xuất chuỗi bị obfuscate), `olevba` (Office), `pdfid` / `pdf-parser` (PDF).
* **Dynamic Analysis:** `FakeNet-NG` (giả lập mạng trên Windows), `INetSim` (giả lập mạng trên Linux), `Regshot` (so sánh thay đổi Registry/File).
* **Sandboxes:** `ANY.RUN` (tương tác trực tiếp), `Tria.ge`, `Hybrid Analysis`, và `CAPE Sandbox` (triển khai nội bộ On-premise cho mẫu nhạy cảm).

---

## 6. Detection Engineering & Adversary Emulation

* **Sigma (`sigma-cli`) & Uncoder.IO:** Viết luật phát hiện độc lập với SIEM (YAML) và chuyển đổi nhanh sang Splunk SPL, Elastic KQL/EQL, QRadar AQL.
* **YARA:** Viết luật nhận diện mã độc dựa trên chuỗi ký tự và mã hex để quét trên file hoặc RAM.
* **Atomic Red Team (Red Canary):** Thư viện các bài kiểm thử mô phỏng kỹ thuật MITRE ATT&CK gọn nhẹ, dùng để **kiểm chứng (Validate)** xem Detection Rule và log của bạn có hoạt động đúng không.
* **MITRE ATT&CK Navigator:** Công cụ trực quan hóa và đánh giá độ phủ phát hiện (Detection Coverage Gap Analysis).

---

## Liên kết chéo trong GitBook
* Xem cách kết hợp các công cụ này vào quy trình tự động hóa tại: [SOAR & Automation](automation.md)
* Xem hướng dẫn dựng môi trường thực hành tại: [Home Lab & Write-ups](labs-writeups.md)