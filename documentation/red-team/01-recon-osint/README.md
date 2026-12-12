---
description: "Tổng quan giai đoạn Trinh sát và Thu thập thông tin (Reconnaissance & OSINT - MITRE ATT&CK TA0043): phân loại Passive vs. Active Recon, nguyên tắc OPSEC và bản đồ tài liệu mục 01."
---

# 01. Reconnaissance & OSINT

**Reconnaissance (MITRE ATT&CK `TA0043`)** là giai đoạn đầu tiên trong chuỗi tác chiến Red Team. Mục tiêu của giai đoạn này là thu thập tối đa dữ liệu về hạ tầng mạng, tên miền, ứng dụng web, công nghệ sử dụng, tài sản đám mây và thông tin nhân sự của tổ chức mục tiêu trước khi thực hiện bất kỳ hành động khai thác nào.

---

## 1. Bản đồ Tài liệu mục 01 (Navigation)

| # | Chuyên đề | Trọng tâm kỹ thuật | Công cụ tiêu biểu |
| :---: | :--- | :--- | :--- |
| **1** | [Reconnaissance Methodology](recon-methodology.md) | Quy trình 5 bước từ ASN/IP sang Subdomain, Live Web, Port/Service và Content/Endpoint Fuzzing. | `subfinder`, `dnsx`, `httpx`, `naabu`, `nmap`, `ffuf` |
| **2** | [Attack Surface Mapping](attack-surface-mapping.md) | Nhận diện Tech Stack, truy vấn Shodan/Censys, Google/GitHub Dorking, Cloud Bucket và Metadata OSINT. | `Shodan`, `Censys`, `trufflehog`, `cloud_enum`, `exiftool` |

---

## 2. Phân loại Trinh sát: Passive vs. Active Recon

| Tiêu chí | Passive Reconnaissance (Thụ động) | Active Reconnaissance (Chủ động) |
| :--- | :--- | :--- |
| **Cơ chế hoạt động** | Thu thập dữ liệu từ các nguồn công khai bên thứ ba (Certificate Transparency, DNS thụ động, Search Engine, GitHub) mà **không gửi gói tin trực tiếp** tới hạ tầng mục tiêu. | Tương tác trực tiếp với máy chủ mục tiêu thông qua truy vấn DNS, quét cổng (Port Scan), kết nối HTTP/Banner Grabbing và dò thư mục. |
| **Dấu vết (Footprint)** | Gần như bằng **0** trên hệ thống log của mục tiêu. | Để lại log rõ rệt trên Firewall, IDS/IPS, WAF và Web Server Access Log. |
| **Độ tươi mới dữ liệu** | Dữ liệu có thể đã cũ hoặc thuộc tài sản đã ngừng hoạt động. | Phản ánh chính xác trạng thái cổng, dịch vụ và phiên bản đang chạy theo thời gian thực. |
| **Ví dụ công cụ** | `crt.sh`, `subfinder`, `Shodan`, `Censys`, `theHarvester`, Google Dorks. | `nmap`, `masscan`, `httpx`, `ffuf`, `feroxbuster`, `dnsx`. |

---

## 3. Nguyên tắc OPSEC khi thực hiện Reconnaissance

1. **Tách biệt hạ tầng tấn công:** Luôn thực hiện quét chủ động từ máy chủ VPS chuyên dụng (Attack Box) đặt đúng vùng địa lý hoặc qua VPN được cấp phép trong *Rules of Engagement (RoE)* — không dùng IP cá nhân hoặc mạng văn phòng.
2. **Kiểm soát tốc độ truy vấn (Rate Limiting):** Tránh quét ồ ạt mặc định khiến WAF/IPS tự động chặn IP nguồn ngay từ phút đầu hoặc làm quá tải các ứng dụng cũ của khách hàng.
3. **Tuân thủ chặt chẽ Scope:** Kiểm tra kỹ các tên miền con trỏ về dịch vụ bên thứ ba (SaaS, CDN, Shared Hosting) trước khi chạy quét cổng hoặc fuzzing để tránh vi phạm phạm vi ủy quyền.

---

## Liên kết trong chuyên mục
* Xem quy trình trinh sát kỹ thuật 5 bước chi tiết tại: [Reconnaissance Methodology](recon-methodology.md)
* Xem kỹ thuật OSINT nâng cao, Dorking và Shodan/Censys tại: [Attack Surface Mapping](attack-surface-mapping.md)
