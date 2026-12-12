---
description: "Tài liệu thực chiến về Cyber Threat Intelligence (CTI) và Quản lý IOC: Vòng đời tình báo, 4 cấp độ CTI, chuẩn STIX/TAXII, Traffic Light Protocol (TLP 2.0), nền tảng MISP/OpenCTI và quy trình làm giàu/loại bỏ IOC hết hạn."
---

# CTI & IOC Management

**Cyber Threat Intelligence (CTI)** là thông tin về các mối đe dọa an ninh mạng đã được **thu thập, phân tích, đặt vào ngữ cảnh và có thể hành động được (Actionable)**. Khác với dữ liệu thô (Raw Data / Threat Feeds chỉ là danh sách IP, Hash rời rạc), CTI giúp Blue Team trả lời: _Ai đang nhắm vào tổ chức? Họ dùng TTPs nào? Và cần phòng thủ ở đâu trước?_

***

## 1. 4 Cấp độ của CTI (Types of Threat Intelligence)

| Cấp độ CTI                 | Đối tượng sử dụng                             | Nội dung chính                                                                                         | Thời hạn giá trị         |
| -------------------------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------------ | ------------------------ |
| **Strategic (Chiến lược)** | Ban lãnh đạo, CISO, Quản trị rủi ro           | Xu hướng tấn công theo ngành/địa chính trị, động cơ tài chính, tác động kinh doanh.                    | Dài hạn (Tháng – Năm)    |
| **Operational (Vận hành)** | IR Lead, SOC Manager, Threat Hunter           | Chiến dịch tấn công đang diễn ra, mục tiêu cụ thể, hạ tầng C2, thời điểm tấn công dự kiến.             | Trung hạn (Tuần – Tháng) |
| **Tactical (Chiến thuật)** | Detection Engineer, Threat Hunter, SOC Tier 2 | **TTPs** (MITRE ATT\&CK), công cụ tấn công, quy trình khai thác lỗ hổng. Dùng để viết Sigma/YARA rule. | Trung – Dài hạn          |
| **Technical (Kỹ thuật)**   | SOC Tier 1, SIEM/Firewall/EDR (Tự động)       | **IOCs** cụ thể: IP, Domain, URL, File Hash (SHA256), Email Sender, User-Agent.                        | Ngắn hạn (Giờ – Ngày)    |

***

## 2. Vòng đời Tình báo Mối đe dọa (CTI Lifecycle)

1. **Direction (Định hướng):** Xác định yêu cầu tình báo (**PIR — Priority Intelligence Requirements**) dựa trên tài sản trọng yếu (Crown Jewels), công nghệ đang dùng và lĩnh vực hoạt động của tổ chức.
2. **Collection (Thu thập):** Gom dữ liệu từ nguồn nội bộ (SIEM, EDR, sự cố cũ) và nguồn mở/thương mại (OSINT, Threat Feeds, CISA KEV, Vendor reports).
3. **Processing (Xử lý):** Chuẩn hóa định dạng (STIX/JSON/CSV), lọc trùng lặp (Deduplication), loại bỏ nhiễu (Whitelisting IP công cộng như `8.8.8.8`, CDN, Microsoft/Google).
4. **Analysis (Phân tích):** Đặt dữ liệu vào ngữ cảnh tổ chức, ánh xạ sang **MITRE ATT\&CK** và **Diamond Model**, đánh giá độ tin cậy của nguồn tin.
5. **Dissemination (Phân phối):** Đẩy IOC vào SIEM/EDR/Firewall để chặn/cảnh báo; gửi báo cáo ngắn gọn cho đội SOC, IR hoặc Ban lãnh đạo theo đúng chuẩn bảo mật **TLP**.
6. **Feedback (Phản hồi):** Đánh giá xem nguồn tin/IOC đó có giúp phát hiện tấn công hay chỉ gây False Positive để điều chỉnh lại ở bước Direction.

***

## 3. Quản lý IOC thực chiến (IOC Management Best Practices)

Đổ hàng trăm nghìn IOC thô vào SIEM mà không kiểm soát là nguyên nhân phổ biến gây **quá tải cảnh báo (Alert Fatigue)** và **False Positives**.

### 3.1. Defanging IOC (Vô hiệu hóa liên kết khi chia sẻ)

Khi ghi báo cáo, gửi email hoặc lưu tài liệu, **luôn defang** IP/Domain/URL để tránh người đọc bấm nhầm:

* `http://malicious.com/payload.exe` -> `hxxp[://]malicious[.]com/payload[.]exe`
* `185.220.101.5` -> `185[.]220[.]101[.]5`
* `attacker@evil.com` -> `attacker[@]evil[.]com`

### 3.2. Vòng đời & Hết hạn IOC (IOC Aging / Expiration)

Mỗi loại IOC có tuổi thọ khác nhau (theo _Pyramid of Pain_). Cần thiết lập cơ chế tự động hạ mức ưu tiên hoặc gỡ bỏ (Decay/Expire) để tránh chặn nhầm IP/Domain đã đổi chủ:

* **IP Address:** Thường hết hạn nhanh (**7–30 ngày**), đặc biệt là IP VPS/Cloud/Residential Proxy.
* **Domain / URL:** Thường giữ **30–90 ngày** (hoặc lâu hơn nếu là domain riêng của nhóm APT).
* **File Hash (SHA256):** Có thể lưu dài hạn (**6–12 tháng trở lên**) vì hash gắn cố định với mẫu mã độc đó.
* **TTPs / Sigma / YARA:** Duy trì dài hạn và tinh chỉnh định kỳ.

### 3.3. Ngữ cảnh bắt buộc khi lưu một IOC

Một IOC đạt chuẩn trong hệ thống quản lý (TIP) cần có tối thiểu các trường sau:

* `Value` & `Type` (IP, Domain, SHA256...)
* `Threat / Malware Family` (VD: LummaStealer, Cobalt Strike, LockBit)
* `Confidence` (Độ tin cậy: High / Medium / Low)
* `First Seen` & `Last Seen`
* `Action` (Block trên Firewall/EDR hay chỉ Alert/Monitor trên SIEM?)

***

## 4. Chuẩn trao đổi & Phân loại bảo mật (STIX, TAXII & TLP 2.0)

### 4.1. STIX & TAXII

* **STIX (Structured Threat Information Expression):** Ngôn ngữ chuẩn (dạng JSON) dùng để mô tả mối đe dọa và mối quan hệ giữa chúng (Threat Actor -> Uses -> Malware -> Communicates-with -> C2 IP).
* **TAXII (Trusted Automated Exchange of Intelligence Information):** Giao thức truyền tải (chạy trên HTTPS) giúp các nền tảng CTI (MISP, OpenCTI, SIEM) tự động đồng bộ dữ liệu STIX với nhau.

### 4.2. Traffic Light Protocol (TLP 2.0 — Chuẩn FIRST)

Dùng để quy định phạm vi được phép chia sẻ thông tin tình báo sự cố:

| Nhãn TLP               | Phạm vi chia sẻ cho phép                                                                                         |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------- |
| **`TLP:RED`**          | **Chỉ dành cho người nhận trực tiếp** (trong cuộc họp hoặc trao đổi 1-1). Không được chia sẻ cho bất kỳ ai khác. |
| **`TLP:AMBER+STRICT`** | Chỉ chia sẻ **trong nội bộ tổ chức** của người nhận (không chia sẻ cho khách hàng/đối tác).                      |
| **`TLP:AMBER`**        | Chia sẻ trong nội bộ tổ chức và cho **khách hàng/đối tác trực tiếp** cần biết để tự bảo vệ.                      |
| **`TLP:GREEN`**        | Chia sẻ trong **cộng đồng an ninh mạng** (ISAC, nhóm chuyên môn), nhưng không đăng công khai lên Internet.       |
| **`TLP:CLEAR`**        | Không giới hạn, được phép công bố công khai.                                                                     |

***

## 5. Công cụ & Nguồn CTI / Threat Feeds miễn phí uy tín

### 5.1. Nền tảng quản lý CTI (TIP — Threat Intelligence Platforms)

* **MISP (Malware Information Sharing Platform):** Nền tảng mã nguồn mở phổ biến nhất để lưu trữ, chuẩn hóa IOC, tự động đồng bộ feed và xuất ra SIEM/Suricata/YARA.
* **OpenCTI:** Nền tảng CTI hiện đại trực quan hóa mối quan hệ tri thức theo chuẩn STIX 2.1, tích hợp sâu với MITRE ATT\&CK và nhiều connector (VirusTotal, AbuseIPDB, Shodan, MISP).

### 5.2. Kho công cụ & Threat Feeds thực chiến (Có API hỗ trợ tự động hóa)

| Nguồn / Công cụ                                                 | Chuyên môn chính                                                             | Ứng dụng trong SOC / Automation                                                |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| **VirusTotal**                                                  | Quét & tra cứu File Hash, IP, Domain, URL                                    | Enrichment tự động cho mọi cảnh báo SIEM/SOAR.                                 |
| **Abuse.ch (ThreatFox, MalwareBazaar, URLhaus, Feodo Tracker)** | Kho IOC C2, mẫu mã độc, URL phát tán mã độc cập nhật liên tục                | Nguồn feed miễn phí chất lượng cao cho MISP, Firewall và n8n/SOAR.             |
| **AlienVault OTX**                                              | Cộng đồng chia sẻ Threat Pulses (IOC + ngữ cảnh chiến dịch)                  | Theo dõi chiến dịch mới và kéo IOC về SIEM.                                    |
| **CISA KEV (Known Exploited Vulnerabilities)**                  | Danh mục lỗ hổng CVE **đang bị khai thác thực tế ngoài tự nhiên**            | Ưu tiên vá lỗ hổng (Vulnerability Prioritization) và săn khai thác.            |
| **AbuseIPDB & GreyNoise**                                       | Đánh giá IP độc hại (`AbuseIPDB`) & lọc nhiễu Internet Scanner (`GreyNoise`) | Giảm False Positive khi triage cảnh báo Firewall/WAF/SSH.                      |
| **Shodan / Censys**                                             | Tìm kiếm thiết bị, dịch vụ, chứng chỉ SSL mở ra Internet                     | Điều tra hạ tầng C2 của attacker (Pivoting) và kiểm tra Attack Surface nội bộ. |

***

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Chuẩn ngành & Tài liệu chính thống

* **TLP 2.0 Standard:** [FIRST – Traffic Light Protocol (TLP) Definitions and Usage](https://www.first.org/tlp/).
* **STIX / TAXII:** [OASIS Cyber Threat Intelligence (CTI) TC](https://oasis-open.github.io/cti-documentation/).
* **Threat Feeds miễn phí:** [abuse.ch](https://abuse.ch/) (`ThreatFox`, `MalwareBazaar`, `URLhaus`) & [CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
* **Nền tảng TIP mở:** [MISP Project](https://www.misp-project.org/) & [OpenCTI (Filigran)](https://docs.opencti.io/).

### 2. Liên kết chéo trong GitBook

* Xem lại mô hình Diamond Model và Pyramid of Pain tại: [MITRE ATT\&CK & Frameworks](../01-fundamentals/frameworks.md)
* Xem cách biến CTI thành giả thuyết săn tìm tại: [Threat Hunting Hypotheses](hunting-hypotheses.md)
* Xem cách trích xuất IOC từ mẫu mã độc tại: [Malware Triage Basics](malware-triage.md)
* Xem cách tự động hóa thu thập CTI/CISA KEV tại: [SOAR & Automation](../06-tools-labs/automation.md)
