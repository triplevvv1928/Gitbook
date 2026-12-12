---
description: "Tài liệu thực chiến về SOAR và Tự động hóa tác vụ SOC (Security Automation): 3 trụ cột SOAR, các nền tảng phổ biến (Shuffle, n8n, Cortex XSOAR), kiến trúc workflow, 3 kịch bản tự động hóa thực tế và Python script mẫu."
---

# SOAR & Automation

**SOAR (Security Orchestration, Automation, and Response)** là tập hợp các công nghệ và quy trình giúp kết nối các công cụ bảo mật rời rạc (SIEM, EDR, Firewall, CTI, Ticketing) và tự động hóa các tác vụ lặp đi lặp lại trong SOC. Mục tiêu chính là giảm **Alert Fatigue** (quá tải cảnh báo) cho Analyst và rút ngắn **MTTR** (Mean Time to Respond).

***

## 1. Ba trụ cột của SOAR

| Trụ cột                       | Vai trò                                                                                                 | Ví dụ thực tế                                                                                                            |
| ----------------------------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| **Orchestration (Điều phối)** | Kết nối và truyền dữ liệu qua lại giữa nhiều hệ thống khác nhau thông qua API/Webhook.                  | SIEM bắn cảnh báo -> gọi API VirusTotal & AbuseIPDB -> tạo ticket trên TheHive/Jira -> nhắn lên Slack/Telegram.          |
| **Automation (Tự động hóa)**  | Thực thi tự động các bước điều tra hoặc xử lý theo logic định sẵn (Playbook) mà không cần thao tác tay. | Tự động trích xuất IP/Hash từ raw alert, kiểm tra uy tín và chấm điểm rủi ro.                                            |
| **Response (Phản ứng)**       | Thực hiện hành động ngăn chặn và quản lý sự cố (Case Management).                                       | Đẩy IP độc hại vào danh sách chặn của Firewall, cô lập máy trạm trên EDR, hoặc thu hồi phiên đăng nhập (Revoke Session). |

***

## 2. Các nền tảng SOAR & Automation phổ biến

* **Enterprise SOAR:** **Palo Alto Cortex XSOAR**, **Splunk SOAR (Phantom)**, **Microsoft Sentinel Logic Apps**, **IBM QRadar SOAR**.
* **Open-Source / Low-Code (Phù hợp Home Lab & SOC vừa/nhỏ):**
  * **Shuffle:** Nền tảng SOAR mã nguồn mở chuyên dụng cho bảo mật, hỗ trợ sẵn nhiều app (Wazuh, TheHive, VirusTotal, AbuseIPDB, Sigma).
  * **n8n:** Công cụ workflow automation cực kỳ linh hoạt, dễ tích hợp Webhook, REST API, Python/JavaScript node và AI Agent cho các kịch bản SOC/CTI.
  * **TheHive + Cortex:** Bộ đôi Case Management (TheHive) và Enrichment Engine (Cortex Analyzers/Responders) rất phổ biến trong cộng đồng Blue Team.
* **Custom Scripting (Python):** Dùng khi cần xử lý logic phức tạp, tương tác API đặc thù hoặc chạy nhẹ qua Cron/Systemd.

***

## 3. Kiến trúc chuẩn của một SOC Automation Workflow

Hầu hết các workflow tự động hóa trong SOC đều tuân theo luồng 5 bước:

```
[1. Trigger] -> [2. Parse & Deduplicate] -> [3. Enrichment] -> [4. Decision / Scoring] -> [5. Action & Notify]
 (Webhook /      (Tách IP, Hash, User,       (VirusTotal,       (So sánh ngưỡng,           (Tạo Ticket,
  Schedule)       lọc trùng lặp)              AbuseIPDB, OTX)    lọc Whitelist)             Alert / Block)
```

***

## 4. Ba Kịch bản Tự động hóa thực chiến (Use Cases)

### Use Case 1: Tự động làm giàu cảnh báo (Alert Enrichment Pipeline)

* **Trigger:** SIEM (Wazuh/Elastic/Splunk) gửi Webhook JSON khi có cảnh báo mức High/Critical.
* **Xử lý:**
  1. Tách các thực thể (`src_ip`, `dest_ip`, `file_hash`, `domain`).
  2. Loại bỏ IP nội bộ (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`) để tiết kiệm quota API.
  3. Gọi song song API **AbuseIPDB** (lấy Abuse Confidence Score), **GreyNoise** (kiểm tra có phải Internet scanner nhiễu không) và **VirusTotal** (kiểm tra số engine phát hiện).
* **Đầu ra:** Gửi bản tóm tắt có cấu trúc (kèm link tra cứu nhanh) vào nhóm Telegram/Slack của ca trực SOC hoặc cập nhật thẳng vào ticket TheHive.

### Use Case 2: Tự động theo dõi lỗ hổng đang bị khai thác (CISA KEV Digest)

* **Trigger:** Chạy định kỳ mỗi ngày (Cron/Schedule Trigger).
* **Xử lý:**
  1. Gọi HTTP GET tới JSON feed chính thức của **CISA KEV** (`known_exploited_vulnerabilities.json`).
  2. Lọc ra các CVE có trường `dateAdded` là ngày hôm nay (hoặc so sánh với danh sách đã lưu để tránh báo trùng).
  3. Chấm điểm ưu tiên nếu `vendorProject` hoặc `product` trùng khớp với danh mục tài sản (Tech Stack) của tổ chức (VD: Fortinet, Ivanti, Windows Server, Exchange, Cisco).
* **Đầu ra:** Gửi bản tin cảnh báo sớm cho đội SOC và System Admin để ưu tiên vá lỗi và săn khai thác.

### Use Case 3: Phát hiện & Cảnh báo SSH Brute-force (Port 22)

* **Trigger:** Log `/var/log/auth.log` hoặc cảnh báo SIEM ghi nhận nhiều lần đăng nhập SSH thất bại (`Failed password`) từ cùng một IP ngoài.
* **Xử lý:**
  1. Kiểm tra IP nguồn qua **AbuseIPDB** và **Whois/GeoIP**.
  2. Kiểm tra xem ngay sau chuỗi thất bại có sự kiện `Accepted password` / `Accepted publickey` từ cùng IP đó không.
* **Đầu ra:**
  * Nếu chỉ thất bại và điểm Abuse cao -> Gửi cảnh báo mức Medium kèm đề xuất chặn IP.
  * Nếu có đăng nhập thành công nối tiếp -> Gửi cảnh báo mức **Critical**, yêu cầu xác minh và cô lập ngay.

***

## 5. Script Python mẫu: Enrichment nhanh IP qua AbuseIPDB

Ví dụ đoạn script gọn nhẹ giúp SOC Analyst kiểm tra nhanh độ uy tín của IP từ CLI hoặc tích hợp vào pipeline:

```python
import os
import requests

API_KEY = os.getenv("ABUSEIPDB_API_KEY")  # Lưu API key trong biến môi trường, không hardcode

def check_ip_reputation(ip_address: str) -> dict:
    url = "[https://api.abuseipdb.com/api/v2/check](https://api.abuseipdb.com/api/v2/check)"
    headers = {
        "Accept": "application/json",
        "Key": API_KEY
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90
    }
    response = requests.get(url, headers=headers, params=params, timeout=10)
    response.raise_for_status()
    data = response.json()["data"]
    return {
        "ip": data["ipAddress"],
        "abuse_score": data["abuseConfidenceScore"],
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "total_reports": data["totalReports"]
    }

if __name__ == "__main__":
    result = check_ip_reputation("185.220.101.1")
    print(result)
```

***

## 6. Nguyên tắc Vàng khi làm Security Automation (Best Practices)

1. **Human-in-the-Loop cho hành động tác động lớn:** Tự động hóa hoàn toàn khâu _thu thập & làm giàu (Enrichment)_, nhưng các hành động có rủi ro gây gián đoạn dịch vụ (như _Block IP trên Firewall chính_, _Disable tài khoản VIP_, _Isolate Server Production_) thường nên yêu cầu **1 bước bấm xác nhận (Approve)** từ Analyst.
2. **Quản lý Secrets an toàn:** Không bao giờ lưu API Key, Token hay Password trực tiếp trong code hoặc đẩy lên GitHub. Luôn dùng biến môi trường (`.env`), Credential Store của SOAR/n8n hoặc Vault.
3. **Xử lý Rate Limit & Lỗi API (Error Handling):** Các API miễn phí (VirusTotal, AbuseIPDB) đều có giới hạn số request/phút. Cần có cơ chế **Cache kết quả IOC** (ví dụ lưu trong 1–6 giờ) và xử lý ngoại lệ (Retry/Fallback) để workflow không bị treo giữa chừng.
4. **Whitelist chặt chẽ:** Luôn duy trì danh sách loại trừ (IP văn phòng, VPN, Scanner nội bộ, DNS công cộng) trước khi kích hoạt bất kỳ hành động chặn tự động nào.

***

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Nền tảng & Tài liệu chính thống

* **Shuffle SOAR:** [Shuffle Official Documentation](https://shuffler.io/docs/about).
* **n8n Automation:** [n8n Official Documentation](https://docs.n8n.io/).
* **TheHive & Cortex:** [StrangeBee – TheHive & Cortex Docs](https://docs.strangebee.com/).
* **CISA KEV JSON Feed:** [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

### 2. Liên kết chéo trong GitBook

* Xem các nguồn CTI & API miễn phí dùng cho workflow tại: [CTI & IOC Management](../05-hunting-cti/cti-ioc.md)
* Xem quy trình Triage nơi SOAR hỗ trợ trực tiếp tại: [Alert Triage Methodology](../02-soc-detection/alert-triage.md)
* Xem danh sách công cụ nền tảng tại: [Blue Team Toolkit](toolkit.md)
