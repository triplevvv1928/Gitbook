---
description: "Tổng quan Quản trị, Rủi ro và Tuân thủ An toàn thông tin (GRC - Governance, Risk, and Compliance): mô hình Ba tuyến phòng thủ (Three Lines Model), mối liên kết với Blue/Red/DevSecOps và bản đồ tài liệu GRC."
---

# ⚖️ GRC Overview

**GRC (Governance, Risk, and Compliance)** là trụ cột định hướng chiến lược, đo lường rủi ro kinh doanh và đảm bảo tuân thủ pháp lý cho toàn bộ hoạt động an toàn thông tin. Nếu **Blue Team**, **Red Team** và **DevSecOps** tập trung vào năng lực phòng thủ và kiểm thử kỹ thuật, thì **GRC** đảm bảo các kiểm soát đó đi đúng mục tiêu kinh doanh, được phân bổ ngân sách hợp lý và có bằng chứng kiểm toán rõ ràng.

---

## 1. Bản đồ Tài liệu GRC (Navigation)

| # | Chuyên mục | Trọng tâm nội dung | Khung chuẩn & Tiêu biểu |
| :---: | :--- | :--- | :--- |
| **01** | [Security Governance & Frameworks](01-governance-frameworks/README.md) | Mô hình quản trị ATTT, cấu trúc ISO/IEC 27001:2022, 6 chức năng NIST CSF 2.0, hệ thống chính sách và đào tạo nhận thức. | `ISO 27001:2022`, `NIST CSF 2.0`, `COBIT` |
| **02** | [Cyber Risk Management](02-risk-management/README.md) | Quy trình nhận diện, phân tích rủi ro định tính & định lượng (FAIR), 4 phương án xử lý rủi ro và quản trị rủi ro nhà cung cấp (TPRM). | `ISO 27005`, `NIST RMF`, `FAIR` |
| **03** | [Regulatory Compliance & Audit](03-compliance-audit/README.md) | Tuân thủ PCI-DSS v4.0, GDPR, pháp luật Việt Nam (Luật ANM, Nghị định 13/2023/NĐ-CP) và quy trình thu thập bằng chứng kiểm toán. | `PCI-DSS v4.0`, `GDPR`, `NĐ 13/2023` |
| **04** | [BCM & GRC Templates](04-bcm-grc-templates/README.md) | Phân tích tác động kinh doanh (BIA), kế hoạch duy trì hoạt động (BCP), phục hồi thảm họa (DRP) và biểu mẫu Risk Register chuẩn. | `ISO 22301`, `RTO / RPO`, `Risk Register` |

---

## 2. Mô hình Ba Tuyến Phòng thủ (IIA Three Lines Model)

| Tuyến phòng thủ | Đơn vị đảm nhiệm | Vai trò & Trách nhiệm trong An toàn thông tin |
| :--- | :--- | :--- |
| **Tuyến 1 (First Line)** | **IT Operations, DevOps, Product Owners, SOC Tier 1/2** | Trực tiếp vận hành hệ thống, triển khai biện pháp kiểm soát kỹ thuật (vá lỗi, cấu hình firewall, giám sát cảnh báo) và sở hữu rủi ro hàng ngày (*Risk Owners*). |
| **Tuyến 2 (Second Line)** | **GRC, Information Security Risk, DPO, Compliance** | Xây dựng chính sách, tiêu chuẩn bảo mật, khung đánh giá rủi ro; giám sát độc lập việc tuân thủ của Tuyến 1 và báo cáo khẩu vị rủi ro lên Ban điều hành. |
| **Tuyến 3 (Third Line)** | **Internal Audit / External Independent Auditors** | Kiểm toán độc lập toàn diện tính hiệu lực của cả Tuyến 1 và Tuyến 2, báo cáo trực tiếp lên Hội đồng Quản trị / Ủy ban Kiểm toán. |

---

## 3. Mối liên kết giữa GRC và Các Mảng Kỹ thuật trong GitBook

```text
[GRC: Chính sách & Khẩu vị Rủi ro] ──(Định hướng yêu cầu)──> [DevSecOps: Quality Gates & Policy-as-Code]
        ▲                                                                 │
        │ (Bằng chứng tuân thủ & SLA vá lỗi)                              ▼
[GRC: Audit & Risk Register] <──(Báo cáo lỗ hổng & sự cố)── [Blue Team (SOC/DFIR) & Red Team]
```

* **Liên kết với Blue Team:** Các chỉ số vận hành SOC (MTTD, MTTR, tỷ lệ bao phủ log) và quy trình ứng cứu sự cố ([IR Lifecycle](../blue-team/blue-team/03-incident-response/ir-lifecycle.md)) là bằng chứng trực tiếp cho kiểm soát vận hành trong ISO 27001 và yêu cầu báo cáo sự cố theo luật định.
* **Liên kết với Red Team:** Kết quả diễn tập Red Team và điểm CVSS ([Reporting & Remediation](../red-team/06-tools-reporting/reporting-remediation.md)) là dữ liệu đầu vào thực tế để cập nhật sổ đăng ký rủi ro (**Risk Register**).