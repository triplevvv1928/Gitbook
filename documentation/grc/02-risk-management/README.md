---
description: "Tổng quan Quản trị Rủi ro An ninh mạng (Cyber Risk Management - ISO/IEC 27005, NIST RMF): công thức đo lường rủi ro, phân biệt Inherent vs. Residual Risk, Risk Appetite và bản đồ tài liệu mục 02."
---

# 02. Cyber Risk Management

**Quản trị Rủi ro An ninh mạng (Cyber Risk Management)** là quá trình nhận diện, phân tích, đánh giá và xử lý có hệ thống các mối đe dọa kỹ thuật số ảnh hưởng đến tài sản thông tin và hoạt động kinh doanh, tuân theo các khung chuẩn như **ISO/IEC 27005** và **NIST SP 800-37 (Risk Management Framework — RMF)**.

---

## 1. Bản đồ Tài liệu mục 02 (Navigation)

| # | Chuyên đề | Trọng tâm nội dung | Khung chuẩn tham chiếu |
| :---: | :--- | :--- | :--- |
| **1** | [Risk Assessment & Treatment](risk-assessment-methodology.md) | Quy trình đánh giá rủi ro 5 bước, ma trận 5×5, phân tích định lượng (FAIR / ALE) và 4 chiến lược xử lý rủi ro. | `ISO/IEC 27005`, `NIST SP 800-30`, `FAIR` |
| **2** | [Third-Party & Supply Chain Risk](third-party-supply-chain-risk.md) | Phân tầng nhà cung cấp (Vendor Tiering), thẩm định SOC 2 / ISO 27001, điều khoản bảo mật hợp đồng và rủi ro chuỗi cung ứng phần mềm. | `NIST SP 800-161`, `SIG / CAIQ` |

---

## 2. Công thức & Khái niệm Cốt lõi trong Đo lường Rủi ro

Trong an toàn thông tin, rủi ro phát sinh khi một **mối đe dọa (Threat)** có khả năng khai thác một **điểm yếu (Vulnerability)** trên một **tài sản (Asset)** để gây ra thiệt hại:

$$\text{Risk} = \text{Likelihood (Threat} \times \text{Vulnerability)} \times \text{Business Impact}$$

| Thuật ngữ | Định nghĩa & Ý nghĩa quản trị | Ví dụ thực tế |
| :--- | :--- | :--- |
| **Inherent Risk** *(Rủi ro vốn có)* | Mức độ rủi ro ban đầu của một hệ thống hoặc quy trình **trước khi** áp dụng bất kỳ biện pháp kiểm soát bảo mật nào. | Một cổng thanh toán kết nối Internet lưu trữ dữ liệu thẻ có Inherent Risk ở mức **Critical**. |
| **Residual Risk** *(Rủi ro tồn dư)* | Phần rủi ro còn lại **sau khi** đã triển khai các biện pháp kiểm soát kỹ thuật và quy trình (WAF, MFA, mã hóa, giám sát SOC). | Sau khi bật MFA, WAF và phân tách mạng, mức rủi ro giảm xuống **Low** — nằm trong ngưỡng chấp nhận được. |
| **Risk Appetite** *(Khẩu vị rủi ro)* | Mức độ và loại rủi ro tổng thể mà Hội đồng Quản trị / Ban điều hành sẵn sàng chấp nhận để theo đuổi mục tiêu kinh doanh. | Tổ chức chấp nhận rủi ro gián đoạn tối đa 4 giờ cho cổng thông tin nội bộ, nhưng gần như không chấp nhận lộ dữ liệu khách hàng. |
| **Risk Tolerance** *(Ngưỡng chịu đựng rủi ro)* | Biên độ dao động cho phép xung quanh mức *Risk Appetite* đối với từng hệ thống hoặc chỉ số cụ thể. | SLA vá lỗ hổng Critical là 72 giờ, nhưng cho phép gia hạn tối đa thêm 48 giờ nếu cần kiểm thử tương thích hệ thống lõi. |

---

## 3. Vòng đời Quản trị Rủi ro Liên tục (NIST RMF Lifecycle)

```text
[1. FRAME / PREPARE] ──> Xác định bối cảnh, tiêu chí chấm điểm và khẩu vị rủi ro tổ chức
         │
         ▼
[2. ASSESS]          ──> Kiểm kê tài sản -> Nhận diện mối đe dọa & lỗ hổng -> Tính điểm Likelihood × Impact
         │
         ▼
[3. RESPOND / TREAT] ──> Lựa chọn phương án: Mitigate / Transfer / Avoid / Accept -> Cập nhật Risk Register
         │
         ▼
[4. MONITOR]         ──> Theo dõi KRI, kết quả quét lỗ hổng/Pentest/SOC -> Đánh giá lại định kỳ (Hàng quý/năm)
```

---

## Liên kết chéo trong GitBook
* Xem cách chấm điểm kỹ thuật lỗ hổng (CVSS) và SLA khắc phục từ diễn tập tấn công tại: [Reporting & Remediation](../../red-team/06-tools-reporting/reporting-remediation.md)
* Xem cách kiểm soát rủi ro chuỗi cung ứng thư viện phần mềm (SCA & SBOM) tại: [SAST, SCA & SBOM](../../devsecops/02-appsec-testing/sast-sca-sbom.md)
* Xem biểu mẫu Sổ đăng ký Rủi ro hoàn chỉnh tại: [Risk Register & Policy Templates](../04-bcm-grc-templates/grc-templates-matrix.md)