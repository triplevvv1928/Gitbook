---
description: "Tổng quan Tuân thủ Quy định và Kiểm toán An toàn thông tin (Regulatory Compliance & Audit): phân biệt Security vs. Compliance, ánh xạ đa khung chuẩn và bản đồ tài liệu mục 03."
---

# 03. Regulatory Compliance & Audit

**Tuân thủ & Kiểm toán (Regulatory Compliance & Audit)** đảm bảo các hoạt động xử lý dữ liệu và vận hành hạ tầng kỹ thuật của tổ chức đáp ứng đầy đủ yêu cầu pháp luật hiện hành, quy định ngành (tài chính, ngân hàng, thanh toán thẻ) và các cam kết hợp đồng với khách hàng.

---

## 1. Bản đồ Tài liệu mục 03 (Navigation)

| # | Chuyên đề | Trọng tâm nội dung | Tiêu chuẩn & Pháp lý |
| :---: | :--- | :--- | :--- |
| **1** | [Standards & Legal Compliance](compliance-standards-laws.md) | PCI-DSS v4.0, GDPR, Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân, phân loại cấp độ ATTT (NĐ 85) và quy định ngành ngân hàng (TT 09/2020/TT-NHNN). | `PCI-DSS v4.0`, `GDPR`, `NĐ 13/2023`, `TT 09/2020` |
| **2** | [Audit Readiness & Evidence Collection](audit-evidence-readiness.md) | Phân loại kiểm toán (Internal, SOC 2 Type I/II, ISO Stage 1/2), quy trình tiếp đoàn kiểm toán, ma trận thu thập bằng chứng tự động và xử lý CAPA. | `ISO 19011`, `SOC 2`, `CAPA` |

---

## 2. Phân biệt An toàn thông tin (Security) và Tuân thủ (Compliance)

Một tổ chức đạt chứng nhận tuân thủ chưa đồng nghĩa với việc hệ thống miễn nhiễm trước tấn công mạng; ngược lại, một hệ thống có năng lực kỹ thuật tốt nhưng thiếu hồ sơ, quy trình và bằng chứng vận hành vẫn có thể không vượt qua kỳ kiểm toán.

| Tiêu chí | Information Security (An toàn thông tin) | Regulatory Compliance (Tuân thủ) |
| :--- | :--- | :--- |
| **Mục tiêu cốt lõi** | Giảm thiểu rủi ro thực tế, ngăn chặn và phát hiện xâm nhập trên hệ thống. | Đáp ứng đầy đủ các điều khoản của luật định, tiêu chuẩn ngành và nghĩa vụ hợp đồng. |
| **Động lực thúc đẩy** | Mối đe dọa kỹ thuật, khẩu vị rủi ro của doanh nghiệp và tính liên tục kinh doanh. | Cơ quan quản lý nhà nước, tổ chức thẻ quốc tế, đối tác và yêu cầu kiểm toán. |
| **Phạm vi áp dụng** | Toàn bộ tài sản thông tin, con người và hạ tầng kỹ thuật của tổ chức. | Thường khoanh vùng theo phạm vi điều chỉnh của chuẩn (ví dụ: môi trường CDE của PCI-DSS hoặc hệ thống xử lý PII). |
| **Tính chất vận hành** | Liên tục thích ứng theo kỹ thuật tấn công mới (24/7). | Kiểm tra định kỳ theo chu kỳ kiểm toán (hàng quý, hàng năm) kết hợp giám sát liên tục. |

---

## 3. Nguyên tắc "Collect Once, Comply Many" (Ánh xạ Đa chuẩn)

Khi doanh nghiệp phải tuân thủ đồng thời nhiều khung chuẩn (ISO 27001, PCI-DSS, luật bảo vệ dữ liệu cá nhân, quy định ngành), việc quản lý riêng lẻ từng bộ yêu cầu dễ gây trùng lặp công việc cho đội ngũ kỹ thuật. Giải pháp hiệu quả là xây dựng một **Bộ Kiểm soát Hợp nhất (Unified Control Framework)**:

* **Chuẩn hóa từ gốc:** Thiết kế một kiểm soát kỹ thuật duy nhất (ví dụ: *Bắt buộc MFA cho toàn bộ truy cập từ xa và tài khoản đặc quyền*) và ánh xạ kiểm soát đó tới đồng thời `ISO 27001 A.8.5`, `PCI-DSS v4.0 Req 8.4`, `NIST CSF PR.AA-03` và `TT 09/2020/TT-NHNN`.
* **Tự động hóa thu thập bằng chứng:** Kết nối trực tiếp các công cụ CI/CD, IAM, SIEM và Cloud CSPM để xuất bằng chứng định kỳ thay vì chụp ảnh màn hình thủ công trước mỗi đợt kiểm toán.

---

## Liên kết chéo trong GitBook
* Xem chi tiết cấu trúc ISO/IEC 27001:2022 và NIST CSF 2.0 tại: [ISO/IEC 27001:2022 & NIST CSF 2.0](../01-governance-frameworks/iso27001-nist-csf.md)
* Xem cách tự động hóa kiểm soát cấu hình và xuất báo cáo tuân thủ trong CI/CD tại: [Cloud Posture & Secrets Management](../../devsecops/04-iac-cloud-security/cloud-posture-secrets.md)