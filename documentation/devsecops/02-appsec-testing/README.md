---
description: "Tổng quan kiểm thử bảo mật ứng dụng tự động (AppSec Testing): phân tích mã nguồn tĩnh (SAST), phân tích thành phần phần mềm (SCA/SBOM), kiểm thử động (DAST) và bảo mật API."
---

# 02. Application Security Testing

**Application Security Testing (AST)** kết hợp nhiều phương pháp phân tích khác nhau để phát hiện lỗ hổng từ khi mã nguồn vừa được viết cho tới khi ứng dụng vận hành thực tế trên môi trường Staging/Production.

---

## 1. Bản đồ Tài liệu mục 02 (Navigation)

| # | Chuyên đề | Trọng tâm kỹ thuật | Công cụ tiêu biểu |
| :---: | :--- | :--- | :--- |
| **1** | [SAST, SCA & SBOM](sast-sca-sbom.md) | Phân tích mã nguồn tĩnh (White-box), quét thư viện bên thứ ba (CVE/License), xuất định dạng SARIF và tạo danh mục thành phần phần mềm SBOM. | `Semgrep`, `CodeQL`, `Bandit`, `Trivy`, `Syft`, `Grype` |
| **2** | [DAST & API Security](dast-api-security.md) | Kiểm thử ứng dụng đang chạy (Black-box), quét tự động theo chuẩn OpenAPI/Swagger, đối chiếu OWASP API Security Top 10 và tinh chỉnh False Positive. | `OWASP ZAP`, `Nuclei`, `Schemathesis` |

---

## 2. So sánh Các Phương pháp Kiểm thử Bảo mật Ứng dụng

| Tiêu chí | SAST (Static AST) | SCA (Software Composition Analysis) | DAST (Dynamic AST) |
| :--- | :--- | :--- | :--- |
| **Phương pháp tiếp cận** | White-box (phân tích mã nguồn, AST, luồng dữ liệu Taint Analysis). | Phân tích tệp khai báo thư viện (`package.json`, `pom.xml`, `requirements.txt`, `go.mod`). | Black-box (gửi request HTTP/API thực tế tới ứng dụng đang chạy). |
| **Giai đoạn trong CI/CD** | Pull Request / Commit (trước khi Build). | Pull Request / Build & Package. | Staging / Pre-Production (sau khi Deploy). |
| **Điểm mạnh** | Chỉ ra chính xác **tệp và dòng code** gây lỗi (SQLi, XSS, Hardcoded Secret, SSRF). | Phát hiện nhanh các thư viện mã nguồn mở chứa **CVE đã biết** hoặc vi phạm bản quyền. | Phát hiện lỗi cấu hình máy chủ, CORS, Header bảo mật, xác thực và lỗi logic khi vận hành. |
| **Hạn chế** | Dễ sinh cảnh báo giả (False Positive) nếu không tinh chỉnh rule theo framework. | Không phát hiện được lỗ hổng trong mã nghiệp vụ do đội ngũ tự viết. | Thời gian quét lâu hơn; cần cấu hình phiên đăng nhập (Auth) để quét sâu bên trong. |

---

## 3. Nguyên tắc Triển khai Quality Gate trong CI/CD

* **Incremental Scan trên Pull Request:** Chỉ quét phần mã thay đổi (*Diff-aware scanning*) ở bước Pull Request để giữ thời gian phản hồi dưới **2–5 phút**; chạy quét toàn bộ kho mã nguồn (*Full Scan*) định kỳ hàng đêm.
* **Chuẩn hóa đầu ra về định dạng SARIF:** Xuất kết quả từ mọi công cụ (Semgrep, Trivy, ZAP) sang chuẩn <Expansion term="SARIF">Định dạng JSON tiêu chuẩn dùng để tổng hợp và hiển thị cảnh báo phân tích tĩnh trên GitHub Security hoặc DefectDojo.</Expansion> để quản lý tập trung tại một bảng điều khiển duy nhất.