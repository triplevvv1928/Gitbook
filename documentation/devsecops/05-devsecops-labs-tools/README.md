---
description: "Tổng hợp ma trận công cụ DevSecOps theo từng giai đoạn SDLC, quy trình tập trung hóa lỗ hổng (ASPM / DefectDojo) và bản đồ tài liệu mục 05."
---

# 05. DevSecOps Pipeline & Toolkit

Một kiến trúc **DevSecOps** hiệu quả không phụ thuộc vào một công cụ đơn lẻ mà kết hợp nhiều bộ kiểm tra chuyên biệt tại từng điểm kiểm soát (**Quality Gates**) trong đường ống CI/CD, sau đó hợp nhất kết quả về một nền tảng quản lý lỗ hổng tập trung.

---

## 1. Bản đồ Tài liệu mục 05 (Navigation)

| # | Chuyên đề | Trọng tâm nội dung |
| :---: | :--- | :--- |
| **1** | [End-to-End CI/CD Pipeline Template](cicd-pipeline-template.md) | Mẫu workflow GitHub Actions hoàn chỉnh tích hợp Secret Scan, SAST, SCA, IaC Scan, Container Scan, SBOM, ký số Cosign và DAST. |

---

## 2. Ma trận Công cụ DevSecOps theo Giai đoạn SDLC

| Giai đoạn | Mục tiêu kiểm soát | Công cụ Mã nguồn mở (OSS) | Giải pháp Thương mại tiêu biểu | Định dạng đầu ra chuẩn |
| :--- | :--- | :--- | :--- | :--- |
| **1. Plan & Design** | Mô hình hóa mối đe dọa (STRIDE), xác định yêu cầu bảo mật. | `OWASP Threat Dragon`, `pytm` | `IriusRisk`, `ThreatModeler` | JSON / Markdown |
| **2. Code & Pre-commit** | Chặn rò rỉ API Key, mật khẩu ngay trên máy lập trình viên. | `Gitleaks`, `TruffleHog`, `pre-commit` | `GitHub Secret Protection`, `GitGuardian` | SARIF / JSON |
| **3. Build & AppSec** | Phân tích mã nguồn tĩnh (SAST) và thư viện phụ thuộc (SCA/SBOM). | `Semgrep`, `CodeQL`, `Trivy`, `Syft`, `Grype` | `Snyk`, `Checkmarx`, `SonarQube Enterprise` | SARIF / CycloneDX |
| **4. Package & Sign** | Quét lỗ hổng Container Image và ký số xác thực nguồn gốc. | `Hadolint`, `Trivy`, `Cosign (Sigstore)` | `Prisma Cloud`, `Wiz`, `Aqua Security` | SARIF / Attestation |
| **5. Deploy & IaC** | Kiểm tra cấu hình Terraform/K8s, Policy-as-Code và cấp phát bí mật. | `Checkov`, `OPA / Conftest`, `Kyverno`, `Vault` | `Terraform Cloud Sentinel`, `Doppler` | SARIF / JSON |
| **6. Verify (Staging)** | Kiểm thử động ứng dụng Web/API đang chạy (DAST). | `OWASP ZAP`, `Nuclei`, `Schemathesis` | `Burp Suite Enterprise`, `Invicti` | SARIF / HTML / JSON |
| **7. Runtime & Cloud** | Giám sát Syscall bất thường, cấu hình Cloud (CSPM) và Audit Log. | `Falco`, `Kubescape`, `Prowler`, `Wazuh` | `CrowdStrike Falcon`, `Datadog Cloud SIEM` | OCSF / Syslog / JSON |

---

## 3. Quản lý Lỗ hổng Tập trung (ASPM & DefectDojo)

Khi vận hành đồng thời nhiều công cụ quét (Gitleaks, Semgrep, Trivy, Checkov, OWASP ZAP), cùng một lỗ hổng có thể bị báo cáo lặp lại qua nhiều lần chạy build. Đội ngũ DevSecOps thường đẩy toàn bộ tệp kết quả **SARIF / JSON** về nền tảng quản lý tập trung như **DefectDojo** (mã nguồn mở) hoặc **GitHub Advanced Security**:

1. **Khử trùng lặp (Deduplication):** Tự động gộp các cảnh báo giống nhau dựa trên mã quy tắc (CWE/CVE), đường dẫn tệp và số dòng code để tránh làm quá tải lập trình viên.
2. **Làm giàu ngữ cảnh & Chấm điểm ưu tiên:** Kết hợp mức độ nghiêm trọng kỹ thuật (CVSS) với dữ liệu khai thác thực tế (**EPSS** và danh mục **CISA KEV**) và mức độ tiếp xúc Internet của dịch vụ để ưu tiên vá trước các lỗ hổng có khả năng bị khai thác cao.
3. **Đồng bộ hóa tác vụ (Ticketing Integration):** Tự động tạo ticket trên **Jira / GitHub Issues** kèm hướng dẫn khắc phục cụ thể và theo dõi thời hạn SLA theo từng mức độ nghiêm trọng.

---

## Liên kết chéo trong GitBook
* Xem cách tự động hóa luồng thu thập và làm giàu dữ liệu lỗ hổng từ góc nhìn SOC tại: [SOAR & Automation](../../blue-team/06-tools-labs/automation.md)
* Xem quy chuẩn phân loại mức độ nghiêm trọng CVSS và SLA xử lý tại: [Reporting & Remediation](../../red-team/06-tools-reporting/reporting-remediation.md)