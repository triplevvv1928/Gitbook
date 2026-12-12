---
description: "Tổng quan kiến trúc và quy trình DevSecOps: tích hợp bảo mật tự động xuyên suốt vòng đời phát triển phần mềm (Shift-Left Security), luồng kiểm soát CI/CD và bản đồ tài liệu DevSecOps."
---

# ⚙️ DevSecOps Overview

**DevSecOps** là phương pháp tích hợp các cơ chế kiểm soát, kiểm thử và giám sát bảo mật tự động vào mọi giai đoạn của vòng đời phát triển và vận hành phần mềm (**SDLC / CI/CD**) — thay vì chỉ kiểm tra bảo mật ở bước cuối cùng trước khi phát hành.

---

## 1. Bản đồ Tài liệu DevSecOps (Navigation)

| # | Chuyên mục | Trọng tâm kỹ thuật | Công cụ tiêu biểu |
| :---: | :--- | :--- | :--- |
| **01** | [Secure SDLC & CI/CD Security](01-secure-sdlc-cicd/README.md) | Threat Modeling (STRIDE), OWASP Top 10 CI/CD, bảo mật Git, Secret Scanning, OIDC Keyless Auth và Runner Hardening. | `Gitleaks`, `TruffleHog`, `GitHub Actions`, `OIDC` |
| **02** | [Application Security Testing](02-appsec-testing/README.md) | Phân tích mã nguồn tĩnh (SAST), quản lý thư viện phụ thuộc (SCA/SBOM), kiểm thử động (DAST) và bảo mật API. | `Semgrep`, `CodeQL`, `Trivy`, `Syft`, `OWASP ZAP` |
| **03** | [Container & Kubernetes Security](03-container-kubernetes/README.md) | Tối ưu hóa Dockerfile (Distroless), ký số image (Cosign), RBAC, Pod Security, Network Policies và giám sát Runtime. | `Docker`, `Cosign`, `Kubescape`, `Kyverno`, `Falco` |
| **04** | [IaC & Cloud Security](04-iac-cloud-security/README.md) | Quét cấu hình Terraform/Helm (IaC), Policy-as-Code (OPA), đánh giá tư thế đám mây (CSPM) và quản lý bí mật tập trung. | `Checkov`, `OPA`, `Prowler`, `HashiCorp Vault` |
| **05** | [DevSecOps Pipeline & Toolkit](05-devsecops-labs-tools/README.md) | Ma trận công cụ DevSecOps theo từng pha và mẫu cấu hình Pipeline CI/CD hoàn chỉnh sẵn sàng triển khai. | `GitHub Actions`, `GitLab CI`, `SARIF` |

---

## 2. Luồng Tích hợp Bảo mật Xuyên suốt CI/CD

```text
[1. Plan & Code]      ──> Threat Modeling (STRIDE) + Pre-commit Secret Scan (Gitleaks) + Signed Commits
       │
       ▼
[2. Build & Test]     ──> SAST (Semgrep) + SCA & License Check (Trivy) + SBOM Generation (Syft)
       │
       ▼
[3. Package & Sign]   ──> Container Image Scan (Trivy) + Cryptographic Image Signing (Cosign)
       │
       ▼
[4. Deploy & IaC]     ──> IaC Scan (Checkov) + Admission Policy (Kyverno/OPA) + Dynamic Secrets (Vault)
       │
       ▼
[5. Operate & Monitor]──> DAST/API Scan (ZAP/Nuclei) + Runtime Syscall Detection (Falco -> SIEM)
```

---

## 3. Nguyên tắc Cốt lõi khi Triển khai DevSecOps

1. **Shift-Left có kiểm soát (Actionable Feedback):** Phát hiện lỗi càng sớm thì chi phí sửa chữa càng thấp, nhưng bộ lọc trong CI/CD chỉ nên chặn build (**Fail Build**) đối với các lỗ hổng **High/Critical** đã xác thực độ chính xác cao nhằm tránh làm gián đoạn tiến độ của lập trình viên.
2. **Bảo mật chính hạ tầng CI/CD (Security *of* the Pipeline):** Hệ thống build server, runner và kho artifact thường nắm giữ quyền triển khai trực tiếp lên môi trường Production; do đó phải áp dụng đặc quyền tối thiểu, xác thực ngắn hạn (**OIDC**) và cô lập môi trường thực thi.
3. **Bất biến hóa hạ tầng (Immutable Infrastructure):** Không đăng nhập SSH vào máy chủ Production để sửa thủ công; mọi thay đổi đều phải đi qua mã nguồn (**GitOps / IaC**), được quét chính sách tự động và triển khai lại từ container image đã ký số.

---

## Liên kết chéo trong GitBook
* Xem cách Red Team khai thác các thông tin nhạy cảm rò rỉ trên GitHub và Cloud tại: [Attack Surface Mapping](../red-team/01-recon-osint/attack-surface-mapping.md)
* Xem cách SOC thu thập và xử lý cảnh báo bất thường từ hạ tầng ứng dụng/cloud tại: [Log Sources & Event IDs](../blue-team/02-soc-detection/log-sources.md)