---
description: "Tổng quan bảo mật Hạ tầng dưới dạng Mã (IaC) và Đám mây (Cloud Security): mô hình Trách nhiệm Chia sẻ (Shared Responsibility), luồng kiểm soát GitOps/IaC và bản đồ tài liệu mục 04."
---

# 04. IaC & Cloud Security

**Infrastructure as Code (IaC)** cho phép định nghĩa toàn bộ mạng, máy chủ, phân quyền IAM và cơ sở dữ liệu bằng mã nguồn (Terraform, CloudFormation, Helm). Tuy nhiên, chỉ một dòng cấu hình sai (như mở S3 Bucket công khai hoặc gán quyền `iam:*`) có thể làm lộ dữ liệu ngay khi pipeline triển khai.

---

## 1. Bản đồ Tài liệu mục 04 (Navigation)

| # | Chuyên đề | Trọng tâm kỹ thuật | Công cụ tiêu biểu |
| :---: | :--- | :--- | :--- |
| **1** | [IaC Scanning & Policy-as-Code](iac-scanning-policy.md) | Quét cấu hình sai Terraform/CloudFormation trước khi apply, viết chính sách kiểm soát bằng OPA/Rego và bảo mật tệp Terraform State. | `Checkov`, `Trivy`, `OPA / Conftest`, `Terraform` |
| **2** | [Cloud Posture & Secrets Management](cloud-posture-secrets.md) | Đánh giá tư thế đám mây (CSPM theo chuẩn CIS), thiết lập rào chắn IAM/IMDSv2/CloudTrail và quản lý bí mật động tập trung. | `Prowler`, `ScoutSuite`, `HashiCorp Vault`, `ESO`, `SOPS` |

---

## 2. Mô hình Trách nhiệm Chia sẻ (Shared Responsibility Model)

Nhà cung cấp đám mây (AWS, Azure, GCP) chịu trách nhiệm bảo mật **của** đám mây (*Security OF the Cloud* — hạ tầng vật lý, hypervisor, mạng lõi), trong khi tổ chức vận hành chịu trách nhiệm bảo mật **trên** đám mây (*Security IN the Cloud*):

| Lớp thành phần | On-Premises | IaaS (EC2 / VM) | PaaS / Managed K8s (RDS / EKS) | SaaS (M365 / GitHub) |
| :--- | :---: | :---: | :---: | :---: |
| **Dữ liệu, phân loại & mã hóa** | Khách hàng | Khách hàng | Khách hàng | Khách hàng |
| **Danh tính & phân quyền (IAM)** | Khách hàng | Khách hàng | Khách hàng | Khách hàng |
| **Cấu hình ứng dụng & API** | Khách hàng | Khách hàng | Khách hàng | Nhà cung cấp |
| **Hệ điều hành, bản vá & Firewall** | Khách hàng | Khách hàng | Chia sẻ / Nhà cung cấp | Nhà cung cấp |
| **Mạng ảo, Storage & Hypervisor** | Khách hàng | Nhà cung cấp | Nhà cung cấp | Nhà cung cấp |
| **Trung tâm dữ liệu vật lý** | Khách hàng | Nhà cung cấp | Nhà cung cấp | Nhà cung cấp |

---

## 3. Nguyên tắc Cốt lõi trong Bảo mật IaC & Cloud

1. **Kiểm tra cấu hình trước khi cấp phát (Pre-deployment Gate):** Mọi thay đổi Terraform phải chạy qua bước `terraform plan` và được quét bởi **Checkov / Trivy / OPA** trên Pull Request trước khi lệnh `terraform apply` được phép thực thi.
2. **Bảo vệ tệp Trạng thái (`Terraform State`):** Tệp `terraform.tfstate` thường chứa mật khẩu khởi tạo cơ sở dữ liệu, khóa riêng tư và thông tin hạ tầng ở dạng văn bản rõ; cần lưu trên Remote Backend có mã hóa KMS, khóa truy cập đồng thời và chặn truy cập công khai.
3. **Loại bỏ thông tin xác thực tĩnh:** Ưu tiên cấp phát bí mật ngắn hạn tự động (**Dynamic Secrets**) thông qua **HashiCorp Vault** hoặc **IAM Roles** thay vì lưu cứng chuỗi kết nối trong mã nguồn hay biến môi trường cố định.
4. **Phát hiện trôi cấu hình (Drift Detection):** Lập lịch quét định kỳ môi trường Cloud thực tế so với trạng thái khai báo trong Git để phát hiện các chỉnh sửa thủ công ngoài luồng CI/CD.

---

## Liên kết chéo trong GitBook
* Xem cách Red Team dò tìm Cloud Bucket mở công khai và khai thác lỗ hổng SSRF lấy khóa IAM từ Metadata Service tại: [Attack Surface Mapping](../../red-team/01-recon-osint/attack-surface-mapping.md) và [Web Exploitation (OWASP)](../../red-team/02-initial-access/web-vulnerabilities.md)
* Xem cách thu thập nhật ký kiểm toán Cloud (AWS CloudTrail, Azure Activity Log) về SIEM tại: [Log Sources & Event IDs](../../blue-team/02-soc-detection/log-sources.md)