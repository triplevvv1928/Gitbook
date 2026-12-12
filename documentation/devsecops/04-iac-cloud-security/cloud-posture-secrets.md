---
description: "Đánh giá tư thế bảo mật đám mây (CSPM) với Prowler/ScoutSuite, gia cố IAM/IMDSv2/CloudTrail và quản lý bí mật tập trung với HashiCorp Vault, External Secrets Operator và SOPS."
---

# Cloud Posture & Secrets Management

Sau khi hạ tầng đã được triển khai lên đám mây, tổ chức cần duy trì giám sát liên tục cấu hình tài khoản (**CSPM**) và quản lý vòng đời thông tin nhạy cảm (**Secrets Management**) để ngăn chặn leo thang đặc quyền và rò rỉ khóa truy cập.

---

## 1. Đánh giá Tư thế Bảo mật Đám mây (CSPM)

Các công cụ **CSPM (Cloud Security Posture Management)** quét tự động toàn bộ dịch vụ trên tài khoản Cloud (IAM, S3, EC2, VPC, RDS, KMS, EKS) dựa trên chuẩn **CIS Cloud Foundations Benchmark**:

```bash
# 1. Quét tài khoản AWS theo chuẩn CIS Benchmark bằng Prowler và xuất báo cáo HTML/JSON
prowler aws --compliance cis_3.0_aws --severity high critical -M html json-ocsf

# 2. Đánh giá đa đám mây (AWS, Azure, GCP) bằng ScoutSuite
scout aws --report-dir ./scout-report
```

---

## 2. Rào chắn Bảo mật Nền tảng Đám mây (Cloud Guardrails)

| Lĩnh vực kiểm soát | Cấu hình gia cố trọng tâm | Rủi ro được ngăn chặn |
| :--- | :--- | :--- |
| **IAM & Tổ chức (Organizations)** | Áp dụng **Service Control Policies (SCPs)** cấm tắt CloudTrail, cấm tạo tài khoản Root Access Key và bắt buộc MFA cho mọi thao tác nhạy cảm. | Ngăn kẻ tấn công vô hiệu hóa hệ thống ghi log hoặc mở rộng quyền vượt ranh giới tài khoản. |
| **Instance Metadata (IMDSv2)** | Bắt buộc sử dụng **IMDSv2** (`http_tokens = "required"`) trên toàn bộ máy ảo EC2 và bật `http_put_response_hop_limit = 1` cho nút Kubernetes. | Chặn lỗ hổng **SSRF** đơn thuần đọc trộm IAM Role Credentials từ địa chỉ `169.254.169.254`. |
| **Lưu trữ dữ liệu (S3 / Storage)** | Bật **Account-level Block Public Access**, bắt buộc kết nối HTTPS (`aws:SecureTransport`) và mã hóa mặc định bằng KMS CMK. | Loại bỏ nguy cơ rò rỉ dữ liệu do vô tình đặt quyền Public Read trên bucket. |
| **Giám sát & Phát hiện (Logging)** | Bật **Multi-region CloudTrail** ghi log vào S3 Bucket khóa bằng **Object Lock (WORM)**, kết hợp **AWS GuardDuty** và **VPC Flow Logs**. | Đảm bảo đội SOC có đầy đủ dữ liệu điều tra sự cố mà kẻ tấn công không thể xóa dấu vết. |

---

## 3. Quản lý Bí mật Tập trung (Secrets Management)

### 3.1. Cấp phát Bí mật Động với HashiCorp Vault (`Dynamic Secrets`)
Thay vì tạo một tài khoản cơ sở dữ liệu tĩnh dùng chung nhiều năm, ứng dụng xác thực với **HashiCorp Vault** (qua Kubernetes ServiceAccount hoặc AWS IAM Auth) để nhận cặp tài khoản/mật khẩu PostgreSQL/MySQL tạm thời có thời gian sống (**TTL**) chỉ **1–4 giờ**. Khi hết hạn, Vault tự động thu hồi tài khoản trên cơ sở dữ liệu.

### 3.2. Đồng bộ Bí mật an toàn vào Kubernetes (`External Secrets Operator — ESO`)
Tránh lưu tệp `secret.yaml` chứa chuỗi Base64 (vốn dễ dàng giải mã ngược) trong kho Git. **External Secrets Operator** tự động đồng bộ bí mật từ **HashiCorp Vault** hoặc **AWS Secrets Manager** vào cụm Kubernetes:

```yaml
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: payment-db-credentials
  namespace: production
spec:
  refreshInterval: "1h"
  secretStoreRef:
    name: vault-backend
    kind: ClusterSecretStore
  target:
    name: payment-db-secret
    creationPolicy: Owner
  data:
    - secretKey: DB_PASSWORD
      remoteRef:
        key: secret/data/production/payment-db
        property: password
```

### 3.3. Mã hóa Tệp Cấu hình trong Git với Mozilla `SOPS` + `age`
Khi cần lưu các tham số cấu hình nhạy cảm trực tiếp trong kho GitOps, sử dụng **SOPS** để chỉ mã hóa phần **giá trị (Value)** trong tệp YAML/JSON và giữ nguyên tên khóa (Key), giúp dễ dàng review thay đổi trên Pull Request:

```bash
# Mã hóa tệp secrets.yaml bằng khóa công khai age trước khi commit lên Git
sops --encrypt --age age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p \
  --encrypted-regex '^(data|stringData|password|api_key)$' \
  secrets.yaml > secrets.enc.yaml
```

---

## Góc nhìn Phòng thủ & Tấn công (Red vs. Blue)
* **Góc nhìn Red Team:** Sau khi chiếm được quyền RCE trên ứng dụng web chạy trên Cloud hoặc lộ IAM Access Key từ CI/CD, kẻ tấn công thường chạy `aws sts get-caller-identity`, liệt kê quyền IAM, gọi dịch vụ Metadata (`169.254.169.254`) hoặc truy vấn AWS Secrets Manager / SSM Parameter Store để leo thang lên quyền quản trị tài khoản Cloud.
* **Góc nhìn Blue Team:** Kích hoạt cảnh báo phát hiện hành vi bất thường trên Cloud (như gọi API `GetSecretValue` hàng loạt từ IP lạ, tạo IAM User/Access Key mới, hoặc sử dụng IAM Role của EC2 từ một địa chỉ IP bên ngoài hạ tầng AWS).