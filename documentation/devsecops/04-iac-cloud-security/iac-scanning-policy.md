---
description: "Kỹ thuật quét cấu hình Hạ tầng dưới dạng Mã (IaC Scanning) với Checkov và Trivy, viết chính sách Policy-as-Code bằng Open Policy Agent (OPA / Rego) và bảo mật tệp Terraform State."
---

# IaC Scanning & Policy-as-Code

Quét tĩnh mã nguồn hạ tầng (**IaC Scanning**) kết hợp với **Policy-as-Code** giúp chuẩn hóa tiêu chuẩn bảo mật thành các quy tắc tự động, ngăn chặn việc khởi tạo tài nguyên đám mây không an toàn ngay từ giai đoạn Pull Request.

---

## 1. Quét Cấu hình Sai IaC với Checkov và Trivy

### 1.1. Quét mã Terraform, CloudFormation và Helm bằng Checkov
**Checkov** tích hợp sẵn hơn 1.000 quy tắc kiểm tra theo chuẩn CIS Benchmark cho AWS, Azure, GCP và Kubernetes:

```bash
# Quét thư mục mã nguồn Terraform, xuất báo cáo SARIF và chặn pipeline nếu gặp lỗi mức HIGH/CRITICAL
checkov -d ./terraform \
  --framework terraform \
  --check HIGH,CRITICAL \
  --output cli --output sarif --output-file-path console,checkov-results.sarif
```

### 1.2. Quét trên tệp kế hoạch thực thi (`terraform plan`) bằng Trivy
Quét trực tiếp tệp kế hoạch `tfplan.json` giúp công cụ đánh giá chính xác giá trị biến sau khi đã nội suy (Interpolated Values) thay vì chỉ đọc cú pháp tĩnh:

```bash
# 1. Xuất kế hoạch triển khai Terraform sang định dạng JSON
terraform init -backend=false
terraform plan -out=tfplan.binary
terraform show -json tfplan.binary > tfplan.json

# 2. Quét tệp kế hoạch bằng Trivy
trivy config --severity HIGH,CRITICAL --exit-code 1 tfplan.json
```

---

## 2. Áp đặt Quy chuẩn Tổ chức với Policy-as-Code (`OPA` & `Conftest`)

Khi các bộ quy tắc mặc định chưa đáp ứng đặc thù nghiệp vụ (ví dụ: bắt buộc gắn thẻ `Owner` và `Environment`, cấm mở cổng SSH `22` ra `0.0.0.0/0`, hoặc chỉ cho phép triển khai tại vùng `ap-southeast-1`), đội ngũ bảo mật sử dụng **Open Policy Agent (OPA)** với ngôn ngữ **Rego** và công cụ **Conftest**.

### Ví dụ Chính sách Rego (`policy/terraform_security.rego`)

```rego
package main

import rego.v1

# 1. Chặn mở cổng quản trị (22, 3389) ra toàn bộ Internet (0.0.0.0/0)
deny contains msg if {
    resource := input.resource_changes[_]
    resource.type == "aws_security_group_rule"
    resource.change.after.type == "ingress"
    resource.change.after.cidr_blocks[_] == "0.0.0.0/0"
    port := resource.change.after.from_port
    port <= 22
    resource.change.after.to_port >= 22
    msg := sprintf("Security Group '%s' không được phép mở cổng 22 ra 0.0.0.0/0", [resource.address])
}

# 2. Bắt buộc mọi tài nguyên có gắn tag phải khai báo đủ 'Environment' và 'Owner'
deny contains msg if {
    resource := input.resource_changes[_]
    tags := resource.change.after.tags
    not tags.Environment
    msg := sprintf("Tài nguyên '%s' thiếu thẻ bắt buộc 'Environment'", [resource.address])
}
```

### Chạy kiểm tra chính sách OPA trong CI/CD
```bash
conftest test tfplan.json --policy ./policy --fail-on-warn
```

---

## 3. Bảo mật Tệp Trạng thái Terraform (`terraform.tfstate`)

Tệp `terraform.tfstate` lưu ánh xạ giữa mã nguồn và tài nguyên thực tế trên Cloud, bao gồm cả mật khẩu khởi tạo DB, khóa chứng chỉ SSL và token API dưới dạng văn bản rõ.

### Thực hành Chuẩn cho Remote Backend (AWS S3 + KMS + DynamoDB)

1. **Không commit tệp `*.tfstate` hoặc `*.tfvars` chứa bí mật lên Git** (khai báo rõ trong `.gitignore`).
2. **Lưu trữ tập trung trên Remote Backend được mã hóa:**
   * Bật mã hóa phía máy chủ bằng **AWS KMS (`sse_algorithm = "aws:kms"`)**.
   * Bật **Bucket Versioning** để khôi phục trạng thái nếu tệp bị hỏng hoặc sửa đổi nhầm.
   * Bật **Block Public Access** ở cấp độ S3 Bucket và giới hạn IAM Policy chỉ cho phép Role của CI/CD Pipeline truy cập.
   * Dùng **DynamoDB State Locking** để ngăn hai pipeline chạy `terraform apply` đồng thời làm xung đột trạng thái.

```hcl
terraform {
  backend "s3" {
    bucket         = "org-prod-terraform-state"
    key            = "core-network/terraform.tfstate"
    region         = "ap-southeast-1"
    encrypt        = true
    kms_key_id     = "arn:aws:kms:ap-southeast-1:123456789012:key/abcd1234-5678-90ef-ghij-klmnopqrstuv"
    dynamodb_table = "terraform-state-locks"
  }
}
```

---

## Góc nhìn Phòng thủ & Tấn công (Red vs. Blue)
* **Góc nhìn Red Team:** Khi xâm nhập được vào kho mã nguồn nội bộ hoặc S3 Bucket cấu hình sai quyền đọc, tệp `terraform.tfstate` thường là mục tiêu giá trị cao vì chứa sẵn mật khẩu quản trị RDS, chuỗi kết nối Redis và thông tin kiến trúc mạng nội bộ.
* **Góc nhìn Blue Team:** Bật cảnh báo CloudTrail (`s3:GetObject`) đối với các truy cập vào S3 Bucket lưu Terraform State phát sinh từ IP hoặc IAM Principal không thuộc CI/CD Runner hợp lệ.