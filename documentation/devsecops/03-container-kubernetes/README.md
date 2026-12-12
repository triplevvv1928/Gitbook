---
description: "Tổng quan bảo mật Container và Kubernetes theo mô hình 4C (Cloud, Cluster, Container, Code): kiến trúc phòng thủ đa lớp, nguyên tắc Zero Trust và bản đồ tài liệu mục 03."
---

# 03. Container & Kubernetes Security

Bảo mật hạ tầng Container và **Kubernetes (K8s)** tuân theo mô hình **4C của Cloud Native Security** (**Cloud → Cluster → Container → Code**). Một lỗ hổng ở lớp dưới cùng (như container chạy quyền `root` hoặc mount nhầm `docker.sock`) có thể dẫn đến thoát ly container (**Container Escape**) và chiếm toàn bộ nút mạng (**Worker Node / Cluster**).

---

## 1. Bản đồ Tài liệu mục 03 (Navigation)

| # | Chuyên đề | Trọng tâm kỹ thuật | Công cụ tiêu biểu |
| :---: | :--- | :--- | :--- |
| **1** | [Container Image Hardening](container-hardening.md) | Tối ưu hóa Dockerfile (Multi-stage, Distroless), chạy user không đặc quyền, quét CVE image và ký số xác thực chuỗi cung ứng. | `Hadolint`, `Trivy`, `Cosign`, `Docker` |
| **2** | [Kubernetes Security & Runtime](kubernetes-security.md) | Gia cố Cluster (CIS Benchmark), Pod Security Standards, RBAC, Network Policies, Admission Control và giám sát hành vi Runtime. | `Kubescape`, `Kyverno`, `OPA Gatekeeper`, `Falco` |

---

## 2. Mô hình Phòng thủ Đa lớp (4C Security Model)

```text
┌─────────────────────────────────────────────────────────────┐
│  1. CLOUD / INFRASTRUCTURE (VPC, IAM, KMS, Managed K8s)     │
│  ┌───────────────────────────────────────────────────────┐  │
│  │  2. CLUSTER (API Server, etcd, RBAC, NetworkPolicy)   │  │
│  │  ┌─────────────────────────────────────────────────┐  │  │
│  │  │  3. CONTAINER (Distroless, Non-root, Cosign)    │  │  │
│  │  │  ┌───────────────────────────────────────────┐  │  │  │
│  │  │  │  4. CODE (SAST, SCA, Secrets, Input Val)  │  │  │  │
│  │  │  └───────────────────────────────────────────┘  │  │  │
│  │  └─────────────────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

---

## 3. Nguyên tắc Cốt lõi khi Vận hành Container & K8s

1. **Bất biến hóa (Immutability):** Không cài đặt thêm gói phần mềm hay chỉnh sửa cấu hình trực tiếp bên trong container đang chạy; mọi cập nhật phải được đóng gói lại từ `Dockerfile`, quét bảo mật và triển khai bản mới.
2. **Đặc quyền tối thiểu (Least Privilege):** Chặn hoàn toàn `privileged: true`, chạy tiến trình bằng UID/GID không phải `root`, loại bỏ toàn bộ Linux Capabilities không cần thiết và bật hệ thống tệp gốc chỉ đọc (`readOnlyRootFilesystem: true`).
3. **Mặc định từ chối lưu lượng (Default-Deny Networking):** Áp dụng `NetworkPolicy` chặn toàn bộ lưu lượng Ingress/Egress mặc định giữa các Pod, chỉ mở đúng cổng giao tiếp cần thiết giữa các microservice.
4. **Kiểm soát cổng vào (Admission Control):** Dùng **Kyverno** hoặc **OPA Gatekeeper** để tự động từ chối triển khai các Pod vi phạm chính sách (ví dụ dùng thẻ `:latest`, thiếu chữ ký số Cosign hoặc mount thư mục nhạy cảm của host).

---

## Liên kết chéo trong GitBook
* Xem kỹ thuật leo thang đặc quyền và thoát ly container từ góc nhìn tấn công tại: [Linux Privilege Escalation](../../red-team/03-post-exploitation/linux-privesc.md)
* Xem cách thu thập nhật ký kiểm toán K8s và cảnh báo hành vi bất thường tại: [Log Sources & Event IDs](../../blue-team/02-soc-detection/log-sources.md)