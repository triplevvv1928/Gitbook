---
description: "Tổng quan bảo mật vòng đời phát triển phần mềm (Secure SDLC), mô hình hóa mối đe dọa (Threat Modeling - STRIDE) và 10 rủi ro bảo mật hàng đầu trên hệ thống CI/CD (OWASP Top 10 CI/CD)."
---

# 01. Secure SDLC & CI/CD Security

Bảo mật giai đoạn đầu của vòng đời phần mềm tập trung vào hai trụ cột: **thiết kế an toàn trước khi viết mã (Threat Modeling)** và **bảo vệ toàn vẹn quy trình lưu trữ mã nguồn, xây dựng, đóng gói (Git & CI/CD Pipeline Security)**.

---

## 1. Tài liệu trong chuyên mục
* [Git & CI/CD Pipeline Hardening](git-secrets-hardening.md) — Cấu hình bảo mật kho mã nguồn Git, chặn rò rỉ Secret tự động, xác thực OIDC không dùng khóa tĩnh và cô lập CI/CD Runner.

---

## 2. Mô hình hóa Mối đe dọa (Threat Modeling — STRIDE)

Thực hiện ngay ở giai đoạn thiết kế tính năng mới để nhận diện sớm các lỗ hổng kiến trúc mà công cụ quét mã nguồn tự động khó phát hiện:

| Chữ cái | Mối đe dọa (Threat) | Thuộc tính bị vi phạm | Biện pháp giảm thiểu thiết kế tiêu biểu |
| :---: | :--- | :--- | :--- |
| **S** | **Spoofing** (Giả mạo danh tính) | Authentication | Áp dụng OAuth2/OIDC, MFA, mTLS giữa các microservice. |
| **T** | **Tampering** (Sửa đổi dữ liệu trái phép) | Integrity | Chữ ký số (HMAC/JWT), kiểm tra toàn vẹn đầu vào, phân quyền ghi chặt chẽ. |
| **R** | **Repudiation** (Chối bỏ hành động) | Non-repudiation | Ghi Audit Log bất biến (kèm User ID, Timestamp UTC, IP, Correlation ID). |
| **I** | **Information Disclosure** (Lộ lọt thông tin) | Confidentiality | Mã hóa TLS 1.3 đường truyền, mã hóa dữ liệu nghỉ (AES-256), ẩn chi tiết lỗi hệ thống. |
| **D** | **Denial of Service** (Từ chối dịch vụ) | Availability | Rate Limiting, phân trang API, giới hạn kích thước payload, Auto-scaling. |
| **E** | **Elevation of Privilege** (Leo thang đặc quyền) | Authorization | Kiểm tra phân quyền ở phía máy chủ (RBAC/ABAC) cho mọi endpoint và đối tượng. |

---

## 3. OWASP Top 10 CI/CD Security Risks

| Mã rủi ro | Tên rủi ro | Kịch bản tấn công phổ biến & Hướng phòng chống |
| :--- | :--- | :--- |
| **CICD-SEC-1** | **Insufficient Flow Control Mechanisms** | Kẻ tấn công đẩy trực tiếp mã độc vào nhánh `main` hoặc kích hoạt deploy Production mà không qua bước duyệt (*Code Review / Approval Gate*). |
| **CICD-SEC-2** | **Inadequate Identity & Access Management** | Tài khoản service hoặc token CI/CD được cấp quyền quá rộng (ví dụ quyền Admin toàn bộ tổ chức GitHub hoặc AWS). |
| **CICD-SEC-3** | **Dependency Chain Abuse** | Lợi dụng *Dependency Confusion* hoặc *Typosquatting* để ép pipeline tải gói thư viện độc hại từ kho công khai thay vì kho nội bộ. |
| **CICD-SEC-4** | **Poisoned Pipeline Execution (PPE)** | Kẻ tấn công gửi Pull Request từ fork bên ngoài sửa đổi tệp cấu hình pipeline (`.github/workflows/`) để thực thi lệnh độc hại trên Runner và đánh cắp Secrets. |
| **CICD-SEC-5** | **Insufficient PBAC (Pipeline-Based Access Controls)** | Runner dùng chung giữa nhiều dự án không dọn dẹp môi trường sau mỗi lần chạy, làm lộ biến môi trường hoặc cache của dự án khác. |
| **CICD-SEC-6** | **Insufficient Credential Hygiene** | Lưu cứng API Key, AWS Secret Key, mật khẩu DB trong mã nguồn hoặc biến môi trường dạng rõ không xoay vòng định kỳ. |
| **CICD-SEC-7** | **Insecure System Configuration** | Self-hosted Runner chạy với quyền `root` / `SYSTEM` trên máy chủ nội bộ có quyền truy cập trực tiếp vào mạng Production. |
| **CICD-SEC-8** | **Ungoverned Usage of 3rd Party Services** | Sử dụng các GitHub Action / Plugin bên thứ ba không kiểm soát phiên bản (gắn tag `@main` thay vì commit SHA cố định). |
| **CICD-SEC-9** | **Improper Artifact Integrity Validation** | Không ký số và kiểm tra chữ ký của Container Image / Binary trước khi triển khai lên Kubernetes. |
| **CICD-SEC-10** | **Insufficient Logging and Visibility** | Thiếu ghi nhận nhật ký ai đã thay đổi cấu hình pipeline, phê duyệt release hoặc truy xuất secret. |