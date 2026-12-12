---
description: "Kỹ thuật triển khai kiểm thử bảo mật động (DAST) với OWASP ZAP và Nuclei, kiểm thử API tự động theo chuẩn OpenAPI/Swagger và đối chiếu OWASP API Security Top 10."
---

# DAST & API Security

Sau khi ứng dụng được triển khai lên môi trường **Staging / Ephemeral Preview**, **DAST** tương tác trực tiếp qua giao thức HTTP/HTTPS như một người dùng hoặc kẻ tấn công bên ngoài để phát hiện các lỗ hổng chỉ bộc lộ khi ứng dụng thực sự chạy.

---

## 1. Tích hợp OWASP ZAP vào CI/CD Pipeline

### 1.1. Baseline Scan (Quét thụ động nhanh cho Pull Request / Staging)
Chạy trong **1–3 phút**, không thực hiện payload tấn công gây thay đổi dữ liệu, tập trung kiểm tra Security Headers, Cookie Flags (`HttpOnly`, `Secure`, `SameSite`), cấu hình CORS và lộ thông tin lỗi:

```bash
docker run --rm -v $(pwd):/zap/wrk/:rw ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t [https://staging.target.local](https://staging.target.local) -r zap-baseline-report.html -I
```

### 1.2. API Scan dựa trên Đặc tả OpenAPI / Swagger
Truyền trực tiếp tệp `openapi.yaml` hoặc URL Swagger JSON giúp ZAP biết chính xác toàn bộ endpoint, phương thức HTTP và cấu trúc tham số đầu vào thay vì phải tự dò tìm (Spidering):

```bash
docker run --rm -v $(pwd):/zap/wrk/:rw ghcr.io/zaproxy/zaproxy:stable \
  zap-api-scan.py -t [https://staging.target.local/v3/api-docs](https://staging.target.local/v3/api-docs) \
  -f openapi -r zap-api-report.html \
  -z "-config replacer.full_list(0).description=auth \
      -config replacer.full_list(0).enabled=true \
      -config replacer.full_list(0).matchtype=REQ_HEADER \
      -config replacer.full_list(0).matchstr=Authorization \
      -config replacer.full_list(0).regex=false \
      -config replacer.full_list(0).replacement='Bearer ${STAGING_API_TOKEN}'"
```

---

## 2. Quét Hồi quy Lỗ hổng với Nuclei trong CI/CD

**Nuclei** chạy cực nhanh dựa trên các template YAML định sẵn, phù hợp để kiểm tra cấu hình sai môi trường Staging và xác minh lại các lỗ hổng đã vá (**Regression Testing**):

```bash
# Chạy Nuclei kiểm tra cấu hình sai, lộ file nhạy cảm và header bảo mật trên Staging
nuclei -u [https://staging.target.local](https://staging.target.local) \
  -tags misconfig,exposure,headers \
  -severity medium,high,critical \
  -sarif-export nuclei-results.sarif
```

---

## 3. Checklist Bảo mật API (OWASP API Security Top 10)

Các công cụ DAST tự động thường bỏ sót lỗ hổng phân quyền nghiệp vụ; do đó cần kết hợp kiểm thử tự động theo lược đồ (**Schema Fuzzing** với `Schemathesis`) và quy tắc rà soát sau:

| Mã OWASP | Tên rủi ro | Biện pháp kiểm soát kỹ thuật bắt buộc |
| :--- | :--- | :--- |
| **API1:2023** | **Broken Object Level Authorization (BOLA / IDOR)** | Kiểm tra quyền sở hữu đối tượng (`user_id == resource.owner_id`) ở tầng truy vấn dữ liệu cho mọi endpoint; ưu tiên dùng **UUIDv4** thay cho ID tự tăng tuần tự. |
| **API2:2023** | **Broken Authentication** | Áp dụng Rate Limiting cho endpoint đăng nhập/OTP; xác thực chặt chữ ký và thuật toán JWT (chặn `alg: none`, giới hạn thời gian sống `exp` ngắn). |
| **API3:2023** | **Broken Object Property Level Authorization** | Áp dụng DTO / Schema Validation rõ ràng cho cả dữ liệu đầu vào (*Mass Assignment*) và trường dữ liệu trả về (*Excessive Data Exposure*). |
| **API4:2023** | **Unrestricted Resource Consumption** | Giới hạn kích thước payload (`Content-Length`), giới hạn số lượng bản ghi mỗi trang (`limit <= 100`) và áp dụng Rate Limiting theo IP/Token. |
| **API5:2023** | **Broken Function Level Authorization (BFLA)** | Tách biệt rõ các route quản trị (`/api/admin/*`) và kiểm tra vai trò (RBAC) tập trung tại Middleware/API Gateway. |
| **API7:2023** | **Server-Side Request Forgery (SSRF)** | Áp dụng danh sách tên miền/IP cho phép (**Allowlist**) cho các tính năng Webhook, tải ảnh từ URL; chặn truy cập dải IP nội bộ (`169.254.169.254`, `10.0.0.0/8`). |
| **API8:2023** | **Security Misconfiguration** | Tắt Debug Mode/Stack Trace trên Production; cấu hình chặt **CORS** (`Access-Control-Allow-Origin` chỉ định rõ domain hợp lệ, không dùng `*` kèm `Allow-Credentials: true`). |

---

## 4. Vận hành DAST Hiệu quả & Giảm Cảnh báo Giả

1. **Cô lập dữ liệu kiểm thử:** Luôn chạy DAST Active Scan trên môi trường Staging dùng dữ liệu giả lập (*Synthetic Data*) vì các payload gửi đi có thể tạo dữ liệu rác hoặc kích hoạt gửi email/thông báo hàng loạt.
2. **Duy trì trạng thái đăng nhập (Authenticated Scanning):** Cung cấp tài khoản kiểm thử có phân quyền chuẩn (User thường và Admin) qua Header `Authorization` hoặc script xác thực để DAST quét được các endpoint nằm sau màn hình đăng nhập.
3. **Cấu hình tệp ngoại lệ (Rules Override):** Với OWASP ZAP, sử dụng tệp `.zap/rules.tsv` để hạ mức cảnh báo (`IGNORE` hoặc `WARN`) đối với các cảnh báo không áp dụng cho kiến trúc API (ví dụ cảnh báo thiếu *Anti-CSRF Token* trên REST API thuần dùng `Bearer JWT` thay vì Cookie).