---
description: "Quản trị rủi ro bên thứ ba và chuỗi cung ứng (TPRM & C-SCRM - NIST SP 800-161): phân tầng nhà cung cấp, quy trình thẩm định SOC 2/ISO 27001, điều khoản hợp đồng và giám sát liên tục."
---

# Third-Party & Supply Chain Risk

Nhiều sự cố nghiêm trọng tại doanh nghiệp bắt nguồn từ đối tác bên ngoài — nhà cung cấp SaaS, đơn vị gia công phần mềm, hoặc thư viện mã nguồn mở tích hợp trong sản phẩm. **TPRM (Third-Party Risk Management)** và **C-SCRM (Cyber Supply Chain Risk Management — NIST SP 800-161)** giúp kiểm soát rủi ro xuyên suốt vòng đời hợp tác với đối tác.

---

## 1. Phân tầng Nhà cung cấp (Vendor Tiering Model)

Không phải mọi nhà cung cấp đều cần quy trình thẩm định giống nhau. Phân tầng ngay từ bước khởi tạo giúp tập trung nguồn lực vào các đối tác có mức độ rủi ro cao nhất:

| Phân tầng | Tiêu chí phân loại | Yêu cầu thẩm định & Tần suất đánh giá |
| :--- | :--- | :--- |
| **Tier 1 — Critical** | Truy cập trực tiếp mạng nội bộ, tích hợp API vào hệ thống lõi, lưu trữ/xử lý dữ liệu nhạy cảm lớn (PII, tài chính) hoặc ảnh hưởng trực tiếp tới vận hành liên tục. | Bắt buộc báo cáo kiểm toán độc lập (**SOC 2 Type II** hoặc **ISO/IEC 27001**), bảng câu hỏi chi tiết (**SIG Core / CAIQ**), kết quả Pentest gần nhất; đánh giá lại **hàng năm**. |
| **Tier 2 — High / Moderate** | Lưu trữ dữ liệu nội bộ mức trung bình, cung cấp dịch vụ SaaS phụ trợ không kết nối sâu vào hạ tầng cốt lõi. | Bảng câu hỏi bảo mật rút gọn (**SIG Lite**), xác minh mã hóa và MFA; đánh giá lại **mỗi 18–24 tháng**. |
| **Tier 3 — Low** | Không truy cập mạng nội bộ và không lưu trữ/xử lý dữ liệu của tổ chức (ví dụ: nhà cung cấp văn phòng phẩm, phần mềm chạy cục bộ độc lập). | Rà soát điều khoản bảo mật cơ bản trong hợp đồng; không yêu cầu thẩm định kỹ thuật định kỳ. |

---

## 2. Quy trình Quản trị Rủi ro Bên thứ ba 5 Giai đoạn

```text
[1. Tiering & Onboarding] ──> Phân loại mức độ rủi ro trước khi ký hợp đồng hoặc cấp quyền truy cập
         │
         ▼
[2. Due Diligence]        ──> Thẩm định chứng nhận (SOC 2 Type II, ISO 27001, PCI-DSS) & Bảng hỏi SIG/CAIQ
         │
         ▼
[3. Contracting & SLA]    ──> Ký NDA, DPA (Bảo vệ dữ liệu), Right-to-Audit và SLA thông báo sự cố (24–72h)
         │
         ▼
[4. Continuous Monitoring]──> Theo dõi rò rỉ dữ liệu, điểm an ninh biên ngoài, biến động dịch vụ & SBOM
         │
         ▼
[5. Offboarding]          ──> Thu hồi toàn bộ API Key/VPN/SSO và yêu cầu chứng nhận hủy dữ liệu an toàn
```

---

## 3. Checklist Thẩm định & Điều khoản Hợp đồng Bắt buộc

### 3.1. Điểm trọng tâm khi đọc Báo cáo Kiểm toán Nhà cung cấp (`SOC 2 Type II` / `ISO 27001`)
* **Phạm vi báo cáo (Scope):** Đảm bảo đúng dịch vụ, sản phẩm và trung tâm dữ liệu / vùng Cloud mà tổ chức dự định sử dụng nằm trong phạm vi được kiểm toán.
* **Thời hạn hiệu lực (Review Period):** Báo cáo SOC 2 Type II thường bao phủ giai đoạn 6–12 tháng gần nhất; nếu báo cáo đã cũ trên 12 tháng, yêu cầu đối tác cung cấp **Bridge Letter** xác nhận không có thay đổi tiêu cực về kiểm soát.
* **Các ngoại lệ kiểm toán (Exceptions / Qualified Opinion):** Đọc kỹ mục mô tả các kiểm soát chưa đạt trong kỳ kiểm toán và kế hoạch khắc phục của nhà cung cấp.
* **Subservice Organizations (Bên thứ tư — Fourth Parties):** Xác định các nhà cung cấp hạ tầng phía sau đối tác (ví dụ AWS, Azure, Cloudflare) và phân định rõ trách nhiệm bảo mật.

### 3.2. Các Điều khoản Bảo mật Cần có trong Hợp đồng & DPA
1. **Cam kết Thông báo Sự cố (Breach Notification SLA):** Yêu cầu đối tác thông báo chính thức trong vòng **24–72 giờ** kể từ khi phát hiện sự cố rò rỉ hoặc xâm nhập ảnh hưởng đến dữ liệu của tổ chức.
2. **Quyền Kiểm toán (Right to Audit):** Cho phép tổ chức hoặc đơn vị kiểm toán độc lập do tổ chức chỉ định đánh giá tuân thủ khi có dấu hiệu rủi ro nghiêm trọng.
3. **Sở hữu & Hoàn trả/Hủy Dữ liệu (Data Ownership & Destruction):** Quy định rõ dữ liệu thuộc quyền sở hữu của tổ chức; khi chấm dứt hợp đồng, đối tác phải bàn giao toàn bộ dữ liệu và cung cấp **Chứng thư Hủy Dữ liệu (Certificate of Destruction)** theo chuẩn NIST SP 800-88.
4. **Kiểm soát Nhà thầu phụ (Sub-processor Control):** Yêu cầu đối tác thông báo trước và được sự đồng ý bằng văn bản trước khi chuyển dữ liệu sang một bên thứ tư mới.

---

## 4. Kiểm soát Rủi ro Chuỗi Cung ứng Phần mềm (Software Supply Chain)

Đối với các nhà cung cấp phần mềm đóng gói hoặc dịch vụ phát triển ứng dụng, kết hợp quản trị GRC với kiểm soát kỹ thuật DevSecOps:

* **Yêu cầu bàn giao SBOM (Software Bill of Materials):** Yêu cầu nhà cung cấp đính kèm tệp SBOM chuẩn **CycloneDX** hoặc **SPDX** cho từng phiên bản bàn giao để tổ chức chủ động tra cứu khi có lỗ hổng Zero-day mới.
* **Xác minh tính toàn vẹn gói phát hành:** Đối chiếu mã băm SHA256 và chữ ký số (GPG / Sigstore Cosign) của bản cài đặt trước khi đưa vào môi trường nội bộ.
* **Giới hạn phạm vi tích hợp (Least-Privilege Integration):** Khi kết nối ứng dụng SaaS qua OAuth2 hoặc Webhook, chỉ cấp đúng các quyền (Scopes) tối thiểu cần thiết thay vì quyền quản trị toàn bộ Tenant.

---

## Góc nhìn Phòng thủ & Tấn công (Red vs. Blue)
* **Góc nhìn Red Team:** Khi biên ngoài của mục tiêu chính được gia cố chặt chẽ, kẻ tấn công thường chuyển hướng sang xâm nhập các đối tác có kết nối VPN Site-to-Site, tài khoản nhà thầu hỗ trợ từ xa hoặc lạm dụng lỗ hổng trên phần mềm quản trị tập trung của bên thứ ba để xâm nhập gián tiếp (**Trusted Relationship — MITRE ATT&CK `T1199`**).
* **Góc nhìn Blue Team:** Cô lập mọi kết nối của đối tác vào vùng mạng riêng (Partner DMZ / Jump Host có giám sát phiên), áp dụng xác thực đa yếu tố (MFA) bắt buộc, cấp quyền truy cập theo thời gian thực (**Just-in-Time Access**) và tạo luật cảnh báo riêng trên SIEM cho các hoạt động ngoài giờ từ tài khoản nhà thầu.