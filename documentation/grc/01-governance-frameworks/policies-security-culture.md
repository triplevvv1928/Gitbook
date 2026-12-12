---
description: "Hệ thống phân cấp văn bản quản trị an toàn thông tin (Policy, Standard, Procedure, Guideline), quy trình quản lý ngoại lệ chính sách (Policy Exception) và đo lường văn hóa bảo mật."
---

# Security Policies & Awareness

Chính sách bảo mật chỉ phát huy tác dụng khi được cấu trúc rõ ràng, dễ tra cứu và chuyển hóa được thành các tiêu chuẩn kỹ thuật cụ thể cho đội ngũ vận hành.

---

## 1. Hệ thống Phân cấp Văn bản An toàn thông tin

| Cấp độ | Loại tài liệu | Tính chất & Đối tượng áp dụng | Ví dụ thực tế |
| :---: | :--- | :--- | :--- |
| **1** | **Policy (Chính sách)** | **Bắt buộc tuân thủ**, ngắn gọn, mang tính định hướng cao, ít thay đổi; do Ban điều hành phê duyệt. | *Chính sách Kiểm soát Truy cập (Access Control Policy)*, *Chính sách Phân loại Dữ liệu*. |
| **2** | **Standard (Tiêu chuẩn)** | **Bắt buộc tuân thủ**, quy định thông số kỹ thuật cụ thể để thực thi Policy trên từng nền tảng. | *Tiêu chuẩn Độ dài Mật khẩu & MFA*, *Tiêu chuẩn Mã hóa TLS 1.3 / AES-256*, *CIS Hardening Baseline*. |
| **3** | **Procedure (Quy trình / SOP)** | **Bắt buộc khi thực hiện tác vụ**, hướng dẫn từng bước cụ thể (*Step-by-step*) cho người vận hành. | *Quy trình Cấp/Thu hồi Quyền Nhân sự*, *Incident Response Playbooks*. |
| **4** | **Guideline (Hướng dẫn)** | **Khuyến nghị (Best Practices)**, hỗ trợ nhân viên áp dụng an toàn trong các tình huống linh hoạt. | *Hướng dẫn Bảo mật khi Làm việc Từ xa*, *Hướng dẫn Viết Code An toàn*. |

---

## 2. Quy trình Quản lý Ngoại lệ Chính sách (`Policy Exception`)

Trong vận hành thực tế, một số hệ thống cũ (*Legacy Systems*) hoặc yêu cầu nghiệp vụ đặc thù không thể đáp ứng ngay một tiêu chuẩn bảo mật (ví dụ: chưa hỗ trợ TLS 1.3 hoặc cần mở cổng kết nối đặc biệt). Thay vì tự ý bỏ qua quy định, đơn vị phải mở **Yêu cầu Ngoại lệ (Policy Exception)** với 4 nguyên tắc bắt buộc:

1. **Có thời hạn xác định (Time-bound):** Mọi ngoại lệ chỉ có hiệu lực tối đa **3–6 tháng** (tối đa 1 năm) và tự động hết hạn nếu không được đánh giá lại.
2. **Biện pháp kiểm soát bù đắp (Compensating Controls):** Bắt buộc triển khai lớp bảo vệ thay thế trong thời gian ngoại lệ (ví dụ: đặt máy chủ cũ vào VLAN cô lập riêng, chỉ cho phép truy cập qua Jump Host có MFA và bật luật giám sát riêng trên SIEM/IDS).
3. **Phê duyệt theo cấp độ rủi ro (Risk Sign-off):** Chủ sở hữu rủi ro (*Risk Owner*) và CISO ký xác nhận chấp nhận rủi ro tồn dư.
4. **Lộ trình khắc phục (Remediation Plan):** Ghi rõ kế hoạch nâng cấp hoặc thay thế hệ thống trước ngày ngoại lệ hết hạn.

---

## 3. Xây dựng Văn hóa An ninh mạng & Đo lường Hiệu quả

Đào tạo nhận thức an toàn thông tin cần được phân nhóm theo vai trò (*Role-based Training*) và đo lường bằng chỉ số hành vi thực tế thay vì chỉ điểm danh:

* **Toàn thể nhân sự:** Nhận diện email Phishing, bảo vệ thông tin xác thực/MFA, xử lý dữ liệu khách hàng và quy trình báo cáo nhanh sự cố nghi ngờ cho SOC.
* **Đội ngũ Lập trình viên & DevOps:** Lỗ hổng OWASP Top 10, quản lý Secrets, bảo mật API và sử dụng công cụ SAST/SCA trong IDE.
* **Quản trị hệ thống & C-Level:** Bảo vệ tài khoản đặc quyền, phòng chống giả mạo lãnh đạo (**BEC — Business Email Compromise**) và diễn tập xử lý khủng hoảng sự cố (**Tabletop Exercise**).

### Chỉ số Đo lường (KPI / KRI) tiêu biểu
* **Phishing Simulation Click Rate & Report Rate:** Tỷ lệ nhân viên bấm vào liên kết giả lập giảm dần qua từng quý, đồng thời tỷ lệ nhân viên chủ động bấm nút *Report Phishing* cho SOC tăng lên.
* **Mean Time to Remediate (MTTR) Critical Vulnerabilities:** Thời gian trung bình từ lúc phát hiện lỗ hổng mức Critical/High đến khi hoàn tất vá lỗi theo cam kết SLA.
* **Policy Exception Aging:** Số lượng ngoại lệ chính sách quá hạn nhưng chưa hoàn thành kế hoạch khắc phục.