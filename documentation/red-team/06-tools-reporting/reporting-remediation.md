---
description: "Quy chuẩn viết báo cáo Red Team & Penetration Testing: Rules of Engagement (RoE), cấu trúc báo cáo Executive & Technical, thang đo CVSS v3.1/v4.0, mẫu mô tả lỗ hổng (Finding Template), quy trình dọn dẹp và bàn giao Purple Team."
---

# Reporting & Remediation

Một bản báo cáo kiểm thử bảo mật chất lượng cần phục vụ đồng thời **hai nhóm đối tượng**: Ban lãnh đạo (cần nắm rõ mức độ rủi ro kinh doanh và thứ tự ưu tiên đầu tư) và Đội ngũ Kỹ thuật / SOC (cần từng bước tái hiện lỗ hổng, mã khai thác PoC, dấu vết log và hướng dẫn vá lỗi cụ thể).

---

## 1. Quy tắc Tác chiến & Kiểm soát Phạm vi (Rules of Engagement — RoE)

Trước khi khởi chạy chiến dịch và trong suốt quá trình lập báo cáo, mọi hoạt động tác chiến cần tuân thủ các nguyên tắc kiểm soát rủi ro sau:

* **Phạm vi ủy quyền (Scope Boundaries):** Phân định rõ danh sách IP, tên miền, ứng dụng thuộc diện kiểm thử (**In-Scope**) và các hệ thống nhạy cảm không được phép tác động (**Out-of-Scope** như hạ tầng đối tác bên thứ ba, hệ thống thanh toán lõi đang giao dịch cao điểm).
* **Kênh liên lạc & Xử lý xung đột (Deconfliction):** Thiết lập đầu mối liên hệ khẩn cấp (*Trusted Agent*) để xác minh nhanh khi SOC phát hiện cảnh báo, phân biệt giữa hoạt động diễn tập của Red Team và tấn công thực tế từ bên ngoài.
* **Bảo vệ dữ liệu thu thập được (Data Handling):** Chỉ trích xuất dữ liệu mẫu tối thiểu (ví dụ: 3–5 dòng đầu tiên của bảng dữ liệu hoặc ảnh chụp màn hình danh sách thư mục) để chứng minh tác động; mã hóa toàn bộ dữ liệu bằng chứng và xóa bỏ sau khi nghiệm thu báo cáo.

---

## 2. Cấu trúc Báo cáo Red Team / Pentest Chuẩn

1. **Executive Summary (Tóm tắt điều hành):**
   * Bối cảnh, mục tiêu chiến dịch và phạm vi kiểm thử (*In-Scope / Out-of-Scope*).
   * Đánh giá tổng quan tư thế phòng thủ hiện tại (điểm mạnh của đội SOC/Blue Team và các điểm nghẽn nghiêm trọng).
   * Bảng thống kê số lượng lỗ hổng theo mức độ nghiêm trọng và lộ trình khắc phục ngắn hạn / trung hạn / dài hạn.
2. **Attack Narrative / Kill Chain Walkthrough (Kịch bản tấn công tổng thể):**
   * Sơ đồ trực quan hóa chuỗi tấn công từ bước trinh sát ban đầu (`Initial Access`) đến khi đạt mục tiêu (`Actions on Objectives`), kèm mốc thời gian chính xác (**UTC**) để đội SOC đối chiếu với log trên SIEM/EDR.
3. **Technical Findings (Chi tiết từng lỗ hổng / Điểm yếu):**
   * Trình bày từng phát hiện theo thứ tự từ **Critical -> Informational**, kèm điểm CVSS, bằng chứng ảnh chụp/HTTP request-response, đánh giá tác động và giải pháp khắc phục chi tiết.
4. **Purple Team Handover & Detection Recommendations (Khuyến nghị phát hiện):**
   * Ánh xạ các kỹ thuật đã sử dụng sang **MITRE ATT&CK**, cung cấp danh sách IOC hạ tầng Red Team đã dùng và đề xuất logic phát hiện (Sigma Rule / SIEM Query) cho những hành vi chưa kích hoạt cảnh báo.

---

## 3. Thang đo Mức độ Nghiêm trọng (CVSS v3.1 / v4.0)

| Mức độ | Điểm CVSS | Tiêu chí đánh giá tác động thực tế | Khuyến nghị SLA xử lý |
| :--- | :---: | :--- | :--- |
| **Critical** | `9.0 – 10.0` | Khai thác từ xa không cần xác thực dẫn đến chiếm quyền điều khiển hệ thống (RCE), chiếm quyền `Domain Admin` hoặc truy cập toàn bộ dữ liệu nhạy cảm. | Khắc phục khẩn cấp trong **24 – 72 giờ**. |
| **High** | `7.0 – 8.9` | Khai thác cần xác thực mức thấp hoặc tương tác người dùng tối thiểu nhưng dẫn đến leo thang đặc quyền cao, SQLi, SSRF vào dịch vụ lõi. | Khắc phục trong **7 – 14 ngày**. |
| **Medium** | `4.0 – 6.9` | Lỗ hổng yêu cầu điều kiện phức tạp hoặc tác động cục bộ/giới hạn (Stored XSS giới hạn quyền, thiếu cờ bảo mật phiên, lộ thông tin cấu hình nội bộ). | Khắc phục trong **30 – 60 ngày**. |
| **Low** | `0.1 – 3.9` | Tác động trực tiếp thấp, khó khai thác độc lập nhưng có thể dùng làm bàn đạp kết hợp với lỗ hổng khác. | Khắc phục theo chu kỳ bảo trì quý. |
| **Informational** | `0.0` | Điểm cải thiện theo thông lệ tốt (Best Practices), không cấu thành lỗ hổng bảo mật trực tiếp. | Ghi nhận tham khảo. |

---

## 4. Mẫu Mô tả Lỗ hổng Chuẩn (Technical Finding Template)

Sao chép khung dưới đây cho từng lỗ hổng trong phần **Technical Findings** của báo cáo:

````markdown
### [FINDING-01] SQL Injection tại tham số `order_id` cho phép trích xuất dữ liệu

- **Mức độ nghiêm trọng:** High (`CVSS 3.1: 8.6 — AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N`)
- **MITRE ATT&CK / CWE:** `T1190` — Exploit Public-Facing Application | `CWE-89`
- **Tài sản bị ảnh hưởng:** `[https://portal.target.com/api/v1/orders](https://portal.target.com/api/v1/orders)`
- **Trạng thái:** Open

#### 1. Mô tả kỹ thuật (Technical Description)
Endpoint `/api/v1/orders` tiếp nhận tham số `order_id` từ chuỗi truy vấn HTTP GET và ghép nối trực tiếp vào câu lệnh truy vấn cơ sở dữ liệu mà không sử dụng *Parameterized Queries* hay kiểm tra kiểu dữ liệu đầu vào.

#### 2. Đánh giá tác động (Business Impact)
Kẻ tấn công từ bên ngoài Internet không cần tài khoản đăng nhập có thể lợi dụng lỗ hổng này để đọc toàn bộ dữ liệu trong cơ sở dữ liệu ứng dụng (bao gồm thông tin định danh khách hàng và bảng băm mật khẩu người dùng).

#### 3. Các bước tái hiện (Proof of Concept / Steps to Reproduce)
1. Gửi yêu cầu HTTP sau tới máy chủ mục tiêu:

~~~http
GET /api/v1/orders?order_id=1001' UNION SELECT NULL,version(),current_user,NULL-- - HTTP/1.1
Host: portal.target.com
~~~

2. Quan sát phản hồi trả về hiển thị phiên bản cơ sở dữ liệu và tài khoản thực thi truy vấn trong trường `order_status`.

#### 4. Khuyến nghị khắc phục (Remediation)
- **Ngắn hạn:** Bật quy tắc chặn mẫu tấn công SQL Injection trên WAF cho endpoint `/api/v1/orders`.
- **Triệt để:** Chuyển đổi toàn bộ truy vấn sang sử dụng **Prepared Statements (Parameterized Queries)** và áp dụng kiểm tra định dạng số nguyên nghiêm ngặt cho tham số `order_id` ở tầng backend.
````

---

## 5. Quy trình Dọn dẹp (Cleanup) & Bàn giao Purple Team

Ngay sau khi kết thúc thời gian tác chiến được cấp phép trong *Rules of Engagement (RoE)*, đội Red Team thực hiện quy trình đóng chiến dịch:

### 5.1. Thu hồi & Dọn dẹp Dấu vết (De-weaponization & Cleanup)
* Xóa toàn bộ Web Shell, tệp payload tạm (`C:\Temp\`, `/tmp/`), Scheduled Tasks, Services hoặc khóa Registry Persistence đã tạo trên hệ thống mục tiêu.
* Vô hiệu hóa và xóa các tài khoản thử nghiệm được tạo trong quá trình diễn tập; phối hợp với quản trị viên đổi mật khẩu tài khoản `krbtgt` (2 lần cách nhau tối thiểu 10 giờ) nếu chiến dịch có thực hiện DCSync.
* Tắt toàn bộ Listener C2, Redirector và thu hồi chứng chỉ SSL của hạ tầng tấn công.

### 5.2. Bảng Đối chiếu Log & Tinh chỉnh Phát hiện (Purple Team Debrief)
Cung cấp bảng đối chiếu chi tiết giữa hành vi tác chiến của Red Team và khả năng phát hiện thực tế của SOC để xây dựng **Sigma Rule** hoặc truy vấn săn tìm mới cho các điểm mù giám sát:

| Thời gian (UTC) | Kỹ thuật MITRE ATT&CK | Hành vi thực hiện & Câu lệnh / Hash | Trạng thái SOC | Đề xuất cải thiện phát hiện |
| :--- | :--- | :--- | :---: | :--- |
| `2026-12-12 02:15:10` | `T1558.003` (Kerberoasting) | Yêu cầu TGS mã hóa RC4 cho tài khoản dịch vụ `svc_sql` từ máy trạm `WS-014`. | **Phát hiện** | Cảnh báo SIEM kích hoạt đúng sau 2 phút (`Event ID 4769`). |
| `2026-12-12 03:40:22` | `T1055.004` (Early Bird APC) | Tiêm shellcode vào tiến trình `explorer.exe` từ loader tùy biến. | **Bỏ lọt** | Bổ sung rule giám sát `Sysmon Event ID 8` & `10` nhắm vào `explorer.exe`. |

---

## Liên kết chéo trong GitBook
* Xem quy trình tổng hợp dữ liệu và viết báo cáo điều tra sự cố từ góc nhìn Blue Team tại: [IR Lifecycle](../../blue-team/03-incident-response/ir-lifecycle.md)
* Xem cách chuyển hóa hành vi tấn công thành quy tắc phát hiện chuẩn tại: [Detection Rules (Sigma / YARA)](../../blue-team/02-soc-detection/detection-rules.md)