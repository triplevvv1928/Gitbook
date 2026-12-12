---
description: "Quy trình chuẩn bị và vận hành kiểm toán an toàn thông tin (Audit Readiness): phân loại kiểm toán (ISO Stage 1/2, SOC 2 Type I/II), ma trận thu thập bằng chứng tự động và quy trình xử lý điểm không phù hợp CAPA."
---

# Audit Readiness & Evidence Collection

Kiểm toán an toàn thông tin không chỉ là việc kiểm tra tài liệu chính sách mà là quá trình **xác minh độc lập tính hiệu lực vận hành thực tế** của các biện pháp kiểm soát thông qua mẫu dữ liệu và nhật ký hệ thống.

---

## 1. Phân loại các Hình thức Kiểm toán Phổ biến

| Loại hình kiểm toán | Đơn vị thực hiện | Mục tiêu & Phạm vi trọng tâm |
| :--- | :--- | :--- |
| **First-Party Audit** *(Kiểm toán nội bộ)* | Đội ngũ Kiểm toán nội bộ hoặc GRC độc lập trong tổ chức. | Rà soát định kỳ hàng năm trước kỳ đánh giá chứng nhận; phát hiện sớm lỗ hổng quy trình để tự khắc phục. |
| **Second-Party Audit** *(Kiểm toán đối tác)* | Khách hàng lớn hoặc đối tác kinh doanh đánh giá tổ chức. | Thẩm định mức độ đáp ứng yêu cầu bảo mật hợp đồng và quy định bảo vệ dữ liệu trước/trong khi hợp tác. |
| **Third-Party Audit** *(Kiểm toán chứng nhận)* | Tổ chức chứng nhận độc lập được công nhận (BSI, TÜV, SGS, QSA, CPA). | Cấp chứng chỉ chính thức (**ISO/IEC 27001**, **PCI-DSS ROC/AOC**, **SOC 2 Type II**). |

### Phân biệt Giai đoạn & Loại Báo cáo Kiểm toán
* **ISO/IEC 27001 — Stage 1 vs. Stage 2:**
  * **Stage 1 (Document Review):** Đánh giá tính đầy đủ của hệ thống văn bản ISMS (Scope, Policy, Risk Assessment Methodology, SoA).
  * **Stage 2 (Certification Audit):** Kiểm tra thực địa và lấy mẫu bằng chứng vận hành thực tế của từng kiểm soát trong thực tiễn.
* **SOC 2 — Type I vs. Type II:**
  * **Type I:** Đánh giá thiết kế của các biện pháp kiểm soát tại **một thời điểm cụ thể** (*Point-in-time*).
  * **Type II:** Đánh giá cả thiết kế lẫn **tính hiệu lực vận hành liên tục** của các kiểm soát trong suốt một giai đoạn (thường kéo dài **6 đến 12 tháng**).

---

## 2. Quy trình 4 Giai đoạn Tiếp đoàn Kiểm toán

```text
[1. Pre-Audit Readiness]   ──> Chốt phạm vi (Scope), phân công đầu mối (Control Owners) & rà soát thử (Mock Audit)
          │
          ▼
[2. Fieldwork & Sampling]  ──> Họp khai mạc -> Phỏng vấn vận hành (Walkthrough) -> Nộp bằng chứng theo mẫu chọn
          │
          ▼
[3. Findings & CAPA]       ──> Phân loại phát hiện (Major/Minor NC, Observation) -> Lập kế hoạch khắc phục CAPA
          │
          ▼
[4. Closure & Maintenance] ──> Nộp bằng chứng đóng điểm phát hiện -> Nhận báo cáo/chứng chỉ -> Giám sát liên tục
```

---

## 3. Ma trận Thu thập Bằng chứng Kiểm toán (`Audit Evidence Matrix`)

Bằng chứng kiểm toán đạt chuẩn cần đảm bảo **3 yếu tố**: **Nguồn gốc xác thực** (trích xuất trực tiếp từ hệ thống kèm dấu thời gian/URL), **Đúng kỳ kiểm toán** (nằm trong khoảng thời gian đánh giá), và **Đầy đủ quần thể mẫu** (*Population & Sample*).

| Miền kiểm soát | Bằng chứng cần cung cấp cho Kiểm toán viên | Nguồn trích xuất tự động |
| :--- | :--- | :--- |
| **Quản lý Thay đổi (Change Management)** | Danh sách các thay đổi Production trong kỳ; mẫu 15–25 Pull Request có đủ Code Review, kiểm thử tự động Passed và phê duyệt Release tách biệt người viết mã. | `GitHub / GitLab`, `Jira`, `CI/CD Logs` |
| **Quản lý Truy cập & Nghỉ việc (IAM & Offboarding)** | Danh sách nhân sự nghỉ việc trong kỳ đối chiếu với timestamp thu hồi tài khoản AD/SSO/VPN; biên bản rà soát quyền định kỳ hàng quý (**User Access Review**). | `Active Directory / Okta`, `HRIS Logs`, `IGA` |
| **Quản lý Lỗ hổng & Pentest** | Báo cáo quét lỗ hổng định kỳ hàng tháng/quý; báo cáo Pentest độc lập hàng năm kèm bằng chứng xác nhận đã vá lại (**Retest Report**) các lỗi Critical/High. | `Nessus / Qualys / Trivy`, `Pentest Reports` |
| **Giám sát SOC & Ứng cứu Sự cố** | Dashboard trạng thái kết nối log về SIEM; mẫu ticket xử lý cảnh báo/sự cố thực tế; biên bản diễn tập ứng cứu sự cố (**Tabletop Exercise / DR Drill**) hàng năm. | `SIEM / SOAR`, `Ticketing System` |
| **Sao lưu & Phục hồi (Backup & DR)** | Cấu hình lịch sao lưu tự động, trạng thái mã hóa bản sao lưu và biên bản kiểm thử khôi phục dữ liệu thực tế (**Restore Test Log**). | `AWS Backup / Veeam`, `DR Test Reports` |
| **Đào tạo Nhận thức ATTT** | Tỷ lệ hoàn thành khóa học bảo mật của nhân viên mới và nhân viên hiện hữu; báo cáo kết quả chiến dịch diễn tập Phishing định kỳ. | `LMS Platform`, `Phishing Simulator` |

---

## 4. Nguyên tắc Làm việc với Kiểm toán viên & Xử lý Điểm Phát hiện (`CAPA`)

### 4.1. Nguyên tắc Trả lời Phỏng vấn Kiểm toán (Auditor Interview Best Practices)
* **Trả lời đúng trọng tâm câu hỏi:** Cung cấp chính xác thông tin và bằng chứng được yêu cầu, tránh suy đoán hoặc mở rộng sang các hệ thống nằm ngoài phạm vi kiểm toán.
* **Minh bạch và nhất quán:** Nếu một kiểm soát đang có ngoại lệ hợp lệ, trình bày ngay phiếu **Policy Exception** đã được phê duyệt kèm biện pháp kiểm soát bù đắp thay vì che giấu.
* **Lưu vết bàn giao bằng chứng:** Mọi tệp bằng chứng gửi cho kiểm toán viên nên được đánh mã số theo điều khoản kiểm soát, đặt tên chuẩn hóa kèm ngày trích xuất và lưu trong kho lưu trữ chung của nhóm GRC.

### 4.2. Quy trình Xử lý Điểm Không phù hợp (`CAPA — Corrective and Preventive Action`)
Khi kiểm toán viên ghi nhận một điểm phát hiện (**Non-Conformity** hoặc **Audit Finding**), tổ chức thực hiện đóng điểm phát hiện theo 4 bước:

1. **Containment (Ngăn chặn tức thời):** Khắc phục ngay trường hợp sai lệch cụ thể được chỉ ra trong mẫu kiểm toán (ví dụ: thu hồi ngay tài khoản thừa quyền vừa phát hiện).
2. **Root Cause Analysis (Phân tích nguyên nhân gốc rễ):** Xác định tại sao quy trình bị bỏ sót (ví dụ: hệ thống HR chưa tích hợp tự động sang Active Directory khi nhân viên chuyển bộ phận).
3. **Corrective & Preventive Action (Hành động khắc phục & phòng ngừa):** Sửa đổi quy trình hoặc bổ sung kiểm soát tự động để ngăn lỗi tương tự lặp lại trên toàn bộ quần thể.
4. **Verification (Kiểm chứng đóng điểm):** Thu thập bằng chứng vận hành mới sau khi cải tiến để nộp lại cho kiểm toán viên xác nhận đóng phát hiện đúng hạn SLA.