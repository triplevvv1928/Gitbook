---
description: "Chi tiết hai khung chuẩn quản trị và an ninh mạng phổ biến nhất: Hệ thống quản lý ATTT ISO/IEC 27001:2022 (Điều khoản 4-10 và Annex A) và Khung an ninh mạng NIST CSF 2.0."
---

# ISO/IEC 27001:2022 & NIST CSF 2.0

Trong thực tế doanh nghiệp, **ISO/IEC 27001:2022** thường được dùng để xây dựng hệ thống quản lý chuẩn hóa và lấy chứng nhận độc lập với đối tác/khách hàng, trong khi **NIST CSF 2.0** được dùng để đo lường mức độ trưởng thành năng lực phòng thủ kỹ thuật từ góc nhìn quản trị.

---

## 1. Hệ thống Quản lý An toàn thông tin ISO/IEC 27001:2022 (ISMS)

Một hệ thống **ISMS (Information Security Management System)** đạt chuẩn yêu cầu vận hành đầy đủ **7 điều khoản quản lý bắt buộc (Clauses 4–10)** theo chu trình cải tiến liên tục **PDCA (Plan – Do – Check – Act)**:

| Điều khoản | Tên điều khoản | Yêu cầu cốt lõi & Bằng chứng cần có |
| :---: | :--- | :--- |
| **Clause 4** | **Context of the Organization** | Xác định bối cảnh nội bộ/bên ngoài, các bên liên quan (*Interested Parties*) và **Phạm vi áp dụng ISMS (ISMS Scope)**. |
| **Clause 5** | **Leadership** | Cam kết của lãnh đạo cao nhất, ban hành **Chính sách ATTT tổng thể** và phân định rõ vai trò, trách nhiệm. |
| **Clause 6** | **Planning** | Phương pháp đánh giá & xử lý rủi ro, lập **Tuyên bố Áp dụng (Statement of Applicability — SoA)** và mục tiêu ATTT đo lường được. |
| **Clause 7** | **Support** | Nguồn lực nhân sự, năng lực chuyên môn, chương trình đào tạo nhận thức và kiểm soát tài liệu/hồ sơ. |
| **Clause 8** | **Operation** | Thực thi kế hoạch xử lý rủi ro, đánh giá rủi ro định kỳ và lưu giữ hồ sơ vận hành kiểm soát. |
| **Clause 9** | **Performance Evaluation** | Đo lường hiệu quả kiểm soát, thực hiện **Đánh giá nội bộ (Internal Audit)** và **Xem xét của lãnh đạo (Management Review)**. |
| **Clause 10** | **Improvement** | Xử lý sự không phù hợp (**Non-conformities**), hành động khắc phục phòng ngừa và cải tiến liên tục ISMS. |

### Cấu trúc 93 Biện pháp Kiểm soát Annex A (Phiên bản 2022)
So với bản 2013 (114 kiểm soát chia làm 14 nhóm), phiên bản **ISO/IEC 27001:2022** tinh gọn thành **93 kiểm soát** chia theo **4 chủ đề (Themes)** và bổ sung **11 kiểm soát mới** phù hợp với Cloud và DevSecOps:

1. **Organizational Controls (37 kiểm soát — `A.5.x`):** Chính sách ATTT, phân tách nhiệm vụ, **Threat Intelligence (`A.5.7`)**, bảo mật dịch vụ đám mây (**`A.5.23`**), quản lý sự cố và duy trì hoạt động kinh doanh (**ICT Readiness for Business Continuity — `A.5.30`**).
2. **People Controls (8 kiểm soát — `A.6.x`):** Sàng lọc nhân sự trước tuyển dụng, điều khoản bảo mật trong hợp đồng lao động, đào tạo nhận thức và quy trình thu hồi quyền khi nghỉ việc.
3. **Physical Controls (14 kiểm soát — `A.7.x`):** Vành đai an ninh vật lý, kiểm soát ra vào trung tâm dữ liệu, **giám sát an ninh vật lý (`A.7.4`)**, bảo vệ thiết bị và hủy phương tiện lưu trữ an toàn.
4. **Technological Controls (34 kiểm soát — `A.8.x`):** Quản lý lỗ hổng kỹ thuật, **Configuration Management (`A.8.9`)**, **Information Deletion (`A.8.10`)**, **Data Masking (`A.8.11`)**, **Data Leakage Prevention (`A.8.12`)**, **Monitoring Activities (`A.8.16`)**, **Web Filtering (`A.8.23`)** và **Secure Coding (`A.8.28`)**.

---

## 2. Khung An ninh mạng NIST CSF 2.0 (2024)

Phiên bản **NIST Cybersecurity Framework 2.0** bổ sung chức năng thứ 6 là **GOVERN (GV)** đặt ở trung tâm để nhấn mạnh vai trò quản trị rủi ro chuỗi cung ứng và trách nhiệm của lãnh đạo:

```text
                    ┌───────────────────────────┐
                    │       GOVERN (GV)         │
                    │ Chiến lược, Chính sách,   │
                    │ Vai trò, Rủi ro TPRM      │
                    └─────────────┬─────────────┘
                                  │
    ┌──────────────┬──────────────┼──────────────┬──────────────┐
    ▼              ▼              ▼              ▼              ▼
┌────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
│IDENTIFY│   │ PROTECT  │   │  DETECT  │   │ RESPOND  │   │ RECOVER  │
│  (ID)  │   │   (PR)   │   │   (DE)   │   │   (RS)   │   │   (RC)   │
└────────┘   └──────────┘   └──────────┘   └──────────┘   └──────────┘
 Tài sản,     IAM, Mã hóa,   SIEM/EDR,      Playbooks,     BCP/DRP,
 Đánh giá     Hardening,     Phân tích      Ngăn chặn,     Khôi phục
 rủi ro       Đào tạo        bất thường     Điều tra       hệ thống
```

| Chức năng | Mã | Trọng tâm triển khai thực tế |
| :--- | :---: | :--- |
| **Govern** | `GV` | Bối cảnh tổ chức, chiến lược quản lý rủi ro, phân quyền trách nhiệm, chính sách và quản lý rủi ro chuỗi cung ứng (**C-SCRM**). |
| **Identify** | `ID` | Kiểm kê tài sản phần cứng/phần mềm/dữ liệu (CMDB/SBOM), đánh giá rủi ro định kỳ và cải tiến quy trình. |
| **Protect** | `PR` | Quản lý danh tính & truy cập (IAM/MFA/PAM), đào tạo nhận thức, bảo vệ dữ liệu nghỉ/truyền, gia cố cấu hình nền tảng. |
| **Detect** | `DE` | Giám sát liên tục log/mạng/endpoint (SOC), phát hiện bất thường và tương quan sự kiện để kích hoạt cảnh báo sớm. |
| **Respond** | `RS` | Quản lý sự cố theo Playbook, phân tích nguyên nhân gốc rễ, truyền thông sự cố và cô lập/xử lý triệt để. |
| **Recover** | `RC` | Thực thi kế hoạch khôi phục sau thảm họa (DRP), kiểm chứng tính toàn vẹn bản sao lưu và truyền thông phục hồi dịch vụ. |