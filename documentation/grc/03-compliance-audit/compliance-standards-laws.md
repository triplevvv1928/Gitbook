---
description: "Tổng hợp các tiêu chuẩn ngành và quy định pháp lý trọng yếu: PCI-DSS v4.0, GDPR, Nghị định 13/2023/NĐ-CP về Bảo vệ Dữ liệu Cá nhân, Nghị định 85/2016/NĐ-CP và Thông tư 09/2020/TT-NHNN."
---

# Standards & Legal Compliance

Hoạt động an toàn thông tin tại doanh nghiệp chịu sự điều chỉnh đồng thời của các **tiêu chuẩn kỹ thuật quốc tế theo ngành** và **hệ thống văn bản quy phạm pháp luật quốc gia**.

---

## 1. Tiêu chuẩn Bảo mật Dữ liệu Thẻ Thanh toán (`PCI-DSS v4.0`)

**PCI-DSS** áp dụng cho mọi tổ chức lưu trữ, xử lý hoặc truyền tải dữ liệu chủ thẻ (**CHD — Cardholder Data**) và dữ liệu xác thực nhạy cảm (**SAD — Sensitive Authentication Data**). Phiên bản **v4.0** (bắt buộc đầy đủ từ năm 2025) chuyển dịch mạnh từ kiểm tra định kỳ sang giám sát liên tục:

### 6 Nhóm Mục tiêu & 12 Yêu cầu Cốt lõi
1. **Xây dựng và Duy trì Mạng & Hệ thống An toàn:**
   * *Req 1:* Cài đặt và duy trì kiểm soát an ninh mạng (Firewall / Network Segmentation cô lập vùng **CDE — Cardholder Data Environment**).
   * *Req 2:* Áp dụng cấu hình an toàn cho mọi thành phần hệ thống (loại bỏ mật khẩu/tham số mặc định).
2. **Bảo vệ Dữ liệu Tài khoản:**
   * *Req 3:* Bảo vệ dữ liệu tài khoản được lưu trữ (cấm lưu trữ CVV/PIN sau cấp phép; mã hóa PAN bằng thuật toán mạnh).
   * *Req 4:* Bảo vệ dữ liệu chủ thẻ bằng mật mã mạnh khi truyền qua mạng công cộng mở (TLS 1.2/1.3).
3. **Duy trì Chương trình Quản lý Lỗ hổng:**
   * *Req 5:* Bảo vệ hệ thống trước phần mềm độc hại và thực hiện đánh giá định kỳ.
   * *Req 6:* Phát triển và duy trì hệ thống/ứng dụng an toàn (vá lỗi theo mức độ rủi ro, dùng WAF và kiểm soát tính toàn vẹn mã script trên trang thanh toán).
4. **Triển khai Biện pháp Kiểm soát Truy cập Mạnh:**
   * *Req 7:* Hạn chế quyền truy cập thành phần hệ thống và dữ liệu chủ thẻ theo nguyên tắc *Need-to-Know*.
   * *Req 8:* Định danh người dùng và xác thực truy cập (bắt buộc **MFA** cho mọi truy cập vào CDE và quản trị từ xa).
   * *Req 9:* Hạn chế tiếp cận vật lý tới dữ liệu chủ thẻ và thiết bị đầu cuối POS.
5. **Giám sát và Kiểm thử Mạng Thường xuyên:**
   * *Req 10:* Ghi nhận và giám sát toàn bộ truy cập tới tài nguyên hệ thống và dữ liệu chủ thẻ (tập trung log về SIEM, đồng bộ thời gian NTP, rà soát log tự động hàng ngày).
   * *Req 11:* Kiểm thử an ninh hệ thống và mạng định kỳ (quét lỗ hổng ASV hàng quý, Pentest nội bộ/bên ngoài hàng năm, phát hiện thay đổi tệp trái phép FIM).
6. **Duy trì Chính sách An toàn Thông tin:**
   * *Req 12:* Hỗ trợ an toàn thông tin bằng chính sách tổ chức, đào tạo nhân sự, quản lý nhà cung cấp TPSP và diễn tập ứng cứu sự cố hàng năm.

---

## 2. Bảo vệ Dữ liệu Cá nhân (`GDPR` & `Nghị định 13/2023/NĐ-CP`)

Cả **GDPR** (Liên minh Châu Âu) và **Nghị định 13/2023/NĐ-CP** (Việt Nam) đều đặt ra nghĩa vụ chặt chẽ đối với **Bên Kiểm soát Dữ liệu (Data Controller)** và **Bên Xử lý Dữ liệu (Data Processor)**:

| Nghĩa vụ cốt lõi | Yêu cầu triển khai thực tế tại doanh nghiệp |
| :--- | :--- |
| **Sự đồng ý hợp lệ (Valid Consent)** | Sự đồng ý của chủ thể dữ liệu phải rõ ràng, tự nguyện, cụ thể theo từng mục đích xử lý; không được dùng ô đánh dấu sẵn (*pre-ticked boxes*) hoặc mặc định đồng ý khi im lặng. |
| **Phân loại dữ liệu nhạy cảm** | Tách biệt **Dữ liệu cá nhân cơ bản** và **Dữ liệu cá nhân nhạy cảm** (dữ liệu tài chính/ngân hàng, sức khỏe, sinh trắc học, định vị, quan điểm chính trị/tôn giáo) để áp dụng mức mã hóa và phân quyền chặt hơn. |
| **Quyền của chủ thể dữ liệu (DSAR)** | Xây dựng quy trình kỹ thuật đáp ứng yêu cầu xem, chỉnh sửa, rút lại sự đồng ý hoặc xóa dữ liệu cá nhân trong thời hạn luật định (thường **72 giờ** theo Nghị định 13/2023/NĐ-CP). |
| **Hồ sơ Đánh giá Tác động (DPIA & TIA)** | Lập **Hồ sơ đánh giá tác động xử lý dữ liệu cá nhân (DPIA)** và **Hồ sơ đánh giá tác động chuyển dữ liệu cá nhân ra nước ngoài (TIA)** gửi cơ quan chức năng theo đúng thời hạn quy định. |
| **Thông báo vi phạm dữ liệu** | Khi phát hiện sự cố lộ lọt dữ liệu cá nhân, thông báo cho cơ quan quản lý chuyên trách trong vòng **72 giờ** kể từ khi xảy ra vi phạm. |

---

## 3. Khung Pháp lý An toàn Thông tin & Ngân hàng tại Việt Nam

### 3.1. Phân loại Cấp độ An toàn Hệ thống Thông tin (`Nghị định 85/2016/NĐ-CP` & `Thông tư 12/2022/TT-BTTTT`)
Hệ thống thông tin tại Việt Nam được phân thành **5 cấp độ (Cấp độ 1 đến Cấp độ 5)** dựa trên mức độ tổn hại khi hệ thống bị xâm phạm (từ ảnh hưởng nội bộ tới hạ tầng quan trọng quốc gia):

* **Hồ sơ đề xuất cấp độ:** Mô tả kiến trúc hệ thống, luồng dữ liệu, thuyết minh phương án bảo đảm an toàn thông tin tương ứng từng cấp độ (từ Cấp độ 3 trở lên yêu cầu thẩm định chuyên sâu về giám sát tập trung, dự phòng nóng và kiểm tra đánh giá định kỳ).

### 3.2. Quy định An toàn Hệ thống Thông tin trong Hoạt động Ngân hàng (`Thông tư 09/2020/TT-NHNN` & `Thông tư 50/2024/TT-NHNN`)
Đối với các tổ chức tín dụng và trung gian thanh toán tại Việt Nam, quy định ngành yêu cầu mức kiểm soát kỹ thuật cao:

* **Phân loại & Quản lý tài sản:** Phân loại hệ thống thông tin theo mức độ quan trọng (từ cấp độ 1 đến cấp độ 5) và áp dụng vùng mạng cô lập giữa môi trường phát triển, kiểm thử và vận hành thực tế.
* **Bảo mật giao dịch trực tuyến & Xác thực mạnh:** Áp dụng xác thực đa yếu tố, sinh trắc học đối với giao dịch giá trị cao theo quy định của Ngân hàng Nhà nước và mã hóa dữ liệu nhạy cảm trên đường truyền lẫn lưu trữ.
* **Kiểm tra, đánh giá an ninh định kỳ:** Thực hiện rà soát lỗ hổng bảo mật, kiểm thử xâm nhập (Pentest) trước khi đưa hệ thống mới vào vận hành và định kỳ hàng năm; kết nối chia sẻ thông tin giám sát/sự cố với đầu mối ứng cứu sự cố ngành ngân hàng.

---

## 4. Bảng Ánh xạ Kiểm soát Đa chuẩn (`Control Mapping Matrix`)

| Miền kiểm soát | ISO/IEC 27001:2022 | PCI-DSS v4.0 | Nghị định 13/2023 | TT 09/2020/TT-NHNN |
| :--- | :---: | :---: | :---: | :---: |
| **Xác thực đa yếu tố (MFA)** | `A.8.5` | `Req 8.4` | Điều 26 (Bảo vệ kỹ thuật) | Điều 16, Điều 17 |
| **Mã hóa dữ liệu lưu trữ & truyền** | `A.8.24` | `Req 3.5`, `Req 4.2` | Điều 26, Điều 27 | Điều 13, Điều 14 |
| **Ghi nhận & Giám sát Log (SIEM)** | `A.8.15`, `A.8.16` | `Req 10.2`, `Req 10.4` | Điều 26 | Điều 29, Điều 30 |
| **Quản lý lỗ hổng & Pentest** | `A.8.8`, `A.8.29` | `Req 6.3`, `Req 11.3`, `Req 11.4` | Điều 26 | Điều 32, Điều 33 |
| **Ứng cứu & Báo cáo sự cố** | `A.5.24 – A.5.28` | `Req 12.10` | Điều 23 (Trong 72 giờ) | Điều 34, Điều 35 |