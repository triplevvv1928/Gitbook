---
description: "Bộ biểu mẫu GRC chuẩn sẵn sàng áp dụng: Sổ đăng ký Rủi ro (Cyber Risk Register), Tuyên bố Áp dụng ISO 27001:2022 (SoA), Phiếu Ngoại lệ Chính sách (Policy Exception) và Ma trận phân quyền RACI."
---

# Risk Register & Policy Templates

Tài liệu này tổng hợp **4 biểu mẫu quản trị cốt lõi** giúp đội ngũ GRC và kỹ thuật chuẩn hóa việc theo dõi rủi ro, ghi nhận bằng chứng tuân thủ ISO/IEC 27001 và phân định rõ trách nhiệm phối hợp giữa các bộ phận.

---

## 1. Mẫu Sổ đăng ký Rủi ro An ninh mạng (`Cyber Risk Register`)

**Risk Register** là tài liệu trung tâm lưu trữ toàn bộ rủi ro đã nhận diện, mức độ rủi ro trước và sau kiểm soát, phương án xử lý và thời hạn hoàn thành.

| Risk ID | Tài sản / Hệ thống | Mô tả Mối đe dọa & Điểm yếu | Inherent Risk | Kiểm soát Hiện hữu | Residual Risk | Chiến lược xử lý | Risk Owner | Hành động khắc phục & SLA | Trạng thái |
| :--- | :--- | :--- | :---: | :--- | :---: | :---: | :--- | :--- | :---: |
| `RSK-001` | Cổng VPN truy cập từ xa | Lộ thông tin xác thực nhân viên qua Phishing dẫn đến truy cập trái phép mạng nội bộ do một số tài khoản nhà thầu chưa bật MFA. | **Critical (20)** | Giám sát đăng nhập bất thường trên SIEM; giới hạn dải IP. | **High (12)** | **Mitigate** | Trưởng phòng Hạ tầng | Bắt buộc MFA (FIDO2/TOTP) cho toàn bộ tài khoản VPN trước `2026-01-30`. | In Progress |
| `RSK-002` | Kho mã nguồn & CI/CD Pipeline | Lập trình viên vô tình commit API Key hoặc khóa truy cập Cloud lên kho Git nội bộ. | **High (16)** | Rà soát code thủ công khi Pull Request. | **Medium (8)** | **Mitigate** | Trưởng nhóm DevSecOps | Tích hợp pre-commit `Gitleaks` và chuyển sang xác thực OIDC trước `2026-02-15`. | Open |
| `RSK-003` | Máy chủ báo cáo nội bộ cũ (Legacy) | Hệ điều hành đã hết vòng đời hỗ trợ (EOL), không thể cài đặt bản vá bảo mật mới nhất. | **High (15)** | Cô lập VLAN riêng, chặn truy cập Internet, chỉ cho phép truy cập qua Jump Host. | **Low (4)** | **Accept** *(Có thời hạn)* | Giám đốc Vận hành | Duy trì kiểm soát bù đắp; lên kế hoạch di chuyển dữ liệu sang nền tảng mới vào Q3. | Accepted |

---

## 2. Mẫu Tuyên bố Áp dụng ISO/IEC 27001:2022 (`Statement of Applicability — SoA`)

**SoA** là tài liệu bắt buộc theo Điều khoản `6.1.3` của ISO/IEC 27001:2022, liệt kê toàn bộ **93 biện pháp kiểm soát Annex A**, lý do lựa chọn hoặc loại trừ và trạng thái triển khai thực tế:

| Mã kiểm soát | Tên kiểm soát (ISO 27001:2022) | Áp dụng (Yes/No) | Lý do lựa chọn / loại trừ | Trạng thái triển khai | Control Owner & Bằng chứng |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **`A.5.7`** | *Threat intelligence* | **Yes** | Cần thiết để chủ động nhận diện IOC, lỗ hổng khai thác mới (CISA KEV) và chiến dịch tấn công nhắm vào ngành. | Implemented | **SOC Lead** — Quy trình TI, nguồn feed tích hợp SIEM/SOAR. |
| **`A.5.23`** | *Information security for use of cloud services* | **Yes** | Tổ chức vận hành hạ tầng ứng dụng chính trên môi trường Cloud (AWS/GCP). | Implemented | **Cloud Security Lead** — Chính sách Cloud Security, báo cáo CSPM. |
| **`A.7.4`** | *Physical security monitoring* | **No** | Tổ chức vận hành hoàn toàn trên hạ tầng Cloud (IaaS/PaaS) và không tự vận hành trung tâm dữ liệu vật lý riêng. | N/A | Thẩm định qua báo cáo **SOC 2 Type II / ISO 27001** của nhà cung cấp Cloud. |
| **`A.8.8`** | *Management of technical vulnerabilities* | **Yes** | Giảm thiểu nguy cơ khai thác lỗ hổng trên máy chủ, container và ứng dụng web. | Implemented | **AppSec & Infra Lead** — Lịch quét định kỳ, SLA vá lỗi theo CVSS. |
| **`A.8.16`** | *Monitoring activities* | **Yes** | Phát hiện sớm hành vi bất thường và hỗ trợ điều tra ứng cứu sự cố 24/7. | Implemented | **SOC Manager** — Kiến trúc SIEM/EDR, bộ quy tắc cảnh báo Use Cases. |

---

## 3. Mẫu Phiếu Yêu cầu Ngoại lệ Chính sách (`Policy Exception Template`)

Sao chép biểu mẫu dưới đây khi một đơn vị nghiệp vụ hoặc kỹ thuật cần xin ngoại lệ tạm thời đối với một tiêu chuẩn bảo mật:

~~~markdown
### PHIẾU YÊU CẦU NGOẠI LỆ CHÍNH SÁCH AN TOÀN THÔNG TIN

- **Mã phiếu (Exception ID):** `EXC-2026-004`
- **Ngày tạo:** `2026-12-12` | **Ngày hết hạn (Tối đa 6 tháng):** `2027-06-12`
- **Đơn vị yêu cầu:** Khối Vận hành Hệ thống Core
- **Hệ thống / Tài sản áp dụng:** `legacy-erp-db.internal` (IP: `10.20.30.15`)

#### 1. Chính sách / Tiêu chuẩn bị vi phạm
- **Tài liệu tham chiếu:** *Tiêu chuẩn Mã hóa Truyền thông (`STD-CRYPTO-02`)* — Yêu cầu bắt buộc sử dụng giao thức `TLS 1.2` trở lên và vô hiệu hóa `TLS 1.0 / 1.1`.

#### 2. Lý do nghiệp vụ & Kỹ thuật
- Phần mềm kế toán phiên bản cũ chỉ hỗ trợ thư viện kết nối `TLS 1.1` và đang trong lộ trình nâng cấp lên phiên bản mới vào Quý 2/2027. Việc tắt ngay `TLS 1.1` sẽ làm gián đoạn quy trình đối soát cuối ngày.

#### 3. Đánh giá Rủi ro & Biện pháp Kiểm soát Bù đắp (Compensating Controls)
- **Mức độ rủi ro khi chưa có bù đắp:** High (`12`) | **Mức độ rủi ro tồn dư sau bù đắp:** Low (`4`)
- **Kiểm soát bù đắp bắt buộc triển khai trong suốt thời gian ngoại lệ:**
  1. Đóng gói lưu lượng kết nối giữa máy chủ ứng dụng và `legacy-erp-db` bên trong đường hầm mã hóa **IPsec VPN / WireGuard** nội bộ.
  2. Cấu hình Firewall chỉ cho phép duy nhất IP máy chủ ứng dụng (`10.20.30.10`) kết nối tới cổng dịch vụ của cơ sở dữ liệu.
  3. Bật quy tắc giám sát trên SIEM/IDS cảnh báo ngay nếu có kết nối lạ đi vào phân đoạn mạng này.

#### 4. Phê duyệt (Sign-Off)
- **Người đề xuất (System Owner):** `[Họ tên — Chức danh]`
- **Thẩm định Rủi ro (GRC / Security Architect):** `[Họ tên — Chức danh]`
- **Phê duyệt Chấp nhận Rủi ro (CISO / Risk Owner):** `[Họ tên — Chức danh]`
~~~

---

## 4. Ma trận Phân công Trách nhiệm (`RACI Matrix`)

Ma trận **RACI** giúp loại bỏ vùng xám trách nhiệm giữa các bộ phận kỹ thuật và quản trị:
* **R (Responsible):** Người trực tiếp thực hiện công việc.
* **A (Accountable):** Người chịu trách nhiệm phê duyệt cuối cùng (mỗi hoạt động chỉ có duy nhất **1** vai trò `A`).
* **C (Consulted):** Người cung cấp thông tin, tư vấn chuyên môn trước khi ra quyết định.
* **I (Informed):** Người được thông báo kết quả sau khi hoàn thành.

| Hoạt động An toàn thông tin & GRC | CISO | GRC Team | SOC / Blue Team | DevSecOps / IT Ops | Internal Audit |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Ban hành & cập nhật Chính sách ATTT tổng thể | **A** | **R** | **C** | **C** | **I** |
| Đánh giá rủi ro định kỳ & cập nhật Risk Register | **A** | **R** | **C** | **C** | **I** |
| Giám sát cảnh báo 24/7 & điều tra ứng cứu sự cố (IR) | **I** | **I** | **R / A** | **C** | **I** |
| Thông báo sự cố vi phạm dữ liệu cho cơ quan quản lý (72h) | **A** | **R** | **C** | **I** | **I** |
| Vận hành CI/CD Security Gates & vá lỗ hổng hệ thống | **I** | **C** | **C** | **R / A** | **I** |
| Rà soát quyền truy cập định kỳ (User Access Review) | **A** | **C** | **I** | **R** | **I** |
| Thẩm định rủi ro nhà cung cấp bên thứ ba (TPRM) | **A** | **R** | **I** | **C** | **I** |
| Thực hiện kiểm toán tuân thủ độc lập nội bộ | **I** | **C** | **C** | **C** | **R / A** |