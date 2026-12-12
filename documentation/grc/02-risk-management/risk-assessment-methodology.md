---
description: "Phương pháp luận Đánh giá và Xử lý Rủi ro An ninh mạng (ISO 27005 / NIST SP 800-30 / FAIR): quy trình 5 bước, ma trận rủi ro 5x5, phân tích định lượng ALE/FAIR và 4 chiến lược xử lý rủi ro."
---

# Risk Assessment & Treatment

Đánh giá rủi ro giúp tổ chức chuyển đổi các phát hiện kỹ thuật rời rạc (như hàng trăm cảnh báo CVE từ công cụ quét) thành danh sách ưu tiên hành động dựa trên **tác động tài chính, pháp lý và vận hành thực tế**.

---

## 1. Quy trình Đánh giá Rủi ro 5 Bước (ISO/IEC 27005 & NIST SP 800-30)

1. **Bước 1 — Nhận diện & Phân loại Tài sản (Asset Identification):**
   * Liệt kê hệ thống, ứng dụng, cơ sở dữ liệu, hạ tầng đám mây và luồng dữ liệu thuộc phạm vi đánh giá.
   * Gán mức độ quan trọng dựa trên bộ ba **CIA (Confidentiality – Integrity – Availability)** và phân loại dữ liệu (*Public, Internal, Confidential, Restricted*).
2. **Bước 2 — Nhận diện Mối đe dọa & Điểm yếu (Threat & Vulnerability Identification):**
   * **Mối đe dọa (Threats):** Tấn công Ransomware, khai thác lỗ hổng biên ngoài, rò rỉ thông tin xác thực, lỗi thao tác quản trị viên, thiên tai/mất điện.
   * **Điểm yếu (Vulnerabilities):** Thiếu bản vá, cấu hình IAM lỏng lẻo, thiếu MFA, thiếu phân tách mạng, quy trình sao lưu chưa kiểm thử.
3. **Bước 3 — Đánh giá Kiểm soát Hiện hữu (Existing Controls Analysis):**
   * Rà soát các lớp bảo vệ đang hoạt động (EDR, WAF, DLP, RBAC, Backup bất biến) để xác định mức độ giảm thiểu thực tế.
4. **Bước 4 — Xác định Khả năng xảy ra & Tác động (Likelihood & Impact Determination):**
   * Chấm điểm **Likelihood** (tính khả thi khai thác và tần suất xuất hiện mối đe dọa) và **Impact** (thiệt hại tài chính, gián đoạn dịch vụ, phạt pháp lý, uy tín).
5. **Bước 5 — Tính điểm Rủi ro & Lập Kế hoạch Xử lý (Risk Evaluation & Treatment):**
   * Đối chiếu điểm rủi ro tổng hợp với **Khẩu vị rủi ro (Risk Appetite)** để quyết định thứ tự ưu tiên xử lý và ghi nhận vào **Risk Register**.

---

## 2. Phân tích Định tính (Qualitative) vs. Định lượng (Quantitative)

### 2.1. Ma trận Rủi ro Định tính 5×5 (Qualitative Risk Matrix)
Phù hợp để đánh giá nhanh trên diện rộng và truyền đạt trực quan tới các cấp quản lý:

* **Thang điểm Likelihood (1–5):** `1` Rare (Hiếm khi, < 1 lần/5 năm) | `2` Unlikely (Khó xảy ra, 1–2 năm/lần) | `3` Possible (Có thể xảy ra trong năm) | `4` Likely (Thường xuyên, vài lần/năm) | `5` Almost Certain (Rất cao, hàng tháng/tuần).
* **Thang điểm Impact (1–5):** `1` Negligible | `2` Minor | `3` Moderate | `4` Major | `5` Catastrophic.

| Likelihood \ Impact | 1 (Negligible) | 2 (Minor) | 3 (Moderate) | 4 (Major) | 5 (Catastrophic) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **5 (Almost Certain)** | Medium (5) | High (10) | High (15) | Critical (20) | Critical (25) |
| **4 (Likely)** | Low (4) | Medium (8) | High (12) | Critical (16) | Critical (20) |
| **3 (Possible)** | Low (3) | Medium (6) | Medium (9) | High (12) | High (15) |
| **2 (Unlikely)** | Low (2) | Low (4) | Medium (6) | Medium (8) | High (10) |
| **1 (Rare)** | Low (1) | Low (2) | Low (3) | Low (4) | Medium (5) |

### 2.2. Phân tích Rủi ro Định lượng (Quantitative — ALE & FAIR)
Dùng để tính toán thiệt hại bằng tiền tệ cụ thể, hỗ trợ lập ngân sách đầu tư giải pháp bảo mật (ROI / ROSI):

* **Mô hình định lượng truyền thống (SLE / ARO / ALE):**
  * **SLE (Single Loss Expectancy):** Thiệt hại ước tính cho **một lần** xảy ra sự cố ($\text{SLE} = \text{Asset Value} \times \text{Exposure Factor}$).
  * **ARO (Annualized Rate of Occurrence):** Tần suất xảy ra sự cố ước tính trong **1 năm** (ví dụ: `0.25` tương ứng 1 lần mỗi 4 năm).
  * **ALE (Annualized Loss Expectancy):** Thiệt hại kỳ vọng hàng năm ($\text{ALE} = \text{SLE} \times \text{ARO}$).
  * *Ví dụ:* Nếu một sự cố gián đoạn hệ thống gây thiệt hại $\text{SLE} = 200.000\text{ USD}$ với tần suất $\text{ARO} = 0.5/\text{năm}$, thì $\text{ALE} = 100.000\text{ USD/năm}$. Chi phí đầu tư giải pháp kiểm soát dưới mức này sẽ mang lại hiệu quả kinh tế rõ rệt.
* **Khung mô hình FAIR (Factor Analysis of Information Risk):** Phân tách rủi ro thành hai nhánh định lượng chi tiết:
  * **Loss Event Frequency (LEF):** Xác định từ *Threat Event Frequency (TEF)* và *Vulnerability* (so sánh *Threat Capability* với *Resistance Strength*).
  * **Loss Magnitude (LM):** Tổng hợp *Primary Loss* (chi phí ứng cứu, khôi phục, gián đoạn vận hành) và *Secondary Loss* (tiền phạt pháp lý, bồi thường khách hàng, suy giảm uy tín).

---

## 3. Bốn Chiến lược Xử lý Rủi ro (Risk Treatment Options)

| Chiến lược | Cơ chế hành động | Ví dụ áp dụng thực tế | Yêu cầu quản trị |
| :--- | :--- | :--- | :--- |
| **1. Mitigate / Modify** *(Giảm thiểu)* | Triển khai biện pháp kiểm soát kỹ thuật hoặc quy trình để giảm *Likelihood* hoặc *Impact*. | Bật MFA bắt buộc, vá lỗ hổng Critical, triển khai EDR và phân tách mạng Zero Trust. | Phổ biến nhất; cần theo dõi tiến độ đến khi giảm xuống mức Residual Risk mục tiêu. |
| **2. Transfer / Share** *(Chuyển giao)* | Chia sẻ gánh nặng tài chính hoặc trách nhiệm vận hành sang bên thứ ba. | Mua **Bảo hiểm An ninh mạng (Cyber Insurance)** hoặc thuê dịch vụ giám sát **MDR/MSSP 24/7**. | Lưu ý: Chỉ chuyển giao được tổn thất tài chính, **không** chuyển giao được trách nhiệm pháp lý và uy tín. |
| **3. Avoid** *(Né tránh)* | Ngừng hoạt động, tắt tính năng hoặc không triển khai dịch vụ sinh ra rủi ro vượt quá khả năng kiểm soát. | Gỡ bỏ giao thức lỗi thời (SMBv1, Telnet), đóng cổng quản trị mở công khai hoặc ngừng lưu trữ dữ liệu thẻ thô. | Áp dụng khi chi phí kiểm soát vượt xa lợi ích kinh doanh mang lại. |
| **4. Accept** *(Chấp nhận)* | Chủ động giữ nguyên mức rủi ro hiện tại mà không triển khai thêm kiểm soát mới do chi phí quá cao hoặc rủi ro đã ở mức thấp. | Chấp nhận rủi ro gián đoạn ngắn trên máy chủ thử nghiệm nội bộ không chứa dữ liệu thật. | Bắt buộc có **văn bản phê duyệt chính thức (Risk Acceptance Sign-off)** từ *Risk Owner* và xem xét lại định kỳ. |

---

## Góc nhìn Kết hợp Kỹ thuật & Quản trị (Red/Blue Team -> GRC)
* **Tránh nhầm lẫn giữa điểm CVSS và điểm Rủi ro (Risk Score):** Một lỗ hổng có điểm `CVSS 9.8` nhưng nằm trên máy chủ thử nghiệm cô lập hoàn toàn khỏi mạng và không chứa dữ liệu thật thường có mức rủi ro kinh doanh thấp hơn một lỗ hổng `CVSS 7.5` nằm trên cổng API thanh toán kết nối trực tiếp Internet.
* **Quy trình phối hợp:** Đội **Blue Team (Vulnerability Management)** và **Red Team** cung cấp bằng chứng kỹ thuật (khả năng khai thác thực tế, EPSS, mức độ tiếp xúc mạng), trong khi **GRC** và **System Owner** đánh giá tác động nghiệp vụ để chốt mức rủi ro cuối cùng.