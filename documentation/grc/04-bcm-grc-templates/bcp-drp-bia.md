---
description: "Chi tiết Phân tích Tác động Kinh doanh (BIA), các chỉ số phục hồi cốt lõi (MTPD, RTO, RPO, MBCO), chiến lược khôi phục thảm họa (DRP / Immutable Backup) và các cấp độ diễn tập BCM."
---

# BCP, DRP & BIA

Để tránh đầu tư dàn trải vào mọi hệ thống như nhau, tổ chức thực hiện **Business Impact Analysis (BIA)** nhằm lượng hóa thiệt hại theo thời gian gián đoạn, từ đó xác định chính xác mục tiêu khôi phục kỹ thuật cho từng dịch vụ.

---

## 1. Phân tích Tác động Kinh doanh (BIA) & Bộ Chỉ số Phục hồi

### 1.1. Bốn Chỉ số Trọng yếu trong BIA

| Chỉ số | Tên đầy đủ | Ý nghĩa & Cách xác định | Ví dụ thực tế (Hệ thống Thanh toán lõi) |
| :--- | :--- | :--- | :--- |
| **MTPD / MAO** | *Maximum Tolerable Period of Disruption* | Thời gian gián đoạn tối đa mà doanh nghiệp có thể chịu đựng trước khi gánh chịu thiệt hại không thể phục hồi (phá sản, tước giấy phép, mất khách hàng hàng loạt). | **8 giờ** |
| **RTO** | *Recovery Time Objective* | Thời gian mục tiêu tối đa để khôi phục hệ thống/dịch vụ hoạt động trở lại sau sự cố (bắt buộc phải nhỏ hơn **MTPD**). | **2 giờ** |
| **RPO** | *Recovery Point Objective* | Lượng dữ liệu tối đa chấp nhận bị mất mát tính theo khoảng thời gian từ bản sao lưu/nhân bản gần nhất đến thời điểm xảy ra sự cố. | **15 phút** (đồng bộ dữ liệu liên tục) |
| **MBCO** | *Minimum Business Continuity Objective* | Mức công suất hoặc chất lượng dịch vụ tối thiểu cần duy trì ngay sau khi kích hoạt BCP để đáp ứng cam kết với khách hàng. | Duy trì tối thiểu **60%** lưu lượng giao dịch thiết yếu. |

### 1.2. Trục Thời gian Khôi phục (Recovery Timeline)

```text
[Bản Backup / Sync cuối] ◄─── RPO ───► [Sự cố xảy ra] ◄─────── RTO ───────► [Hệ thống hoạt động lại] ◄──► [MTPD]
       (10:00)                            (10:15)                                (12:15)                  (18:15)
                                             │◄─────────────────────── Tổng thời gian gián đoạn ───────────►│
```

---

## 2. Phân biệt BCP, DRP và IRP

| Tiêu chí | Incident Response Plan (IRP) | Disaster Recovery Plan (DRP) | Business Continuity Plan (BCP) |
| :--- | :--- | :--- | :--- |
| **Phạm vi trọng tâm** | Xử lý sự cố an ninh mạng (mã độc, xâm nhập, rò rỉ dữ liệu). | Khôi phục hạ tầng CNTT, máy chủ, mạng, cơ sở dữ liệu và ứng dụng. | Duy trì toàn bộ hoạt động kinh doanh cốt lõi (quy trình, nhân sự, văn phòng, đối tác). |
| **Đội ngũ chủ trì** | SOC / CSIRT / DFIR Team. | IT Infrastructure / Cloud / DevOps Team. | Ban Điều hành Khủng hoảng, Quản lý Rủi ro / BCM & Trưởng khối nghiệp vụ. |
| **Thời điểm kích hoạt** | Ngay khi phát hiện cảnh báo/sự cố bảo mật. | Khi trung tâm dữ liệu, vùng Cloud hoặc hệ thống CNTT trọng yếu ngừng hoạt động. | Khi gián đoạn kéo dài đe dọa quy trình kinh doanh hoặc vượt ngưỡng RTO. |

---

## 3. Chiến lược Khôi phục Thảm họa (DR Strategies) & Sao lưu Chống Ransomware

### 3.1. So sánh Các Mô hình Site Dự phòng

| Mô hình dự phòng | Đặc điểm hạ tầng | RTO ước tính | Chi phí duy trì | Phù hợp với |
| :--- | :--- | :---: | :---: | :--- |
| **Active-Active (Multi-Region)** | Hai hoặc nhiều cụm hạ tầng cùng chạy song song và cân bằng tải thời gian thực. | Gần như `0` (vài giây) | **Rất cao** | Hệ thống thanh toán lõi, giao dịch trực tuyến 24/7 (Tier 0). |
| **Hot Site (Warm Standby)** | Hạ tầng dự phòng đã cài đặt sẵn ứng dụng và đồng bộ dữ liệu liên tục, sẵn sàng chuyển lưu lượng ngay. | Vài phút – `2 giờ` | **Cao** | Dịch vụ khách hàng quan trọng (Tier 1). |
| **Warm Site (Pilot Light)** | Chỉ chạy sẵn các thành phần lõi (DB replication, mạng cơ bản); tự động khởi tạo máy chủ ứng dụng khi có sự cố. | `2 – 8 giờ` | **Trung bình** | Hệ thống nghiệp vụ nội bộ quan trọng (Tier 2). |
| **Cold Site** | Chỉ có mặt bằng/hạ tầng mạng cơ bản; cần cài đặt máy chủ và khôi phục toàn bộ từ bản sao lưu. | `24 – 72 giờ` | **Thấp** | Hệ thống lưu trữ, báo cáo không khẩn cấp (Tier 3). |

### 3.2. Quy tắc Sao lưu Bất biến Chống Ransomware (`3-2-1-1-0`)
Trong các cuộc tấn công Ransomware hiện đại, kẻ tấn công thường tìm cách xóa hoặc mã hóa cả hệ thống Backup trước khi kích hoạt mã độc trên máy chủ chính. Do đó, chiến lược sao lưu cần tuân thủ nguyên tắc **3-2-1-1-0**:

* **3 bản sao dữ liệu:** 1 bản chính đang vận hành và tối thiểu 2 bản sao lưu dự phòng.
* **2 loại phương tiện / hạ tầng lưu trữ khác nhau:** Tránh lưu bản sao lưu trên cùng một cụm lưu trữ (SAN/NAS) hoặc cùng tài khoản Cloud với hệ thống chính.
* **1 bản lưu ngoại vi (Off-site / Multi-Region):** Đặt tại vị trí địa lý tách biệt để phòng ngừa thiên tai/hỏa hoạn.
* **1 bản bất biến (Immutable / Air-gapped):** Bật tính năng **WORM (Write-Once-Read-Many)** hoặc **S3 Object Lock (Compliance Mode)** để ngay cả tài khoản quản trị viên cũng không thể xóa hoặc sửa bản sao lưu trước thời hạn lưu giữ.
* **0 lỗi khôi phục (Zero Errors):** Kiểm tra tính toàn vẹn bản sao lưu tự động và thực hiện diễn tập khôi phục định kỳ để đảm bảo dữ liệu thực sự dùng được khi cần.

---

## 4. Các Cấp độ Diễn tập BCM / DRP

1. **Checklist / Desk Review:** Rà soát danh sách liên lạc khẩn cấp, sơ đồ kiến trúc DR và kịch bản kích hoạt trên tài liệu.
2. **Tabletop Exercise (Diễn tập bàn giấy):** Giả lập một kịch bản thực tế (ví dụ: *Ransomware mã hóa toàn bộ cụm máy chủ ảo hóa và Domain Controller*) để các bộ phận thảo luận quy trình phối hợp, truyền thông và ra quyết định.
3. **Simulation / Parallel Test:** Khởi chạy hệ thống trên môi trường DR song song với môi trường chính mà không làm gián đoạn người dùng thật để kiểm tra tính toàn vẹn dữ liệu và hiệu năng.
4. **Full-Interruption / Failover Drill:** Chủ động chuyển đổi lưu lượng thực tế từ hệ thống chính sang hệ thống dự phòng trong khung giờ bảo trì để đo lường chính xác **RTO** thực tế so với cam kết.