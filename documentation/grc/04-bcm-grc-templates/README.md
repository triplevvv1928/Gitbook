---
description: "Tổng quan Quản lý Tính liên tục Kinh doanh (BCM - ISO 22301), Khôi phục Thảm họa (DRP) và bộ biểu mẫu GRC thực chiến (Risk Register, SoA, Policy Exception, RACI Matrix)."
---

# 04. BCM & GRC Templates

**Quản lý Tính liên tục Kinh doanh (Business Continuity Management — BCM)** theo tiêu chuẩn **ISO 22301** giúp tổ chức duy trì các hoạt động cốt lõi ở mức chấp nhận được khi xảy ra sự cố nghiêm trọng (tấn công Ransomware diện rộng, sự cố trung tâm dữ liệu, thiên tai hoặc gián đoạn nhà cung cấp trọng yếu).

---

## 1. Bản đồ Tài liệu mục 04 (Navigation)

| # | Chuyên đề | Trọng tâm nội dung | Tiêu chuẩn & Biểu mẫu |
| :---: | :--- | :--- | :--- |
| **1** | [BCP, DRP & BIA](bcp-drp-bia.md) | Phân tích tác động kinh doanh (BIA), bộ chỉ số MTPD/RTO/RPO/MBCO, chiến lược phục hồi thảm họa (Hot/Warm/Cold Site, Backup 3-2-1-1-0) và quy trình diễn tập. | `ISO 22301`, `NIST SP 800-34` |
| **2** | [Risk Register & Policy Templates](grc-templates-matrix.md) | Mẫu Sổ đăng ký Rủi ro (Risk Register), Tuyên bố Áp dụng (ISO 27001 SoA), Phiếu Ngoại lệ Chính sách (Policy Exception) và Ma trận phân quyền RACI. | `ISO 27001 SoA`, `RACI Matrix` |

---

## 2. Mối liên kết giữa IRP, DRP và BCP

Trong quản trị khủng hoảng, ba kế hoạch này vận hành nối tiếp và bổ trợ lẫn nhau theo phạm vi tác động:

```text
[Sự cố An ninh mạng / Hạ tầng xảy ra]
                 │
                 ▼
┌─────────────────────────────────┐
│ 1. Incident Response Plan (IRP) │ ──> Cô lập mã độc, điều tra DFIR, ngăn chặn lây lan kỹ thuật
└────────────────┬────────────────┘
                 │ (Nếu hệ thống trọng yếu bị ngừng hoạt động kéo dài)
                 ├──────────────────────────────────────────┐
                 ▼                                          ▼
┌─────────────────────────────────┐        ┌─────────────────────────────────┐
│ 2. Disaster Recovery Plan (DRP) │        │ 3. Business Continuity Plan(BCP)│
│ Khôi phục hạ tầng CNTT, dữ liệu,│        │ Duy trì quy trình nghiệp vụ cốt │
│ chuyển đổi sang Site dự phòng   │        │ lõi, nhân sự, truyền thông KH   │
└─────────────────────────────────┘        └─────────────────────────────────┘
```

---

## 3. Vòng đời Quản lý Tính liên tục Kinh doanh (ISO 22301 PDCA)

1. **Phân tích Tác động Kinh doanh (BIA) & Đánh giá Rủi ro:** Xác định quy trình nghiệp vụ nào quan trọng nhất và thời gian tối đa doanh nghiệp có thể chịu đựng khi quy trình đó ngừng hoạt động.
2. **Xây dựng Chiến lược Phục hồi:** Lựa chọn kiến trúc dự phòng hạ tầng, sao lưu dữ liệu bất biến và địa điểm làm việc thay thế tương xứng với ngân sách.
3. **Soạn thảo Kế hoạch (BCP / DRP):** Tài liệu hóa quy trình kích hoạt khủng hoảng, danh bạ khẩn cấp, kịch bản chuyển đổi hệ thống (*Failover*) và phục hồi về trạng thái ban đầu (*Failback*).
4. **Diễn tập & Cập nhật Định kỳ:** Kiểm thử kế hoạch tối thiểu hàng năm qua diễn tập bàn giấy (*Tabletop*) hoặc chuyển đổi thực tế (*DR Drill*) để cập nhật những thay đổi về hệ thống và nhân sự.

---

## Liên kết chéo trong GitBook
* Xem quy trình đánh giá và xử lý rủi ro đầu vào cho BCM tại: [Risk Assessment & Treatment](../02-risk-management/risk-assessment-methodology.md)
* Xem yêu cầu kiểm soát tính sẵn sàng ICT (`A.5.30`) trong ISO/IEC 27001:2022 tại: [ISO/IEC 27001:2022 & NIST CSF 2.0](../01-governance-frameworks/iso27001-nist-csf.md)