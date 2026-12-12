---
description: "Tổng hợp bộ công cụ Red Team theo từng pha tác chiến, quy chuẩn viết báo cáo kiểm thử xâm nhập (CVSS, Finding Template), quy trình bàn giao Purple Team và nền tảng thực hành."
---

# 06. Tools, Reporting & Labs

Giá trị cốt lõi của một chiến dịch Red Team không nằm ở việc chiếm được quyền `Domain Admin`, mà ở khả năng **chứng minh rõ tác động rủi ro kinh doanh**, **dọn dẹp sạch dấu vết tác chiến** và **bàn giao lộ trình khắc phục kèm quy tắc phát hiện** cho đội phòng thủ (**Purple Teaming**).

---

## 1. Bản đồ Tài liệu mục 06 (Navigation)

| # | Chuyên đề | Trọng tâm nội dung |
| :---: | :--- | :--- |
| **1** | [Red Team Toolkit](red-team-toolkit.md) | Danh mục công cụ thực chiến phân loại theo 6 giai đoạn từ Recon, Web, PrivEsc, Active Directory đến C2 & Evasion. |
| **2** | [Reporting & Remediation](reporting-remediation.md) | Cấu trúc báo cáo chuẩn Executive & Technical, thang đo CVSS, mẫu mô tả lỗ hổng (Finding Template) và quy trình dọn dẹp/bàn giao Purple Team. |

---

## 2. Nền tảng Thực hành & Môi trường Lab Red Team

| Nền tảng / Lab | Thế mạnh chuyên môn | Mức độ phù hợp |
| :--- | :--- | :--- |
| **Hack The Box (Machines, Pro Labs, CPTS)** | Khai thác Web, Leo thang đặc quyền Windows/Linux, Pivoting đa tầng và Active Directory doanh nghiệp (*Dante, Zephyr, Offshore*). | Luyện tư duy chuỗi hóa lỗ hổng thực tế từ biên ngoài vào sâu mạng nội bộ. |
| **PortSwigger Web Security Academy** | Phòng thí nghiệm miễn phí chuyên sâu về toàn bộ lỗ hổng Web (SQLi, XSS, SSRF, Deserialization, OAuth, Request Smuggling). | Chuẩn hóa kỹ năng phân tích và khai thác ứng dụng Web. |
| **GOAD (Game of Active Directory)** | Dự án mã nguồn mở tự dựng cụm Lab Active Directory đa rừng/đa miền (Multi-Domain/Forest) với hàng loạt lỗ hổng cấu hình AD & AD CS thực tế. | Thực hành BloodHound, Kerberoasting, Delegation, NTLM Relay và AD CS tại nhà. |
| **CRTO / Altered Security (CRTP)** | Tập trung vào kỹ thuật tác chiến C2, né tránh AV/EDR, lạm dụng Kerberos và di chuyển ngang trong môi trường doanh nghiệp có giám sát. | Rèn luyện kỷ luật OPSEC và kỹ năng điều khiển C2 chuyên sâu. |

---

## Liên kết đối chiếu Blue Team
* Xem danh sách công cụ giám sát, phân tích và ứng cứu tương ứng tại: [Blue Team Toolkit](../../blue-team/06-tools-labs/toolkit.md)
* Xem cấu trúc Home Lab phòng thủ và mẫu Write-up DFIR tại: [Home Lab & Write-ups](../../blue-team/06-tools-labs/labs-writeups.md)