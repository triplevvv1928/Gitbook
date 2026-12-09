---
description: "Playbook xử lý rò rỉ dữ liệu và mối đe dọa nội bộ."
---

# Playbook 7: Data Exfiltration & Insider Threat

* **MITRE ATT&CK:** `T1560` (Archive Collected Data), `T1041` (Exfiltration Over C2), `T1567` (Exfiltration Over Web Service)
* **Trigger:** DLP cảnh báo tải dữ liệu nhạy cảm, Firewall/NetFlow báo `bytes_out` tăng đột biến bất thường, nén file hàng loạt (`7z`, `rar`, `zip`) ở thư mục tạm, hoặc cắm USB trái phép.

## 1. Identification & Triage
* Xác định **Ai (User)**, **Máy nào (Host)**, **Dữ liệu gì** đang bị truy cập/nén và **Đẩy đi đâu** (Cloud cá nhân như Google Drive/Mega/Dropbox, FTP/SSH ngoài, Email cá nhân, hay USB?).
* Phân biệt giữa **Tài khoản bị chiếm đoạt (External Attacker)** và **Nhân sự nội bộ (Insider Threat)**. *(Lưu ý: Nếu nghi ngờ Insider Threat, giữ bí mật điều tra và phối hợp với HR/Pháp chế — không liên hệ trực tiếp hỏi user khi chưa có chỉ đạo).*

## 2. Scoping
* Kiểm tra lịch sử hoạt động trong **7–30 ngày gần nhất**:
  * **Endpoint:** LNK files, Shellbags, Browser Uploads, lệnh `rclone`/`7z`/`robocopy`, SRUM (`SRUDB.dat` xem tổng byte gửi theo ứng dụng) và lịch sử thiết bị USB (`USBSTOR`).
  * **Cloud / M365 / File Server:** Log tải xuống hàng loạt (Mass Download) trên SharePoint/OneDrive/Google Drive hoặc SMB (`5140`/`5145`).

## 3. Containment
* Chặn điểm đích (IP, Domain, Cloud Storage cá nhân) trên Firewall/Proxy.
* Nếu là **External Attacker:** Isolate máy và khóa tài khoản ngay.
* Nếu là **Insider Threat:** Thu hồi quyền truy cập kho dữ liệu nhạy cảm theo phê duyệt của Quản lý/HR/Pháp chế và bảo toàn nguyên trạng bằng chứng (ảnh đĩa, log) phục vụ pháp lý.

## 4. Eradication & Recovery
* Đánh giá phân loại dữ liệu đã rò rỉ (PII, thông tin khách hàng, mã nguồn, tài chính) để thực hiện nghĩa vụ thông báo theo quy định pháp luật nếu cần.
* Rà soát lại chính sách **DLP**, nguyên tắc đặc quyền tối thiểu (**Least Privilege**) và chính sách quản lý cổng USB.

---
