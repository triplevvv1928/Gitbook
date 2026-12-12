---
description: "Kỹ thuật xây dựng hạ tầng Phishing và phân phối Payload trong diễn tập Red Team: cấu hình tên miền & SPF/DKIM/DMARC, Adversary-in-the-Middle (AiTM), HTML Smuggling và Container Payloads."
---

# Phishing & Payload Delivery

Trong diễn tập Red Team, Phishing không đơn thuần là gửi email giả mạo thô sơ mà là một quy trình kỹ thuật kết hợp giữa **uy tín hạ tầng gửi thư (Mail Reputation)**, **kịch bản tâm lý phù hợp ngữ cảnh doanh nghiệp (Pretexting)** và **kỹ thuật đóng gói payload né bộ lọc**.

---

## 1. Xây dựng Hạ tầng Phishing Chuẩn Xác thực

Một chiến dịch gửi thư chỉ đi vào hộp thư đến (Inbox) thay vì mục Spam khi hạ tầng đáp ứng đầy đủ các tiêu chuẩn xác thực email hiện đại:

1. **Mua & Nuôi tên miền (Domain Aging & Categorization):**
   * Đăng ký tên miền tương đồng thương hiệu (*Typosquatting* hoặc tên miền dịch vụ hỗ trợ như `target-support.com`, `portal-target.com`) trước chiến dịch tối thiểu **2–4 tuần**.
   * Dựng một trang web giới thiệu hợp lệ có chứng chỉ SSL (Let's Encrypt) và phân loại danh mục tên miền (Domain Categorization) để tránh bị Web Proxy chặn vì lỗi *Uncategorized / Newly Registered Domain*.
2. **Cấu hình Bản ghi DNS Xác thực Email:**
   * **PTR Record (Reverse DNS):** Trỏ IP máy chủ gửi thư về đúng hostname tên miền gửi.
   * **SPF (`TXT`):** Chỉ định rõ IP máy chủ được phép gửi thư (`v=spf1 ip4:203.0.113.50 -all`).
   * **DKIM (`TXT`):** Ký số toàn bộ email đi bằng khóa riêng tư RSA 2048-bit.
   * **DMARC (`TXT`):** Thiết lập chính sách nhất quán (`v=DMARC1; p=quarantine; rua=mailto:dmarc@target-support.com`).
3. **Nền tảng quản lý chiến dịch:** Sử dụng **GoPhish** (đã chỉnh sửa loại bỏ các header mặc định như `X-Gophish-Contact` để tránh bị bộ lọc nhận diện) kết hợp Postfix/Mailgun.

---

## 2. Credential Harvesting & Vượt qua MFA (AiTM)

Khi tổ chức mục tiêu đã bật **MFA (Multi-Factor Authentication)** dạng OTP hoặc Push Notification, trang đăng nhập giả mạo tĩnh truyền thống sẽ không còn hiệu quả. Red Team sử dụng mô hình **Adversary-in-the-Middle (AiTM)**:

```text
[Nạn nhân] ---> [Reverse Proxy Phishing (Evilginx2)] ---> [Trang đăng nhập thật (M365 / Okta / VPN)]
                       │
                       └── Thu thập Username + Password + Session Cookie sau khi xác thực MFA
```

* **Cơ chế hoạt động:** Máy chủ trung gian (như *Evilginx2* hoặc *Modlishka*) chuyển tiếp toàn bộ lưu lượng HTTPS giữa nạn nhân và trang đăng nhập thật theo thời gian thực. Ngay khi nạn nhân hoàn tất bước xác thực MFA, proxy sẽ ghi lại **Session Cookie hợp lệ**, cho phép Red Team nạp cookie vào trình duyệt để truy cập thẳng vào tài khoản mà không cần hỏi lại mã OTP.
* *(Lưu ý: Cơ chế MFA chống Phishing chuẩn FIDO2 / Passkeys / WebAuthn sẽ vô hiệu hóa kỹ thuật này nhờ ràng buộc tên miền gốc).*

---

## 3. Kỹ thuật Phân phối Payload (Payload Delivery)

Các định dạng thực thi trực tiếp (`.exe`, `.bat`, `.vbs`, `.ps1`) và file Office chứa Macro truyền thống thường bị Email Gateway chặn cứng hoặc bị Windows gắn cờ **Mark-of-the-Web (MotW)** vô hiệu hóa. Các kỹ thuật đóng gói hiện đại bao gồm:

### 3.1. HTML Smuggling
* **Cơ chế:** Nhúng trực tiếp mã nhị phân payload (đã mã hóa Base64/XOR) vào bên trong tệp `.html` đính kèm hoặc trang web phishing. Khi nạn nhân mở tệp `.html`, mã JavaScript trên trình duyệt sẽ tự giải mã và tái tạo tệp payload ngay tại máy trạm thông qua API `Blob` và `URL.createObjectURL()`, **vượt qua hoàn toàn cơ chế quét tệp đính kèm trên Email Gateway và Firewall**.

### 3.2. Container Files (ISO / IMG / VHD / ZIP)
* **Cơ chế:** Đóng gói file thực thi/DLL ẩn bên trong tệp ảnh đĩa `.iso`, `.img` hoặc `.vhd`. Khi người dùng nhấp đúp, Windows tự động mount thành một ổ đĩa ảo mới; các tệp bên trong không kế thừa trực tiếp thuộc tính *Mark-of-the-Web* trên một số phiên bản Windows cũ, kết hợp với tệp lối tắt `.lnk` kích hoạt thực thi DLL qua `rundll32.exe` hoặc `regsvr32.exe`.

### 3.3. LNK / OneNote / ClickOnce Payloads
* **Windows Shortcut (`.lnk`):** Ngụy trang biểu tượng thành tệp `.pdf` hoặc `.docx` (`Invoice.pdf.lnk`), thực thi lệnh PowerShell/MSHTA ẩn khi người dùng nhấp mở.
* **Microsoft OneNote (`.one`) & ClickOnce (`.application`):** Lợi dụng các định dạng tài liệu hoặc cơ chế triển khai ứng dụng hợp pháp của Microsoft ít bị quy tắc chặn mặc định của Email Gateway kiểm soát chặt bằng Macro truyền thống.

---

## 4. Vượt qua Bộ lọc Liên kết & Sandbox (Link Protection Evasion)

Các cổng bảo mật email hiện đại thường tự động truy cập vào mọi đường link trong email để phân tích hành vi trước khi giao tới người dùng:

* **Lọc theo User-Agent & Dải IP:** Chặn các truy vấn đến từ dải IP của Cloud/Security Scanner (Microsoft Defender ATP, Proofpoint, Mimecast) và chỉ hiển thị trang phishing cho trình duyệt người dùng thật.
* **Chuyển hướng có điều kiện (Conditional Redirect):** Yêu cầu tương tác chuột/bàn phím hoặc giải mã tham số phía client (Fragment `#email`) trước khi tải nội dung thật.
* **Lạm dụng nền tảng uy tín (Living-off-Trusted-Sites):** Lưu trữ giai đoạn đầu của chiến dịch trên các dịch vụ đám mây có độ tin cậy cao (Azure Blob, SharePoint, Notion, Canva) để tránh bị chặn tên miền.

---

## Góc nhìn Phòng thủ (Blue Team Detection)
* **Email Security:** Kiểm tra nghiêm ngặt `SPF`/`DKIM`/`DMARC`, bật tính năng viết lại liên kết (Safe Links) và cảnh báo email từ người gửi bên ngoài (`[External]`).
* **Endpoint Hardening:** Chặn thực thi Macro từ Internet qua Group Policy, vô hiệu hóa tự động mount file `.iso`/`.img`, và áp dụng quy tắc **Attack Surface Reduction (ASR)** chặn tiến trình Office/trình duyệt sinh ra tiến trình con đáng ngờ (`cmd.exe`, `powershell.exe`, `mshta.exe`).
* **Identity Protection:** Triển khai xác thực **FIDO2 / Windows Hello for Business** và chính sách **Conditional Access (Token Binding / Compliant Device)** để vô hiệu hóa Session Cookie bị đánh cắp qua AiTM.

---

## Liên kết đối chiếu Blue Team
* Xem quy trình điều tra và ứng cứu sự cố Phishing chi tiết tại: [01. Phishing & Malicious Email](../../blue-team/03-incident-response/ir-playbooks/01-phishing.md)
* Xem phương pháp săn tìm tiến trình bất thường sau khi mở payload tại: [Windows Disk & Artifact Forensics](../../blue-team/04-dfir/windows-artifacts.md)