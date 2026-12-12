---
description: "Playbook ứng cứu sự cố Phishing và email độc hại."
---

# Playbook 1: Phishing & Malicious Email

* **MITRE ATT&CK:** `T1566.001` (Spearphishing Attachment), `T1566.002` (Spearphishing Link), `T1566.003` (Via Service)
* **Trigger:** Người dùng báo cáo email nghi vấn, Email Gateway (SEG) gắn cờ, hoặc Proxy/EDR phát hiện truy cập link giả mạo.

## 1. Identification & Triage
* **Phân tích Header:** Kiểm tra `Return-Path`, `Reply-To`, chuỗi `Received` (IP gửi gốc) và kết quả xác thực **`SPF` / `DKIM` / `DMARC`**.
* **Phân tích URL:** Giải mã link rút gọn/redirect, kiểm tra trên **URLScan.io**, **VirusTotal**, và tuổi tên miền (Whois < 30 ngày là dấu hiệu rủi ro cao).
* **Phân tích File đính kèm:** Lấy `SHA256`, chú ý các định dạng hay bị lạm dụng (`.html`, `.iso`, `.lnk`, `.zip`, `.docm`, `.xlsm`, `.one`), chạy kiểm tra trong Sandbox (**ANY.RUN / Tria.ge**).

## 2. Scoping (Mở rộng phạm vi)
* Truy vấn Email Gateway tìm **toàn bộ người dùng khác** nhận cùng `Sender`, `Subject`, `Message-ID` hoặc `Attachment Hash`.
* Kiểm tra **Proxy / DNS / Firewall Logs:** Ai đã click URL? Có request `POST` (dấu hiệu đã gửi mật khẩu) không?
* Kiểm tra **EDR / Sysmon:** Ai đã mở file đính kèm? Có tiến trình bất thường (`winword.exe` -> `powershell.exe` / `cmd.exe` / `mshta.exe`) sinh ra không?

## 3. Containment
* **Email:** Xóa cứng (Purge) email độc hại khỏi hộp thư của toàn bộ người nhận; chặn `Sender`, `Sending IP`, `Domain` trên Email Gateway.
* **Network:** Chặn URL/Domain phishing trên Web Proxy và DNS Sinkhole.
* **Identity (nếu đã nhập mật khẩu):** Đổi mật khẩu ngay, **Revoke toàn bộ phiên đăng nhập (Sessions/Tokens)** và rà soát thiết bị MFA.
* **Endpoint (nếu đã chạy file độc hại):** Isolate máy trên EDR và chuyển sang **Playbook 3**.

## 4. Eradication & Recovery
* Kiểm tra các **Inbox Rules / Forwarding Rules** ẩn mà attacker có thể đã tạo trong hòm thư nạn nhân.
* Phát cảnh báo nội bộ ngắn gọn nếu chiến dịch phishing nhắm vào nhiều nhân sự.

---
