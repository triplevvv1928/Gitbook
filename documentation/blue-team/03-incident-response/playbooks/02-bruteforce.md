---
description: "Playbook xử lý tấn công Brute-force và chiếm đoạt tài khoản."
---

# Playbook 2: Brute-force & Account Compromise

* **MITRE ATT&CK:** `T1110.001` (Password Guessing), `T1110.003` (Password Spraying), `T1078` (Valid Accounts)
* **Trigger:** Nhiều sự kiện đăng nhập thất bại (Windows `4625`, Kerberos `4771`, Linux `Failed password`, VPN/M365), khóa tài khoản (`4740`), hoặc đăng nhập từ vị trí bất thường (Impossible Travel).

## 1. Identification & Triage
* Phân biệt **Brute-force** (1 user bị thử nhiều mật khẩu) với **Password Spraying** (nhiều user bị thử 1–2 mật khẩu phổ biến để né khóa tài khoản).
* Kiểm tra IP nguồn qua **AbuseIPDB / GreyNoise** (IP văn phòng/VPN, ISP nội địa, hay Tor/VPS nước ngoài?).
* **Xác minh điểm mấu chốt:** Có sự kiện **đăng nhập thành công (`4624` / `Accepted password` / VPN Success)** nối tiếp chuỗi thất bại không?

## 2. Scoping
* Nếu đã đăng nhập thành công, kiểm tra toàn bộ hành vi của tài khoản từ thời điểm đó đến hiện tại:
  * Có tạo tài khoản mới (`4720`) hoặc thêm vào nhóm Admin (`4728`, `4732`) không?
  * Có đăng ký thêm phương thức MFA lạ, tạo App Password hoặc OAuth App mới không?
  * Có truy cập VPN, RDP (`Logon Type 10`), SMB (`Logon Type 3`), hoặc tải dữ liệu hàng loạt không?

## 3. Containment
* **Chưa lọt:** Chặn IP nguồn trên Firewall/WAF/VPN.
* **Đã xâm nhập thành công:**
  1. **Disable tài khoản** hoặc đặt lại mật khẩu mạnh ngay lập tức.
  2. **Revoke toàn bộ phiên đang hoạt động** (Active Sessions / Kerberos TGT / VPN).
  3. Xóa thiết bị MFA lạ hoặc khóa SSH (`~/.ssh/authorized_keys`) do attacker cài thêm.

## 4. Eradication & Recovery
* Kiểm tra mật khẩu bị lộ có bị dùng lại trên các hệ thống khác không.
* Đề xuất bật **MFA**, siết chính sách **Account Lockout** và đưa các cổng quản trị (SSH/RDP) về sau VPN/Jumpbox.

---
