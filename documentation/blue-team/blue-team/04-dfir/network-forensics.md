---
description: "Tài liệu thực chiến về Điều tra Mạng (Network Forensics): quy trình phân tích file PCAP, cheatsheet TShark/Wireshark, trích xuất file/payload, phân tích bằng Zeek và săn C2/Exfiltration."
---

# Network Forensics (PCAP)

**Network Forensics** là quá trình thu thập, bóc tách và phân tích lưu lượng mạng (Full PCAP, Zeek logs, NetFlow) nhằm tái dựng lại hành vi của kẻ tấn công trên mạng: điểm xâm nhập ban đầu (Initial Access), tải payload, giao tiếp Command & Control (C2), di chuyển ngang (Lateral Movement) và tuồn dữ liệu (Exfiltration).

---

## 1. Quy trình phân tích PCAP 5 bước (Triage Workflow)

Khi nhận một file `.pcap` hoặc `.pcapng` dung lượng lớn, không nên đọc từng gói tin từ trên xuống dưới. Hãy đi theo 5 bước lọc từ tổng quan đến chi tiết:

1. **Tổng quan lưu lượng (Protocol Hierarchy & Conversations):**
   * Trong Wireshark: vào **Statistics -> Protocol Hierarchy** để xem tỷ lệ các giao thức (HTTP, DNS, SMB, TLS...) và **Statistics -> Conversations** (tab IPv4/TCP/UDP) để tìm các cặp IP trao đổi nhiều byte hoặc nhiều gói tin nhất.
2. **Xác định Host & User (Endpoints / DHCP / Kerberos / NBNS):**
   * Tìm IP máy nạn nhân, Hostname và tài khoản AD bằng cách lọc `dhcp`, `kerberos`, `nbns`, hoặc `ntlmssp`.
3. **Săn chỉ dấu bất thường (DNS, HTTP, TLS, SMB):**
   * Kiểm tra các tên miền lạ (`dns`), các request `GET`/`POST` tải file hoặc gửi dữ liệu (`http.request`), chứng chỉ TLS tự ký (`tls.handshake.certificate`) và truy cập share nội bộ (`smb2`).
4. **Trích xuất File & Payload (File Carving / Export Objects):**
   * Tách trực tiếp file thực thi (`.exe`, `.dll`, `.zip`, `.ps1`), tài liệu phishing hoặc mã độc từ các luồng HTTP/SMB/FTP/SMTP để băm hash và kiểm tra trên VirusTotal.
5. **Dựng dòng thời gian & Đối chiếu Endpoint:**
   * Ghép các mốc thời gian kết nối mạng với log Endpoint (Sysmon ID 1, 3, 22) để xác định chính xác tiến trình nào tạo ra lưu lượng đó.

---

## 2. Wireshark & TShark Cheatsheet (Thực chiến)

Khi file PCAP lớn (hàng trăm MB đến vài GB), dùng **`tshark`** (bản CLI của Wireshark) giúp lọc, thống kê và xuất dữ liệu nhanh hơn rất nhiều so với mở giao diện đồ họa.

### 2.1. Các bộ lọc Wireshark chuyên sâu cho DFIR

```text
# 1. Tìm Hostname & Username của máy nạn nhân trong mạng AD/LAN
kerberos.CNameString
ntlmssp.auth.username
dhcp.option.hostname

# 2. Lọc toàn bộ truy vấn HTTP kèm User-Agent và Host
http.request

# 3. Lọc các kết nối HTTPS theo tên miền đích (TLS SNI)
tls.handshake.extensions_server_name

# 4. Tìm truy vấn DNS thất bại (NXDOMAIN - dấu hiệu DGA) hoặc bản ghi TXT (DNS Tunneling)
dns.flags.rcode == 3
dns.qry.type == 16

# 5. Săn di chuyển ngang qua SMB (truy cập ADMIN$, C$, IPC$, tạo/ghi file)
smb2.filename contains "ADMIN$" || smb2.filename contains "C$" || smb2.cmd == 5

# 6. Tìm dữ liệu nhạy cảm / lệnh thực thi chạy dạng rõ trong luồng TCP
tcp contains "powershell" || tcp contains "cmd.exe" || tcp contains "MZ"
```

### 2.2. Các lệnh `tshark` hay dùng nhất (Copy-Paste)

```bash
# 1. Thống kê tổng quan giao thức trong file PCAP
tshark -r capture.pcap -q -z io,phs

# 2. Liệt kê Top các cặp IP nói chuyện nhiều nhất (TCP Conversations)
tshark -r capture.pcap -q -z conv,tcp

# 3. Trích xuất toàn bộ danh sách tên miền DNS đã truy vấn
tshark -r capture.pcap -Y "dns.qry.name" -T fields -e dns.qry.name | sort -u

# 4. Trích xuất toàn bộ URL HTTP (Host + URI) và User-Agent
tshark -r capture.pcap -Y "http.request" -T fields -e ip.src -e http.host -e http.request.uri -e http.user_agent

# 5. Trích xuất danh sách TLS SNI (tên miền HTTPS)
tshark -r capture.pcap -Y "tls.handshake.extensions_server_name" -T fields -e ip.src -e ip.dst -e tls.handshake.extensions_server_name | sort -u

# 6. Tự động tách toàn bộ file (HTTP / SMB) ra thư mục ./extracted/
tshark -r capture.pcap --export-objects http,./extracted_http
tshark -r capture.pcap --export-objects smb,./extracted_smb
```

---

## 3. Phân tích PCAP bằng Zeek (Chuyển PCAP thành Log có cấu trúc)

**Zeek** giúp biến một file PCAP khổng lồ thành các file log văn bản cực kỳ gọn gàng, dễ dàng tìm kiếm bằng `grep`/`awk` hoặc `zeek-cut`.

```bash
# Chạy Zeek đọc trực tiếp file PCAP (tự sinh ra các file .log trong thư mục hiện tại)
zeek -r capture.pcap
```

| File log sinh ra | Nội dung chính | Lệnh phân tích nhanh với `zeek-cut` |
| :--- | :--- | :--- |
| **`conn.log`** | Mọi kết nối TCP/UDP/ICMP (IP, Port, Duration, `orig_bytes`, `resp_bytes`). | `cat conn.log \| zeek-cut id.orig_h id.resp_h id.resp_p orig_bytes resp_bytes \| sort -k4 -nr \| head` |
| **`dns.log`** | Toàn bộ truy vấn DNS, loại bản ghi, câu trả lời và mã lỗi. | `cat dns.log \| zeek-cut query qtype_name rcode_name \| sort \| uniq -c \| sort -nr` |
| **`http.log`** | Method, Host, URI, User-Agent, Status Code, MIME Type. | `cat http.log \| zeek-cut id.orig_h host uri user_agent status_code` |
| **`ssl.log` / `x509.log`** | TLS SNI, phiên bản TLS, thông tin chứng chỉ (Subject/Issuer). | `cat ssl.log \| zeek-cut id.orig_h id.resp_h server_name` |
| **`files.log`** | Danh sách file truyền qua mạng kèm **MIME type** và **MD5/SHA1/SHA256**. | `cat files.log \| zeek-cut mime_type filename sha256` |

---

## 4. Nhận diện 4 kịch bản tấn công phổ biến trong PCAP

### 4.1. C2 Beaconing (Kết nối điều khiển định kỳ)
* **Dấu hiệu:** Một máy nội bộ gửi request ra cùng một IP/Domain bên ngoài theo chu kỳ đều đặn (VD: 30s, 60s, 300s, có thể kèm Jitter 10–20%), kích thước gói tin gần như giống nhau.
* **Cách kiểm tra:** Xem cột `Delta Time` giữa các gói tin trong cùng một luồng hoặc dùng công cụ **RITA** (*Real Intelligence Threat Analytics*) kết hợp Zeek `conn.log` để chấm điểm Beaconing tự động.

### 4.2. DNS Tunneling & Exfiltration (`T1071.004`)
* **Dấu hiệu:**
  * Tên miền con (subdomain) dài bất thường và chứa chuỗi ngẫu nhiên/mã hóa (Hex/Base64), VD: `4a6f686e20446f65.c2-attacker.com`.
  * Tỷ lệ truy vấn bản ghi `TXT`, `NULL`, `CNAME` cao bất thường về cùng một root domain.
  * Số lượng subdomain duy nhất (unique subdomains) của một domain tăng vọt.

### 4.3. Lateral Movement qua SMB / WinRM / RDP (`T1021`)
* **Dấu hiệu:** Máy trạm thường (không phải máy chủ IT/Admin) kết nối cổng `445` (SMB), `5985` (WinRM) hoặc `3389` (RDP) tới hàng loạt máy khác trong nội bộ.
* **Trong SMB2:** Chú ý hành vi ghi file `.exe`/`.dll` vào `ADMIN$` hoặc `C$` rồi gọi RPC tới `svcctl` (dấu hiệu đặc trưng của **PsExec**).

### 4.4. Giải mã lưu lượng HTTPS (Khi có Key)
* Nếu có file **`SSLKEYLOGFILE`** (trích từ trình duyệt/máy nạn nhân trong quá trình phân tích động) hoặc Private Key của server (không dùng PFS):
  * Trong Wireshark: **Edit -> Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename** -> trỏ tới file key để giải mã toàn bộ gói tin HTTPS.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu & Công cụ chuẩn ngành
* **Kho PCAP thực chiến:** [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/) — Nguồn bài tập PCAP chất lượng cao về mã độc, phishing, Cobalt Strike và ransomware.
* **Công cụ phân tích PCAP giao diện:** [Wireshark](https://www.wireshark.org/) & [NetworkMiner](https://www.netresec.com/?page=NetworkMiner) (rất mạnh để tự động trích xuất file, hình ảnh, thông tin host và credentials từ PCAP).
* **Săn Beaconing & C2:** [Active Countermeasures – RITA](https://github.com/activecm/rita) & [Zeek Official Docs](https://docs.zeek.org/).

### 2. Liên kết chéo trong GitBook
* Xem lại kiến thức nền về TCP/IP và các cổng mạng tại: [Network & Packet Basics](../01-fundamentals/network-basics.md)
* Xem cách ghép bằng chứng mạng vào dòng thời gian tổng hợp tại: [Timeline Analysis](timeline-analysis.md)
* Xem cách phân tích file mã độc sau khi trích xuất từ PCAP tại: [Malware Triage Basics](../05-hunting-cti/malware-triage.md)