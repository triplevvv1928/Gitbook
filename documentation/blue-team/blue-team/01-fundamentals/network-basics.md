---
description: Tài liệu nền tảng về mô hình mạng, giao thức TCP/IP, các cổng phổ biến và kỹ năng phân tích gói tin (Wireshark/tcpdump) dành cho Blue Team (SOC, IR, DFIR).
---

# Network & Packet Basics

Tài liệu nền tảng về giao thức mạng và phân tích gói tin dưới góc nhìn Blue Team. Mục tiêu là đọc hiểu lưu lượng mạng bình thường để nhanh chóng phát hiện các dấu hiệu quét cổng (Reconnaissance), di chuyển ngang (Lateral Movement), kết nối C2 (Command & Control) và tuồn dữ liệu (Exfiltration).

---

## 1. Mô hình OSI / TCP-IP & Đóng gói dữ liệu

Hiểu các tầng mạng giúp xác định nhanh loại log và điểm thu thập dữ liệu cần kiểm tra khi điều tra:

| Tầng TCP/IP | Tầng OSI tương ứng | Giao thức tiêu biểu | Thiết bị / Log liên quan (Blue Team) |
| :--- | :--- | :--- | :--- |
| **Application** | Application, Presentation, Session (7, 6, 5) | HTTP/S, DNS, SMB, SSH, RDP, SMTP, Kerberos | Proxy, WAF, DNS Log, Email Gateway, Zeek (`http.log`, `dns.log`) |
| **Transport** | Transport (4) | TCP, UDP | Firewall (State/Port), NetFlow, IDS/IPS (Suricata/Snort) |
| **Internet** | Network (3) | IP (IPv4/IPv6), ICMP | Router, Firewall (IP src/dst), Zeek (`conn.log`) |
| **Network Access** | Data Link, Physical (2, 1) | Ethernet, ARP | Switch (MAC table), phát hiện ARP Spoofing / MITM |

---

## 2. TCP/IP & Các giao thức trọng yếu

### 2.1. TCP 3-Way Handshake & TCP Flags

Quá trình thiết lập kết nối TCP chuẩn gồm 3 bước: `SYN` -> `SYN-ACK` -> `ACK`. Việc hiểu các cờ (Flags) giúp nhận diện nhanh hành vi quét cổng hoặc tấn công DoS:

* **`SYN`:** Yêu cầu thiết lập kết nối mới. Nhiều gói `SYN` liên tiếp tới nhiều cổng khác nhau nhưng không có `ACK` -> dấu hiệu **SYN Scan (`nmap -sS`)** hoặc **SYN Flood**.
* **`ACK`:** Xác nhận đã nhận dữ liệu.
* **`FIN`:** Đóng kết nối bình thường.
* **`RST`:** Ngắt kết nối đột ngột (cổng đóng, bị Firewall chặn, hoặc tiến trình bị kill).
* **`PSH`:** Đẩy dữ liệu ngay lên ứng dụng (thường thấy trong các gói truyền lệnh/payload).
* **`URG`:** Dữ liệu khẩn cấp (ít dùng trong lưu lượng thường; kết hợp `FIN + PSH + URG` là dấu hiệu **Xmas Scan**).

### 2.2. Bảng tra cứu Cổng (Ports) & Rủi ro Blue Team

| Port | Giao thức | Dịch vụ | Dấu hiệu bất thường & Kỹ thuật tấn công liên quan |
| :---: | :---: | :--- | :--- |
| **21** | TCP | FTP | Truyền tài khoản dạng rõ (cleartext), Brute-force, Anonymous login. |
| **22** | TCP | SSH | Brute-force (`T1110`), SSH Tunneling / Port Forwarding (`T1572`). |
| **25 / 587** | TCP | SMTP | Gửi email Phishing, Spam relay từ máy trạm nội bộ bị nhiễm mã độc. |
| **53** | UDP / TCP | DNS | **DNS Tunneling / Exfiltration (`T1071.004`)**: tên miền con (subdomain) rất dài, mã hóa base64/hex, truy vấn `TXT`/`NULL` bất thường, hoặc DGA (Domain Generation Algorithm). |
| **80 / 443** | TCP | HTTP / HTTPS | Web Attack (SQLi, RCE, Web Shell), C2 Beaconing (`T1071.001`), tải payload. Chú ý **User-Agent lạ**, chứng chỉ TLS tự ký (Self-signed). |
| **88** | TCP / UDP | Kerberos | Kerberoasting, AS-REP Roasting, Pass-the-Ticket trong Active Directory. |
| **135 / 139 / 445** | TCP | RPC / NetBIOS / SMB | **Lateral Movement (`T1021.002`)**: PsExec, SMBExec, chia sẻ file nội bộ, mã độc lây lan (Ransomware/Worm). |
| **389 / 636** | TCP / UDP | LDAP / LDAPS | Do thám Active Directory (BloodHound, SharpHound, truy vấn AD hàng loạt). |
| **3389** | TCP / UDP | RDP | Brute-force RDP từ Internet, di chuyển ngang bằng tài khoản đánh cắp (`T1021.001`). |
| **5985 / 5986** | TCP | WinRM | Thực thi lệnh từ xa trên Windows (PowerShell Remoting, Evil-WinRM — `T1021.006`). |

---

## 3. Phân tích gói tin (Packet Analysis Basics)

### 3.1. Wireshark Display Filters hay dùng nhất

```text
# Lọc theo IP nguồn, IP đích hoặc cả hai
ip.addr == 192.168.1.10
ip.src == 10.0.0.5 && ip.dst == 185.x.x.x

# Lọc theo Port hoặc Giao thức
tcp.port == 445
dns || http || smb2

# Tìm các gói khởi tạo kết nối (SYN nhưng không có ACK) - săn Port Scan
tcp.flags.syn == 1 && tcp.flags.ack == 0

# Lọc các request HTTP POST (thường dùng để gửi dữ liệu/C2) hoặc tìm chuỗi trong gói tin
http.request.method == "POST"
http contains "powershell"
tcp contains "cmd.exe"

# Lọc truy vấn DNS theo tên miền cụ thể
dns.qry.name contains "suspicious-domain.com"

# Lọc TLS SNI (xem tên miền đích ngay cả khi lưu lượng HTTPS bị mã hóa)
tls.handshake.extensions_server_name contains "example.com"
```

### 3.2. Lệnh `tcpdump` cơ bản (Bắt gói tin trên Linux)

```bash
# Bắt gói tin trên card eth0, không phân giải tên miền (-n), lưu ra file .pcap (-w)
sudo tcpdump -i eth0 -nn -w capture.pcap

# Bắt lưu lượng liên quan đến 1 IP và cổng cụ thể
sudo tcpdump -i eth0 -nn host 192.168.1.50 and port 443

# Đọc nhanh file .pcap đã lưu
tcpdump -nn -r capture.pcap
```

### 3.3. 4 dấu hiệu bất thường cần săn khi đọc PCAP / Network Log

1. **C2 Beaconing:** Máy nội bộ kết nối ra cùng một IP/Domain bên ngoài theo chu kỳ đều đặn (ví dụ: cứ mỗi 60 giây gửi 1 gói nhỏ), thường kèm Jitter (sai số ngẫu nhiên nhỏ).
2. **Data Exfiltration:** Lưu lượng chiều đi (`bytes_out`) lớn đột biến bất thường so với chiều về (`bytes_in`), đặc biệt ngoài giờ hành chính hoặc đẩy ra các dịch vụ lưu trữ đám mây lạ.
3. **Bất thường Giao thức / Cổng:** Chạy giao thức không đúng cổng chuẩn (ví dụ: lưu lượng SSH hoặc HTTP chạy trên cổng `4444`, `8443`, hoặc DNS chạy trên TCP với kích thước gói lớn).
4. **TLS / Certificate Anomalies:** Chứng chỉ SSL/TLS mới tạo gần đây, tự ký (Self-signed), trường Subject/Issuer vô nghĩa, hoặc khớp mã định danh vân tay TLS (**JA3 / JA4**) của các công cụ tấn công (Cobalt Strike, Sliver, Metasploit).

---

## 4. Network Telemetry trong SOC (Ngoài PCAP)

Trong môi trường doanh nghiệp, việc lưu toàn bộ Full PCAP tốn rất nhiều dung lượng. SOC thường kết hợp 3 nguồn dữ liệu nhẹ hơn:

* **NetFlow / IPFIX:** Chỉ lưu metadata của kết nối (IP nguồn/đích, Port nguồn/đích, Giao thức, Tổng số byte, Thời gian). Rất hiệu quả để săn Beaconing và Exfiltration ở quy mô lớn.
* **Zeek (trước đây là Bro):** Phân tích lưu lượng mạng thành các file log có cấu trúc dễ truy vấn trên SIEM như `conn.log`, `dns.log`, `http.log`, `ssl.log`, `smb_files.log`.
* **Suricata / Snort (NIDS):** Quét lưu lượng mạng theo bộ rule chữ ký (Signature-based) để phát hiện nhanh exploit, mã độc và C2 đã biết.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu chính thống & Chuẩn ngành
* **Wireshark Documentation:** [Wireshark Display Filter Reference](https://www.wireshark.org/docs/dfref/) — Tài liệu tra cứu đầy đủ toàn bộ bộ lọc giao thức của Wireshark.
* **Network Traffic Analysis (Thực hành):** [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/) — Kho bài tập PCAP thực tế về phân tích mã độc, phishing và C2.
* **MITRE ATT&CK (Command & Control):** [MITRE ATT&CK – Command and Control (TA0011)](https://attack.mitre.org/tactics/TA0011/) — Tổng hợp các kỹ thuật giao tiếp C2 qua HTTP, DNS, Encrypted Channel và Proxy.
* **Zeek & Suricata:** [Zeek Official Documentation](https://docs.zeek.org/) — Tài liệu chuẩn về cấu trúc các file log mạng (`conn.log`, `dns.log`, `http.log`).

### 2. Liên kết chéo trong GitBook
* Xem chi tiết nguồn log mạng và cách thu thập tại: [Log Sources & Event IDs](../02-soc-detection/log-sources.md)
* Xem quy trình phân tích PCAP và điều tra lưu lượng chuyên sâu tại: [Network Forensics (PCAP)](../04-dfir/network-forensics.md)