---
description: "Tổng quan hạ tầng Command & Control (C2), Pivoting/Tunneling và kỹ thuật Né tránh Phòng thủ (Defense Evasion - MITRE ATT&CK TA0011, TA0005): kiến trúc C2 ẩn danh, nguyên tắc OPSEC và bản đồ tài liệu mục 05."
---

# 05. C2 & Defense Evasion

Trong môi trường doanh nghiệp trang bị EDR, Next-Gen AV và giám sát mạng 24/7, việc thực thi payload thô sẽ bị chặn ngay lập tức. Giai đoạn **Command & Control (`TA0011`)** và **Defense Evasion (`TA0005`)** tập trung vào việc duy trì kênh điều khiển bí mật, mở đường hầm xuyên qua các phân đoạn mạng cô lập (**Pivoting**) và vô hiệu hóa hoặc né tránh các lớp giám sát trên Endpoint.

---

## 1. Bản đồ Tài liệu mục 05 (Navigation)

| # | Chuyên đề | Trọng tâm kỹ thuật | MITRE ATT&CK |
| :---: | :--- | :--- | :--- |
| **1** | [C2 Frameworks & Pivoting](c2-frameworks-tunneling.md) | Vận hành C2 (Sliver, Havoc, Mythic), thiết lập Redirector/HTTPS và kỹ thuật Pivoting/Tunneling (`Ligolo-ng`, `Chisel`, SSH). | `T1071.001`, `T1090`, `T1572` |
| **2** | [AV / EDR & AMSI Evasion](av-edr-evasion.md) | AMSI & ETW Patching, mã hóa Shellcode & Process Injection, Direct/Indirect Syscalls, `ntdll.dll` Unhooking và LOLBAS. | `T1562.001`, `T1055`, `T1106`, `T1218` |

---

## 2. Kiến trúc Hạ tầng C2 Chuẩn Tác chiến

Không bao giờ để implant/beacon trên máy nạn nhân kết nối trực tiếp về IP thật của máy chủ **Team Server**. Toàn bộ lưu lượng phải đi qua lớp trung gian (**Redirector / CDN**) để bảo vệ hạ tầng lõi và dễ dàng thay thế nếu bị chặn:

```text
[ Red Team Operator ]
         │ (SSH / WireGuard quản trị nội bộ)
         ▼
[ C2 Team Server (Sliver / Havoc / Mythic) ]  <-- Cô lập Firewall, chỉ nhận IP từ Redirector
         ▲
         │ (mTLS / HTTPS nội bộ)
[ HTTP/HTTPS Redirector (Nginx / Caddy / CDN) ] <-- Lọc User-Agent, URI, Header; chuyển hướng traffic lạ về Web sạch
         ▲
         │ (HTTPS Port 443 + Jitter)
[ Compromised Edge Host (Pivot Point) ]
         │
         ├──> [ Internal Subnet 10.10.20.0/24 ] (Truy cập qua Ligolo-ng / Chisel)
         └──> [ Domain Controller / Database ]
```

---

## 3. Nguyên tắc OPSEC cho C2 & Evasion

1. **Tách biệt hạ tầng theo chức năng (Infrastructure Segregation):** Tách riêng máy chủ gửi Phishing, máy chủ lưu trữ Payload (Staging) và máy chủ C2 điều khiển tương tác (Interactive C2). Nếu một tên miền bị đốt (Burned), các kênh còn lại vẫn an toàn.
2. **Thiết lập Sleep & Jitter hợp lý:** Tránh để beacon gọi về C2 theo chu kỳ cố định (ví dụ đúng mỗi `5 giây`), vì thuật toán phân tích lưu lượng mạng (như RITA / Zeek) sẽ dễ dàng phát hiện biểu đồ hình sin. Luôn cấu hình thời gian nghỉ kết hợp độ lệch ngẫu nhiên (ví dụ `Sleep 60s` + `Jitter 35%`).
3. **Ưu tiên thực thi trên bộ nhớ (In-Memory Execution):** Hạn chế tối đa việc ghi tệp `.exe` hay `.dll` xuống ổ đĩa nạn nhân; sử dụng các cơ chế nạp C#/.NET hoặc BOF (Beacon Object Files) trực tiếp trong tiến trình hiện tại.

---

## Liên kết đối chiếu Blue Team
* Xem cách săn tìm lưu lượng C2 Beaconing qua DNS/HTTP/TLS tại: [Network Forensics (PCAP)](../../blue-team/04-dfir/network-forensics.md)
* Xem kỹ thuật phát hiện Process Injection trong bộ nhớ RAM tại: [Memory Forensics](../../blue-team/04-dfir/memory-forensics.md)