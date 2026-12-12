---
description: "Tổng quan tấn công môi trường doanh nghiệp Active Directory và Di chuyển ngang (MITRE ATT&CK TA0007, TA0008, TA0006): chuỗi tấn công AD Kill Chain, nguyên tắc OPSEC và bản đồ tài liệu mục 04."
---

# 04. Active Directory & Lateral Movement

Trong hạ tầng doanh nghiệp, **Active Directory (AD)** là trung tâm quản lý danh tính và phân quyền. Mục tiêu của Red Team ở giai đoạn này là từ một tài khoản **Domain User** ban đầu, lập bản đồ các mối quan hệ tin cậy/phân quyền, di chuyển ngang (**Lateral Movement — `TA0008`**) qua các máy trạm/máy chủ trọng yếu và chiếm quyền kiểm soát toàn bộ miền (**Domain Admin / Tier 0**).

---

## 1. Bản đồ Tài liệu mục 04 (Navigation)

| # | Chuyên đề | Trọng tâm kỹ thuật | MITRE ATT&CK |
| :---: | :--- | :--- | :--- |
| **1** | [Active Directory Enumeration](ad-enumeration.md) | Liệt kê đối tượng AD qua LDAP/ADSI, PowerView, BloodHound/SharpHound, NetExec và rà soát lỗ hổng AD CS. | `T1087.002`, `T1069.002`, `T1482` |
| **2** | [Lateral Movement Techniques](lateral-movement-techniques.md) | Pass-the-Hash (PtH), Pass-the-Ticket (PtT), thực thi từ xa (PsExec, WMI, WinRM, DCOM), RDP Restricted Admin và NTLM Relay. | `T1550.002`, `T1550.003`, `T1021`, `T1557.001` |
| **3** | [AD Persistence & Domination](ad-persistence-domination.md) | DCSync (`krbtgt`), Golden/Silver Ticket, Kerberos Delegation (Unconstrained/Constrained/RBCD), AD CS và AdminSDHolder. | `T1003.006`, `T1558`, `T1649`, `T1098` |

---

## 2. Chuỗi Tấn công Active Directory (AD Attack Kill Chain)

```text
[1. Domain User Foothold]
          │
          ▼
[2. AD & ACL Enumeration] ──> BloodHound / PowerView / AD CS (Tìm đường dẫn leo thang ngắn nhất)
          │
          ▼
[3. Lateral Movement]     ──> Pass-the-Hash / Pass-the-Ticket / WinRM / WMI / NTLM Relay
          │
          ▼
[4. Domain Domination]    ──> DCSync (krbtgt) / Kerberos Delegation / ESC1-ESC8
          │
          ▼
[5. AD Persistence]       ──> Golden Ticket / Silver Ticket / AdminSDHolder ACL
```

---

## 3. Nguyên tắc OPSEC trong Môi trường Active Directory

1. **Tránh các lệnh liệt kê cũ gây ồn (Noisy Legacy Commands):** Các lệnh như `net group "Domain Admins" /domain` hoặc `net user /domain` thường bị cảm biến EDR và Microsoft Defender for Identity (MDI) gắn cờ ngay lập tức. Ưu tiên dùng truy vấn LDAP chọn lọc hoặc `[adsisearcher]`.
2. **Kiểm soát phương thức thu thập BloodHound:** Thay vì chạy chế độ `--CollectionMethod All` quét toàn bộ mạng (tạo hàng nghìn kết nối SMB/RPC tới mọi máy trạm), ưu tiên dùng `DCOnly` trước để phân tích cấu trúc nhóm và quyền ACL trên Domain Controller.
3. **Nhận thức rõ NTLM vs. Kerberos:** Nhiều tổ chức giám sát chặt lưu lượng xác thực NTLM bất thường hoặc khóa NTLM trên các tài khoản đặc quyền (`Protected Users`). Khi có Ticket Kerberos hợp lệ, ưu tiên dùng **Pass-the-Ticket** thay vì Pass-the-Hash.