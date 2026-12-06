---
description: "Tổng hợp các Windows Forensic Artifacts trọng yếu (Execution, File Access, NTFS, USB) và quy trình thu thập/phân tích thực chiến bằng KAPE & Eric Zimmerman Tools."
---

# Windows Disk & Artifact Forensics

Tài liệu tra cứu các **Windows Artifacts** cốt lõi dùng trong điều tra số (DFIR). Mục tiêu là trả lời nhanh các câu hỏi điều tra thực tế: **File nào đã từng chạy?** — **User đã mở thư mục/tệp nào?** — **File đã bị xóa hay tải từ đâu về?** — **Có thiết bị USB nào cắm vào máy không?**

---

## 1. Evidence of Execution (Bằng chứng Thực thi)

Nhóm artifact quan trọng nhất để chứng minh một file thực thi (`.exe`, công cụ tấn công, mã độc) **đã từng chạy** trên hệ thống, ngay cả khi file gốc đã bị xóa.

| Artifact | Đường dẫn / Registry Key | Thông tin trích xuất được | Công cụ phân tích |
| :--- | :--- | :--- | :--- |
| **Prefetch** | `C:\Windows\Prefetch\*.pf` | Tên file, số lần chạy (Run Count), **8 mốc thời gian chạy gần nhất**, danh sách file/DLL được nạp. *(Thường bật mặc định trên Windows Workstation, tắt trên Windows Server).* | `PECmd.exe` |
| **Shimcache** *(AppCompatCache)* | `SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache` | Đường dẫn đầy đủ của file thực thi và mốc thời gian **Last Modified** của file (không phải thời gian chạy). Chỉ ghi xuống đĩa khi máy reboot/shutdown. | `AppCompatCacheParser.exe` |
| **Amcache** | `C:\Windows\AppCompat\Programs\Amcache.hve` | Đường dẫn file, **SHA-1 Hash**, tên nhà phát hành (Publisher), phiên bản, thời gian tạo/sửa file. Rất giá trị để tra cứu VirusTotal. | `AmcacheParser.exe` |
| **BAM / DAM** | `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\<SID>` | Đường dẫn đầy đủ và **thời gian thực thi gần nhất** của ứng dụng theo từng user (Windows 10/11). | `RECmd.exe` / Registry Explorer |
| **UserAssist** | `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist` | Các ứng dụng chạy qua giao diện **GUI (Windows Explorer)**, số lần chạy, thời gian chạy cuối (tên bị mã hóa ROT-13). | `RECmd.exe` / Registry Explorer |
| **SRUM** | `C:\Windows\System32\sru\SRUDB.dat` | Theo dõi mức sử dụng CPU, **lưu lượng mạng (Bytes Sent/Received)** theo từng ứng dụng và user trong 30–60 ngày gần nhất. Rất mạnh để săn **Data Exfiltration**. | `SrumECmd.exe` |

---

## 2. File & Folder Access (Bằng chứng Truy cập File & Thư mục)

Giúp truy vết hành vi do thám (Discovery), thu thập dữ liệu (Collection) và truy cập file share nội bộ (SMB).

| Artifact | Đường dẫn / Registry Key | Thông tin trích xuất được | Công cụ phân tích |
| :--- | :--- | :--- | :--- |
| **LNK Files** *(Shortcuts)* | `C:\Users\<User>\AppData\Roaming\Microsoft\Windows\Recent\*.lnk` | Đường dẫn đích (cả local và network share `\\IP\Share`), kích thước file, mốc thời gian MACB của file đích, Volume Serial Number. | `LECmd.exe` |
| **Jump Lists** | `...\Recent\AutomaticDestinations\` & `CustomDestinations\` | Danh sách file mở gần đây gắn với từng ứng dụng cụ thể (Word, Excel, RDP, Explorer, Notepad). | `JLECmd.exe` |
| **Shellbags** | `NTUSER.DAT` & `UsrClass.dat` (`...\Shell\BagMRU`) | **Bằng chứng user đã mở thư mục nào** qua Windows Explorer (kể cả thư mục trên USB, file nén `.zip`, hoặc thư mục đã bị xóa). | `SBECmd.exe` |
| **RecentDocs & OpenSaveMRU** | `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs` & `ComDlg32\OpenSavePidlMRU` | Các file mới mở hoặc lưu qua hộp thoại Open/Save của Windows. | `RECmd.exe` |

---

## 3. NTFS File System Artifacts (Hệ thống tệp NTFS)

Phân tích ở tầng hệ thống tệp giúp phát hiện **Timestomping** (giả mạo thời gian), file đã bị xóa và nguồn gốc file tải về.

* **`$MFT` (Master File Table):**
  * Lưu metadata của mọi file/thư mục trên phân vùng NTFS.
  * Mỗi file có 2 bộ mốc thời gian: **`$STANDARD_INFORMATION` ($SI)** (dễ bị công cụ tấn công chỉnh sửa — Timestomping) và **`$FILE_NAME` ($FN)** (chỉ Kernel mới sửa được). Nếu thời gian tạo ở `$SI` sớm hơn `$FN` -> **dấu hiệu Timestomping (`T1070.006`)**.
  * Công cụ: `MFTECmd.exe`
* **`$UsnJrnl:$J` (Update Sequence Number Journal):**
  * Nhật ký ghi lại mọi thay đổi file (Create, Rename, Modify, Delete) theo dòng thời gian. Rất hữu ích để thấy chuỗi hành vi giải nén -> chạy -> tự xóa của mã độc.
  * Công cụ: `MFTECmd.exe`
* **Recycle Bin (`C:\$Recycle.Bin\<SID>\`):**
  * Mỗi file bị xóa vào thùng rác sinh ra 2 file: **`$I<random>`** (chứa đường dẫn gốc và thời gian xóa) và **`$R<random>`** (chứa dữ liệu thực của file).
  * Công cụ: `RBCmd.exe`
* **Zone.Identifier (Alternate Data Stream — Mark of the Web):**
  * Khi file được tải từ Internet, trình duyệt gắn thêm luồng dữ liệu ẩn `filename.exe:Zone.Identifier`.
  * `ZoneId=3` (Internet) thường đi kèm `HostUrl` và `ReferrerUrl` — giúp tìm ra chính xác URL tải mã độc.

---

## 4. USB & External Devices (Thiết bị Ngoại vi)

Dùng để điều tra rò rỉ dữ liệu qua USB (Insider Threat) hoặc lây nhiễm mã độc qua thiết bị gắn ngoài:

1. **Danh sách thiết bị từng cắm:** `SYSTEM\CurrentControlSet\Enum\USBSTOR` (lấy Vendor, Product, Serial Number).
2. **Ký tự ổ đĩa (Drive Letter):** `SYSTEM\MountedDevices` (ánh xạ Serial Number -> ổ `E:\`, `F:\`).
3. **Thời điểm cắm lần đầu:** `C:\Windows\inf\setupapi.dev.log` (tìm theo Serial Number để xem mốc thời gian cài driver lần đầu).
4. **User nào đã cắm:** Đối chiếu GUID thiết bị trong `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`.

---

## 5. Quy trình Thu thập & Phân tích thực chiến (KAPE & EZ Tools)

### 5.1. Thu thập nhanh Artifact bằng KAPE (Triage Acquisition)
Thay vì copy toàn bộ ổ đĩa hàng trăm GB, dùng **KAPE** để trích xuất đúng các artifact cần thiết trong vài phút:

```powershell
# Thu thập nhóm artifact chuẩn (KapeTriage) từ ổ C: lưu ra thư mục D:\Case01\Triage
.\kape.exe --tsource C: --tdest D:\Case01\Triage --target KapeTriage --vhdx Case01_HostA
```

### 5.2. Phân tích hàng loạt bằng Eric Zimmerman Tools (CLI)

```powershell
# 1. Parse $MFT ra CSV
.\MFTECmd.exe -f "D:\Case01\C\$MFT" --csv "D:\Case01\Parsed" --csvf mft.csv

# 2. Parse toàn bộ thư mục Prefetch
.\PECmd.exe -d "D:\Case01\C\Windows\Prefetch" --csv "D:\Case01\Parsed" --csvf prefetch.csv

# 3. Parse Amcache.hve
.\AmcacheParser.exe -f "D:\Case01\C\Windows\AppCompat\Programs\Amcache.hve" --csv "D:\Case01\Parsed"

# 4. Parse Shimcache từ SYSTEM hive
.\AppCompatCacheParser.exe -f "D:\Case01\C\Windows\System32\config\SYSTEM" --csv "D:\Case01\Parsed"

# 5. Parse toàn bộ file .lnk
.\LECmd.exe -d "D:\Case01\C\Users" --csv "D:\Case01\Parsed" --csvf lnk.csv

# 6. Parse Shellbags
.\SBECmd.exe -d "D:\Case01\C\Users" --csv "D:\Case01\Parsed"
```

> **Mẹo phân tích:** Mở tất cả các file `.csv` vừa xuất ra bằng **Timeline Explorer** (của Eric Zimmerman) để lọc, nhóm và sắp xếp theo thời gian nhanh hơn rất nhiều so với Excel.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu & Công cụ chuẩn ngành
* **SANS Poster:** [SANS Windows Forensic Analysis Poster](https://www.sans.org/posters/windows-forensic-analysis/) — Bản đồ tra cứu đầy đủ mọi Windows Artifacts theo từng mục đích điều tra.
* **Bộ công cụ phân tích:** [Eric Zimmerman's Tools](https://ericzimmerman.github.io/) (`MFTECmd`, `PECmd`, `AmcacheParser`, `LECmd`, `SBECmd`, `Timeline Explorer`).
* **Công cụ thu thập:** [KAPE (Kroll Artifact Parser and Extractor)](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kape) & [Velociraptor](https://docs.velociraptor.app/).

### 2. Liên kết chéo trong GitBook
* Xem lại cấu trúc Registry và tiến trình chuẩn tại: [Windows Internals & Auth