---
description: "Tài liệu thực chiến về Điều tra Bộ nhớ (Memory Forensics): thu thập RAM (Acquisition), quy trình phân tích 6 bước, cheatsheet Volatility 3 cho Windows/Linux và kỹ thuật săn Process Injection."
---

# Memory Forensics

**Memory Forensics (Điều tra bộ nhớ RAM)** là kỹ thuật thu thập và phân tích dữ liệu dễ bay hơi (Volatile Data) nằm trong RAM. Đây là phương pháp hiệu quả nhất để phát hiện **Fileless Malware**, **Process Injection**, kết nối mạng C2 đang mở, khóa giải mã (Decryption Keys) và các tiến trình ẩn (Rootkit) mà điều tra ổ đĩa truyền thống có thể bỏ sót.

---

## 1. Memory Acquisition (Thu thập RAM)

Luôn ưu tiên thu thập RAM **trước khi tắt máy hoặc khởi động lại** (theo *Order of Volatility*) và lưu file dump ra ổ cứng gắn ngoài hoặc network share để tránh ghi đè dữ liệu trên máy nạn nhân.

| Môi trường | Công cụ phổ biến | Định dạng đầu ra | Lưu ý thực chiến |
| :--- | :--- | :--- | :--- |
| **Windows (Live)** | **WinPmem**, **DumpIt (Comae)**, **FTK Imager**, **Magnet RAM Capture** | `.raw`, `.mem`, `.dmp` | Chạy với quyền Administrator. Tránh dùng quá nhiều công cụ nặng trên máy nạn nhân trước khi dump. |
| **Linux (Live)** | **LiME** *(Linux Memory Extractor)*, **AVML** *(Microsoft)* | `.lime`, `.raw` | **AVML** rất tiện lợi vì là binary biên dịch sẵn, không cần biên dịch kernel module như LiME. |
| **Máy ảo (VM)** | **VMware** (`.vmem` + `.vmsn`), **VirtualBox**, **Hyper-V** | `.vmem`, `.elf` | Chỉ cần thực hiện **Suspend / Snapshot** máy ảo và copy trực tiếp file `.vmem` từ máy chủ Host (không gây xáo trộn bên trong VM). |

---

## 2. Quy trình phân tích bộ nhớ 6 bước (SANS Methodology)

Khi nhận một file RAM dump, hãy đi theo đúng 6 bước để không bỏ sót bằng chứng:

1. **Identify Rogue Processes:** Liệt kê toàn bộ tiến trình đang chạy, kiểm tra cây cha-con (`Parent -> Child`), đường dẫn thực thi và tiến trình ẩn (unlinked).
2. **Analyze Process Objects (DLLs & Handles):** Kiểm tra các DLL bất thường nạp vào tiến trình, Mutex, File Handle và Command-line.
3. **Review Network Artifacts:** Xem các kết nối mạng đang thiết lập (`ESTABLISHED`), cổng đang lắng nghe (`LISTENING`) và ánh xạ ngược lại về PID.
4. **Look for Evidence of Code Injection:** Tìm vùng nhớ có quyền **`PAGE_EXECUTE_READWRITE` (RWX)**, mã shellcode hoặc **Process Hollowing**.
5. **Check for Signs of a Rootkit:** Kiểm tra driver lạ, kernel module ẩn, hoặc các hàm hệ thống bị móc nối (hooking).
6. **Dump Suspicious Processes & Drivers:** Trích xuất binary/payload nghi vấn từ RAM ra đĩa để băm hash (SHA256), quét YARA hoặc phân tích sâu hơn.

---

## 3. Volatility 3 Cheatsheet (Thực chiến)

**Volatility 3** là công cụ mã nguồn mở chuẩn ngành cho Memory Forensics. Khác với Volatility 2, bản 3 tự động nhận diện phiên bản OS (Windows) thông qua Symbol Tables mà không cần chỉ định `--profile`.

Cú pháp chung: `python3 vol.py -f <memory_dump_file> <plugin> [options]`

### 3.1. Windows Memory Analysis

| Mục đích | Plugin Volatility 3 | Ghi chú & Cách đọc kết quả |
| :--- | :--- | :--- |
| **Thông tin hệ thống** | `windows.info` | Xem phiên bản OS, kiến trúc (x64/x86), thời gian hệ thống lúc dump RAM. |
| **Danh sách tiến trình** | `windows.pslist` | Liệt kê tiến trình theo danh sách liên kết chuẩn (EPROCESS). |
| **Cây tiến trình** | `windows.pstree` | **Dùng đầu tiên.** Dễ nhìn thấy quan hệ cha-con bất thường (VD: `winword.exe` -> `powershell.exe`). |
| **Săn tiến trình ẩn** | `windows.psscan` | Quét toàn bộ RAM tìm cấu trúc EPROCESS. Nếu tiến trình có trong `psscan` nhưng **không có trong `pslist`** -> dấu hiệu tiến trình đã thoát hoặc bị ẩn (DKOM Rootkit). |
| **Lệnh thực thi** | `windows.cmdline` | Xem đầy đủ tham số dòng lệnh của từng tiến trình (săn PowerShell `-enc`, LOLBins). |
| **Kết nối mạng** | `windows.netscan` / `windows.netstat` | Liệt kê kết nối TCP/UDP, IP đích, Port đích và **PID sở hữu**. |
| **Săn Code Injection** | `windows.malfind` | **Rất quan trọng.** Tìm các vùng nhớ có quyền `PAGE_EXECUTE_READWRITE` và không gắn với file trên đĩa. Chú ý header **`MZ` (`4d 5a`)** hoặc mã shellcode ở đầu vùng nhớ. |
| **DLL & Handles** | `windows.dlllist` / `windows.handles` | Kiểm tra DLL nạp từ thư mục lạ (`Temp`, `AppData`) hoặc Mutex đặc trưng của mã độc (thêm `--pid <PID>`). |
| **Trích xuất file/process** | `windows.dumpfiles` / `windows.pslist --dump` | Dump tiến trình hoặc file đang mở trong RAM ra ổ đĩa để quét YARA / gửi VirusTotal. |
| **Registry & Hash** | `windows.registry.hivelist` / `windows.hashdump` | Xem danh sách Registry Hive trong RAM hoặc trích xuất NTLM hash (từ SAM/SYSTEM). |
| **Quét YARA trên RAM** | `yarascan.YaraScan` | Quét trực tiếp rule YARA lên toàn bộ file memory dump. |

### 3.2. Các lệnh Volatility 3 hay dùng nhất (Copy-Paste)

```bash
# 1. Xem thông tin máy và cây tiến trình
python3 vol.py -f memory.raw windows.info
python3 vol.py -f memory.raw windows.pstree

# 2. Xem CommandLine và kết nối mạng
python3 vol.py -f memory.raw windows.cmdline
python3 vol.py -f memory.raw windows.netscan

# 3. Săn Process Injection và tự động dump vùng nhớ nghi vấn ra thư mục ./dumped/
mkdir -p dumped
python3 vol.py -f memory.raw -o ./dumped windows.malfind --dump

# 4. Dump tiến trình cụ thể (VD: PID 4120) và kiểm tra DLL của nó
python3 vol.py -f memory.raw -o ./dumped windows.pslist --pid 4120 --dump
python3 vol.py -f memory.raw windows.dlllist --pid 4120

# 5. Quét toàn bộ RAM bằng file YARA rule
python3 vol.py -f memory.raw yarascan.YaraScan --yara-file malware_rules.yar
```

### 3.3. Linux Memory Analysis (Volatility 3)
*(Lưu ý: Phân tích Linux trong Volatility 3 yêu cầu đúng file **ISF Symbol Table** khớp với phiên bản Kernel của máy nạn nhân).*

* `linux.pslist` / `linux.pstree`: Liệt kê tiến trình và cây tiến trình.
* `linux.bash`: Trích xuất lịch sử lệnh bash còn lưu trong RAM (kể cả khi user đã xóa `~/.bash_history`).
* `linux.sockstat`: Liệt kê kết nối mạng và socket đang mở.
* `linux.lsmod` / `linux.check_modules`: Liệt kê và săn Kernel Module ẩn (LKM Rootkit).
* `linux.elfs`: Tìm các file thực thi ELF đang nằm trong bộ nhớ (hỗ trợ săn mã độc fileless `memfd_create`).

---

## 4. Nhận diện các kỹ thuật tấn công đặc trưng trong RAM

1. **Process Hollowing (`T1055.012`):**
   * Tiến trình hợp pháp (như `svchost.exe`, `explorer.exe`) được tạo ở trạng thái treo, sau đó phần mã gốc bị rút rỗng và thay bằng mã độc.
   * *Dấu hiệu:* Đường dẫn trên đĩa là tiến trình chuẩn nhưng `windows.malfind` báo vùng nhớ thực thi không khớp file gốc, hoặc tạo kết nối mạng bất thường.
2. **Reflective DLL Injection:**
   * Nạp DLL trực tiếp từ bộ nhớ mà không gọi `LoadLibrary` của Windows.
   * *Dấu hiệu:* Không hiện trong `windows.dlllist`, nhưng hiện trong `windows.malfind` với 2 byte đầu là `MZ` (`4d 5a`).
3. **Process Masquerading (`T1036`):**
   * Giả mạo tên tiến trình hệ thống (VD: `svch0st.exe`, `lsass.exe` chạy từ `C:\Users\Public\` hoặc có Parent Process không phải `wininit.exe`).

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu & Công cụ chuẩn ngành
* **Volatility 3 Official:** [GitHub – volatilityfoundation/volatility3](https://github.com/volatilityfoundation/volatility3) & [Volatility 3 Documentation](https://volatility3.readthedocs.io/).
* **Công cụ thu thập RAM:** [WinPmem](https://github.com/Velocidex/WinPmem) (Windows) & [Microsoft AVML](https://github.com/microsoft/avml) (Linux).
* **SANS Poster:** [SANS Hunt Evil & Memory Forensics Posters](https://www.sans.org/posters/).
* **Kho thực hành (Labs):** Các bài tập Memory Forensics trên **Hack The Box (Sherlocks)**, **CyberDefenders** và **Blue Team Labs Online (BTLO)**.

### 2. Liên kết chéo trong GitBook
* Xem lại baseline tiến trình hệ thống chuẩn để đối chiếu tại: [Windows Internals & Auth](../01-fundamentals/windows-internals.md)
* Xem cách viết rule YARA để quét trên RAM tại: [Detection Rules (Sigma / YARA)](../02-soc-detection/detection-rules.md)
* Xem cách phân tích mẫu mã độc sau khi dump từ RAM tại: [Malware Triage Basics](../05-hunting-cti/malware-triage.md)