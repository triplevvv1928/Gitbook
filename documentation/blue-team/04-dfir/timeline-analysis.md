---
description: "Hướng dẫn thực chiến về Phân tích Dòng thời gian (Timeline Analysis) trong DFIR: phân biệt Mini-Timeline và Super Timeline, cheatsheet Plaso (log2timeline/psort), Timesketch và phát hiện Timestomping."
---

# Timeline Analysis

**Timeline Analysis (Phân tích Dòng thời gian)** là kỹ thuật hợp nhất mọi mốc thời gian từ nhiều nguồn bằng chứng khác nhau (Filesystem, Registry, Event Logs, Prefetch, Browser History, Network Logs) vào một trục thời gian duy nhất (thường chuẩn hóa về **UTC**). Đây là bước kết nối mọi mảnh ghép rời rạc thành một câu chuyện hoàn chỉnh về những gì kẻ tấn công đã làm theo đúng trình tự thời gian.

---

## 1. Phân loại Timeline trong DFIR

Tùy vào độ phức tạp và thời gian cho phép của sự cố, điều tra viên chọn một trong 3 mức độ sau:

| Loại Timeline | Phạm vi dữ liệu | Ưu điểm & Khi nào nên dùng | Công cụ phổ biến |
| :--- | :--- | :--- | :--- |
| **Mini-Timeline (Targeted)** | Chỉ gom các artifact trọng yếu (Event Logs, Prefetch, Amcache, LNK, `$MFT`). | **Nhanh, ít nhiễu.** Dùng trong đa số các ca IR thực tế khi cần kết luận nhanh trong vài giờ. | Eric Zimmerman Tools + **Timeline Explorer** |
| **Filesystem Timeline** | Chỉ dựa trên mốc thời gian MACB của hệ thống tệp (`$MFT`, `ext4` inode). | Nhanh chóng thấy chuỗi tạo/sửa/xóa file quanh thời điểm nghi vấn. | `MFTECmd`, `fls` + `mactime` (Sleuth Kit) |
| **Super Timeline** | Hợp nhất **toàn bộ** artifact trên máy (Disk, Registry, Logs, Browser, Shellbags, Linux logs...). | **Toàn diện nhất**, không bỏ sót chi tiết nhỏ. Dùng cho các ca APT phức tạp hoặc điều tra chuyên sâu. | **Plaso** (`log2timeline` + `psort`), **Timesketch** |

---

## 2. Quy trình dựng Super Timeline bằng Plaso

**Plaso** (công cụ cốt lõi của SANS SIFT Workstation) hoạt động theo quy trình 2 bước: trích xuất toàn bộ sự kiện vào file trung gian `.plaso`, sau đó lọc và xuất ra định dạng dễ đọc (CSV/JSONL) hoặc đẩy lên Timesketch.

```text
[Disk Image / KAPE Triage / UAC] 
        │
        ▼  (log2timeline.py)
[timeline.plaso]  (File lưu trữ toàn bộ sự kiện thô)
        │
        ▼  (psort.py — lọc khoảng thời gian, chuẩn hóa UTC)
[timeline.csv / Timesketch]  (Phân tích & Pivot)
```

### 2.1. Các lệnh Plaso thực chiến (Copy-Paste)

```bash
# Bước 1: Chạy log2timeline trên ảnh đĩa (.E01/.raw) hoặc thư mục KAPE Triage
log2timeline.py --storage-file case01.plaso /mnt/evidence/kape_triage/

# (Tùy chọn) Chỉ chạy một số parser cụ thể để tăng tốc độ (VD: Windows Event Logs + Prefetch + Registry)
log2timeline.py --parsers "winevtx,prefetch,winreg,lnk" --storage-file case01_fast.plaso /mnt/evidence/kape_triage/

# Bước 2: Dùng psort lọc đúng khung thời gian sự cố (Slice) và xuất ra CSV chuẩn Timeline Explorer
psort.py -o l2tcsv -w case01_filtered.csv case01.plaso "date > '2026-11-20 00:00:00' AND date < '2026-11-25 23:59:59'"

# Kiểm tra thông tin tổng quan file .plaso (số lượng sự kiện theo từng parser)
pinfo.py case01.plaso
```

### 2.2. Dựng Filesystem Timeline nhanh bằng The Sleuth Kit (Linux / Disk Image)

```bash
# Tạo bodyfile từ phân vùng ảnh đĩa (offset tính bằng sector)
fls -r -m "/" -o 2048 disk_image.raw > bodyfile.txt

# Chuyển bodyfile thành CSV timeline chuẩn hóa theo UTC
mactime -b bodyfile.txt -d -z UTC > fs_timeline.csv
```

---

## 3. Kỹ thuật Phân tích & Pivot (Không bị "ngộp" dữ liệu)

Một file Super Timeline có thể chứa hàng triệu dòng. Đừng đọc từ đầu đến cuối — hãy áp dụng phương pháp **Pivot-based Analysis**:

1. **Chuẩn hóa múi giờ (Time Normalization):**
   * Luôn quy đổi toàn bộ dữ liệu về **UTC** trước khi ghép nối nhiều máy chủ hoặc ghép Endpoint với Firewall/SIEM.
   * Ghi nhận độ lệch đồng hồ (**Clock Skew**) nếu máy nạn nhân bị sai giờ hệ thống.
2. **Xác định Điểm neo (Pivot Point):**
   * Bắt đầu từ **1 mốc thời gian chắc chắn** đã biết từ bước Triage (VD: thời điểm EDR báo mã độc, thời điểm user mở file phishing, hoặc thời điểm file ransom note được tạo).
3. **Mở rộng cửa sổ thời gian (Windowing):**
   * Quan sát **±5 phút** xung quanh Pivot Point để thấy hành vi tức thì (tải file -> giải nén -> chạy -> kết nối C2 -> tạo Persistence).
   * Sau đó mở rộng dần ra **±1 giờ** hoặc **±24 giờ** để tìm Initial Access và Lateral Movement.
4. **Phân nhóm màu sắc (Color Coding):**
   * Trong **Timeline Explorer** hoặc **Timesketch**, tô màu phân biệt các nhóm sự kiện để mắt dễ nhận diện chuỗi tấn công:
     * **Đỏ:** Thực thi tiến trình (Prefetch, Sysmon 1, Event 4688, Amcache).
     * **Cam:** Persistence & Đăng nhập (Event 4624/4625, 7045, 4698, Registry Run).
     * **Xanh dương:** Hoạt động mạng & Trình duyệt (Browser History, Downloads, Zone.Identifier).
     * **Vàng:** Truy cập/Xóa file (LNK, Shellbags, `$UsnJrnl`, Recycle Bin).  ---  ## 4. Phát hiện Anti-Forensics & Timestomping trên Timeline  Kẻ tấn công thường chỉnh sửa mốc thời gian file (**Timestomping — `T1070.006`**) để giấu mã độc lẫn vào các file hệ thống cũ. Khi phân tích Timeline, hãy chú ý 4 dấu hiệu sau:  * **Lệch `$SI` và `$FN` trong `$MFT`:** Thời gian tạo (`Created`) của `$STANDARD_INFORMATION` sớm hơn `$FILE_NAME`, hoặc có phần nano giây toàn số `0` (`.0000000`).
* **Lệch thứ tự `MFT Entry Number`:** Một file nằm giữa các file mới tạo năm 2026 (có số Entry liên tiếp nhau) nhưng lại mang ngày tạo năm 2019.
* **Lệch giữa `$UsnJrnl` và `$MFT`:** `$UsnJrnl` ghi nhận file mới được tạo hôm nay, nhưng `$MFT` lại hiển thị năm cũ.
* **Khoảng trống log (Log Gaps):** Đột ngột mất toàn bộ sự kiện trong một khoảng thời gian kèm theo Event ID **`1102`** (Windows Security) hoặc **`104`** (System) — dấu hiệu xóa log.

---

## 5. Công cụ trực quan hóa & Cộng tác (Timesketch)

Khi làm việc theo nhóm trên các ca IR lớn (nhiều máy bị nhiễm cùng lúc), **Timesketch** (mã nguồn mở của Google) là lựa chọn tối ưu:

* Hỗ trợ nhập trực tiếp file `.plaso`, `.csv` hoặc `.jsonl` từ nhiều máy vào chung một không gian điều tra (Sketch).
* Cho phép nhiều analyst cùng tìm kiếm, gắn nhãn (**Tags**), đánh dấu sao (**Star**) các sự kiện quan trọng và viết ghi chú trực tiếp lên dòng thời gian.
* Tích hợp sẵn các bộ phân tích tự động (**Analyzers**) để gắn cờ hành vi đăng nhập lạ, tên miền nghi vấn hoặc chuỗi lệnh độc hại.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Tài liệu & Công cụ chuẩn ngành
* **Plaso (log2timeline):** [Plaso Official Documentation](https://plaso.readthedocs.io/) — Tài liệu chuẩn về các parser và cách lọc `psort`.
* **Timesketch:** [Timesketch Official Documentation](https://timesketch.org/) — Nền tảng phân tích timeline cộng tác mã nguồn mở.
* **Timeline Explorer:** [Eric Zimmerman's Tools](https://ericzimmerman.github.io/) — Công cụ xem và lọc CSV timeline tốt nhất trên Windows.
* **SANS DFIR:** [SANS FOR500 / FOR508 Posters](https://www.sans.org/posters/) — Hướng dẫn phân tích timeline và phát hiện Timestomping.

### 2. Liên kết chéo trong GitBook
* Xem chi tiết các Windows Artifacts dùng để dựng Timeline tại: [Windows Disk & Artifact Forensics](windows-artifacts.md)
* Xem cách thu thập artifact Linux cho Plaso tại: [Linux Forensics](linux-forensics.md)
* Xem cách đưa Timeline vào báo cáo sự cố tại: [IR Lifecycle](../03-incident-response/ir-lifecycle.md)