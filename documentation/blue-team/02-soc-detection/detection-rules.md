---
description: Hướng dẫn viết và tối ưu luật phát hiện (Detection Rules) chuẩn ngành cho Blue Team: Sigma (Log/SIEM), YARA (File/Memory) và Suricata (Network), kèm quy trình Tuning giảm False Positive.
---

# Detection Rules (Sigma / YARA)

Tài liệu hướng dẫn xây dựng, kiểm thử và tinh chỉnh (Tuning) các luật phát hiện theo tư duy **Detection-as-Code**. Mục tiêu là viết rule bám sát **hành vi (TTPs)** thay vì chỉ dựa vào Hash/IP tĩnh, giúp tăng độ phủ phòng thủ và giảm cảnh báo giả (False Positives).

---

## 1. Tổng quan 3 loại Detection Rule cốt lõi

| Chuẩn Rule | Phạm vi phát hiện | Định dạng | Công cụ / Hệ thống sử dụng |
| :--- | :--- | :--- | :--- |
| **Sigma** | **Log / Telemetry** (Endpoint, Auth, Cloud, Proxy) | YAML (`.yml`) | Chuyển đổi sang Splunk SPL, Elastic KQL/EQL, QRadar AQL, Sentinel KQL... |
| **YARA** | **File & Memory** (Mã độc, Web Shell, Payload, RAM dump) | Text (`.yar`) | EDR, Sandboxes, Velociraptor, Volatility, quét trực tiếp trên Endpoint. |
| **Suricata / Snort** | **Network Traffic** (Gói tin, HTTP/DNS/TLS, C2, Exploit) | Text (`.rules`) | NIDS/NIPS (Suricata, Snort, Zeek tích hợp). |

---

## 2. Sigma Rules (Phát hiện trên Log / SIEM)

**Sigma** là định dạng mở, độc lập với nền tảng SIEM (SIEM-agnostic). Bạn viết 1 rule Sigma duy nhất, sau đó dùng công cụ chuyển đổi sang truy vấn của Splunk, Elastic hay QRadar.

### 2.1. Cấu trúc chuẩn của một Sigma Rule

```yaml
title: Suspicious PowerShell Encoded Command Execution
id: 9b2a1c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d
status: test
description: Phát hiện tiến trình PowerShell thực thi với tham số mã hóa Base64 hoặc tải payload từ Internet.
author: Blue Team
date: 2026-01-15
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    category: process_creation
    product: windows
detection:
    selection_img:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
    selection_cli:
        CommandLine|contains:
            - ' -enc '
            - ' -encodedcommand '
            - 'FromBase64String'
            - 'DownloadString'
            - 'IEX'
    filter_legit:
        ParentImage|endswith: '\ccmexec.exe'
    condition: selection_img and selection_cli and not filter_legit
falsepositives:
    - Script quản trị nội bộ (SCCM, phần mềm backup) chạy PowerShell mã hóa.
level: high
```

### 2.2. Các Modifiers (Bộ lọc mở rộng) hay dùng trong Sigma

| Modifier | Ý nghĩa | Ví dụ |
| :--- | :--- | :--- |
| `\|contains` | Chứa chuỗi con bất kỳ vị trí nào | `CommandLine\|contains: 'mimikatz'` |
| `\|startswith` / `\|endswith` | Bắt đầu hoặc kết thúc bằng chuỗi | `Image\|endswith: '\cmd.exe'` |
| `\|all` | Phải khớp **tất cả** các giá trị trong danh sách (mặc định là `OR`) | `CommandLine\|contains\|all: ['net', 'user', '/add']` |
| `\|re` | Khớp biểu thức chính quy (Regex) | `CommandLine\|re: '-[eE][nN][cC]\s+[A-Za-z0-9+/=]{20,}'` |
| `\|base64offset` | Tự động tạo các biến thể mã hóa Base64 (rất hữu ích khi săn chuỗi bị encode) | `CommandLine\|base64offset\|contains: 'Invoke-Expression'` |
| `\|cidr` | Lọc theo dải mạng IP (CIDR) | `DestinationIp\|cidr: '10.0.0.0/8'` |

### 2.3. Chuyển đổi Sigma sang SIEM bằng `sigma-cli`

```bash
# Cài đặt sigma-cli và các backend phổ biến
pip install sigma-cli
sigma plugin install splunk elasticsearch qradar

# Chuyển đổi rule Sigma sang Splunk SPL
sigma convert -t splunk -p sysmon rule.yml

# Chuyển đổi sang Elastic Lucene / KQL (ECS)
sigma convert -t lucene -p ecs_windows rule.yml

# Chuyển đổi sang IBM QRadar AQL
sigma convert -t qradar_aql rule.yml
```

---

## 3. YARA Rules (Phát hiện Mã độc trên File & RAM)

**YARA** giúp nhận diện và phân loại mã độc dựa trên chuỗi ký tự (strings), mã máy (hex bytes) và điều kiện logic.

### 3.1. Cấu trúc chuẩn của một YARA Rule

Một rule YARA gồm 3 phần: `meta` (mô tả), `strings` (mẫu cần tìm) và `condition` (điều kiện kích hoạt).

```yara
rule Suspicious_PHP_WebShell_Generic
{
    meta:
        description = "Phát hiện PHP Web Shell cơ bản dùng hàm thực thi lệnh hệ thống kết hợp biến đầu vào"
        author = "Blue Team"
        date = "2026-01-15"
        mitre_attack = "T1505.003"
        severity = "high"

    strings:
        $php_tag = "<?php" nocase
        $exec1 = "system(" nocase
        $exec2 = "shell_exec(" nocase
        $exec3 = "passthru(" nocase
        $exec4 = "eval(" nocase
        $input1 = "$_GET[" nocase
        $input2 = "$_POST[" nocase
        $input3 = "$_REQUEST[" nocase
        $hex_obf = { 62 61 73 65 36 34 5F 64 65 63 6F 64 65 } // "base64_decode"

    condition:
        filesize < 500KB and
        $php_tag and
        (1 of ($exec*) and 1 of ($input*)) or
        ($php_tag and $hex_obf and any of ($exec*))
}
```

### 3.2. Các từ khóa quan trọng khi viết YARA
* **`nocase`**: Không phân biệt chữ hoa/thường.
* **`ascii` / `wide`**: Tìm chuỗi ASCII (1 byte/ký tự) hoặc UTF-16LE (`wide` — rất phổ biến trong file thực thi Windows PE).
* **`fullword`**: Chỉ khớp khi đứng độc lập thành từ nguyên vẹn (giảm cảnh báo giả).
* **`uint16(0) == 0x5A4D`**: Kiểm tra Magic Bytes `MZ` ở đầu file (đảm bảo chỉ quét file Windows PE `.exe`/`.dll` để tối ưu tốc độ).
* **`filesize < 2MB`**: Giới hạn dung lượng file cần quét.

### 3.3. Lệnh quét YARA nhanh trên CLI

```bash
# Quét đệ quy (-r) toàn bộ thư mục webroot bằng file rule
yara -r -s webshell.yar /var/www/html/

# Quét trực tiếp một tiến trình đang chạy theo PID (Memory Scan)
yara -s malware.yar <PID>
```

---

## 4. Suricata Rules (Phát hiện trên Lưu lượng mạng)

Cú pháp cơ bản gồm **Action, Header (Protocol/IP/Port)** và **Options**:

```text
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET HUNTING Suspicious PowerShell User-Agent Outbound"; flow:established,to_server; http.user_agent; content:"WindowsPowerShell"; nocase; classtype:trojan-activity; sid:9000001; rev:1;)
```

* `flow:established,to_server`: Chỉ kiểm tra phiên TCP đã thiết lập theo chiều từ máy nội bộ đi ra.
* `http.user_agent; content:"..."`: Kiểm tra trực tiếp trường `User-Agent` thay vì quét toàn bộ gói tin (tối ưu hiệu năng).
* `sid` & `rev`: Mã định danh duy nhất của rule (nên dùng dải `>= 9000000` cho custom rule nội bộ) và số phiên bản.

---

## 5. Quy trình Detection Engineering & Tuning

Viết xong rule mới chỉ là bước đầu. Một rule tốt trong SOC cần trải qua 4 bước:

1. **Xác định giả thuyết & Mapping MITRE ATT&CK:** Chọn kỹ thuật cụ thể cần phát hiện (ví dụ `T1003.001` — LSASS Memory Dump) và kiểm tra xem hệ thống đã có đủ log nguồn chưa (Sysmon Event ID 10).
2. **Kiểm thử chủ động (Validation):** Giả lập hành vi tấn công trong môi trường Lab bằng **Atomic Red Team** để xác nhận rule có nổ cảnh báo đúng như kỳ vọng không.
3. **Tuning giảm False Positives (Loại trừ có mục tiêu):**
   * *Không* loại trừ chung chung (ví dụ: không loại trừ toàn bộ `powershell.exe`).
   * *Nên* loại trừ hẹp theo tổ hợp điều kiện cụ thể (ví dụ: `ParentImage` + `User` + `CommandLine` cụ thể của phần mềm quản trị).
4. **Đo lường & Bảo trì:** Theo dõi tỷ lệ True Positive / False Positive định kỳ; cập nhật rule khi hệ thống có phần mềm mới hoặc khi kẻ tấn công đổi kỹ thuật né tránh.

---

## Tài liệu tham khảo & Nguồn uy tín (References)

### 1. Kho Rule & Tài liệu chính thống
* **SigmaHQ (Kho rule Sigma lớn nhất):** [GitHub – SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) & [Sigma Specification Docs](https://sigmahq.io/docs/).
* **YARA Official Docs:** [YARA Documentation (Writing YARA Rules)](https://yara.readthedocs.io/en/stable/writingrules.html) & kho rule cộng đồng [YARA-Rules](https://github.com/Yara-Rules/rules).
* **Công cụ kiểm thử Detection:** [Red Canary – Atomic Red Team](https://github.com/redcanaryco/atomic-red-team).
* **Chuyển đổi Rule nhanh:** [Uncoder.IO](https://uncoder.io/).

### 2. Liên kết chéo trong GitBook
* Xem các mã Event ID dùng cho Sigma tại: [Log Sources & Event IDs](log-sources.md)
* Xem cú pháp truy vấn SIEM đích tại: [SIEM Query Cheatsheet](siem-queries.md)
* Xem quy trình phân loại và xử lý khi rule phát cảnh báo tại: [Alert Triage Methodology](alert-triage.md)