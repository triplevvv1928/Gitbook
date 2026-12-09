---
description: "Kỹ thuật lập bản đồ bề mặt tấn công (Attack Surface Mapping) và OSINT nâng cao: Tech Stack Fingerprinting, Shodan/Censys, Google/GitHub Dorking, Cloud Bucket và Metadata OSINT."
---

# Attack Surface Mapping

Nếu **Reconnaissance Methodology** giúp tìm ra các máy chủ và dịch vụ đang mở, thì **Attack Surface Mapping** tập trung vào việc bóc tách **công nghệ bên trong**, **tài sản bị bỏ quên** và **thông tin nhạy cảm rò rỉ công khai** trên Internet.

---

## 1. Nhận diện Công nghệ & Kiến trúc (Tech Stack Fingerprinting)

Biết chính xác framework, phiên bản CMS, thư viện frontend hay Reverse Proxy giúp khoanh vùng đúng nhóm lỗ hổng (CVE) hoặc kỹ thuật khai thác phù hợp:

```bash
# Nhận diện công nghệ web qua CLI bằng whatweb
whatweb -a 3 [https://app.target.com](https://app.target.com)

# Trích xuất danh sách công nghệ hàng loạt bằng httpx
httpx -l live_web.txt -td -silent
```

* **Các điểm cần kiểm tra thủ công trên trình duyệt:**
  * **HTTP Response Headers:** `Server`, `X-Powered-By`, `X-AspNet-Version`, `Via`, `CF-Ray` (xác định có đứng sau Cloudflare/Akamai/AWS ALB không).
  * **File cấu hình & điều hướng công khai:** `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, `/crossdomain.xml`, `/swagger-ui.html`, `/api-docs`.
  * **JavaScript Source Maps (`.js.map`):** Kiểm tra xem ứng dụng frontend (React/Vue/Angular) có để lộ file `.map` giúp khôi phục toàn bộ mã nguồn gốc và danh sách API nội bộ hay không.

---

## 2. Khai thác Công cụ Tìm kiếm Hạ tầng (Shodan, Censys & FOFA)

Các công cụ này liên tục quét toàn bộ không gian IPv4/IPv6 toàn cầu, cho phép tìm thấy **IP gốc (Origin IP)** đằng sau WAF/CDN hoặc các dịch vụ quản trị bị lộ trực tiếp ra Internet:

| Mục tiêu tìm kiếm | Cú pháp Shodan | Cú pháp Censys |
| :--- | :--- | :--- |
| **Tìm theo Tổ chức / SSL Cert** | `org:"Target Corp"` hoặc `ssl:"target.com"` | `parsed.subject.organization: "Target Corp"` |
| **Tìm IP gốc qua Favicon Hash** | `http.favicon.hash:<mmh3_hash>` | `services.http.response.favicons.shodan_hash: <hash>` |
| **Tìm dịch vụ quản trị lộ biên** | `ssl:"target.com" product:"Jenkins"` | `services.software.product: "Jenkins" and labels: "target"` |
| **Tìm cổng RDP / SMB / DB mở** | `net:203.0.113.0/24 port:3389,445,27017` | `ip: 203.0.113.0/24 and services.port: {3389, 445}` |

### Mẹo tính Favicon Hash để tìm Origin IP sau Cloudflare

```bash
python3 -c '
import mmh3, requests, codecs
r = requests.get("[https://target.com/favicon.ico](https://target.com/favicon.ico)", verify=False)
favicon = codecs.encode(r.content, "base64")
print("http.favicon.hash:" + str(mmh3.hash(favicon)))
'
```

---

## 3. Google Dorking & GitHub Dorking (Săn Dữ liệu Rò rỉ)

### 3.1. Google Dorks thực chiến

| Mục đích | Câu truy vấn (Google Dork) |
| :--- | :--- |
| **Tìm file cấu hình & sao lưu nhạy cảm** | `site:target.com ext:env OR ext:log OR ext:sql OR ext:bak OR ext:old OR ext:conf` |
| **Tìm thư mục mở (Directory Listing)** | `site:target.com intitle:"index of" "parent directory"` |
| **Tìm cổng đăng nhập & trang quản trị** | `site:target.com inurl:admin OR inurl:login OR inurl:portal OR inurl:dashboard` |
| **Tìm tài liệu nội bộ bị index nhầm** | `site:target.com filetype:pdf OR filetype:xlsx OR filetype:docx "confidential" OR "internal"` |
| **Tìm lỗi ứng dụng lộ đường dẫn/SQL** | `site:target.com "Fatal error" OR "SQL syntax" OR "Stack Trace"` |

### 3.2. GitHub Dorking & Quét Secret trong Mã nguồn
Lập trình viên thường vô tình đẩy API Key, mật khẩu database hoặc token CI/CD lên các kho lưu trữ công khai:

* **Truy vấn tìm kiếm trên GitHub:**
  * `org:target-org "DB_PASSWORD"` hoặc `org:target-org "AWS_SECRET_ACCESS_KEY"`
  * `"target.com" filename:.env` hoặc `"target.com" filename:wp-config.php`
  * `"api.target.com" "Authorization: Bearer"`
* **Quét tự động toàn bộ lịch sử commit bằng TruffleHog / Gitleaks:**

```bash
# Quét tự động các secret còn hiệu lực trong tổ chức GitHub
trufflehog github --org=target-org --only-verified
```

---

## 4. Liệt kê Tài sản Đám mây (Cloud Storage Enumeration)

Kiểm tra các kho lưu trữ đám mây (AWS S3, Azure Blob Storage, Google Cloud Storage) đặt tên theo thương hiệu mục tiêu nhưng bị cấu hình sai quyền truy cập công khai (`Public Read/List`):

```bash
# Dò tìm tự động S3 Bucket, Azure Blob và GCP Bucket theo từ khóa tổ chức
python3 cloud_enum.py -k target -k targetcorp -k target-vn
```

---

## 5. OSINT Nhân sự, Email & Metadata Tài liệu

Thông tin thu thập ở bước này phục vụ trực tiếp cho pha **Initial Access** (Phishing hoặc Password Spraying hợp pháp):

1. **Thu thập Email & Quy tắc đặt tên tài khoản:**

```bash
theHarvester -d target.com -b crtsh,duckduckgo,bing,yahoo
```

*(Xác định định dạng email chuẩn của công ty: ví dụ `firstname.lastname@target.com` hay `lastnamex@target.com`).*

2. **Trích xuất Metadata từ tài liệu công khai:**
   Tải về các file `.pdf`, `.docx`, `.xlsx` công khai trên website mục tiêu và kiểm tra bằng `exiftool` để lấy **tên người dùng nội bộ (Author)**, **phiên bản phần mềm Office/OS** và **đường dẫn thư mục máy trạm**:

```bash
exiftool *.pdf *.docx | grep -E "Author|Creator|Producer|Modify Date"
```

3. **Kiểm tra dữ liệu rò rỉ cũ (Breach Intelligence):**
   Đối chiếu danh sách email thu thập được với các cơ sở dữ liệu lộ lọt công khai (như *Have I Been Pwned* hoặc nguồn CTI được cấp phép) để đánh giá nguy cơ nhân viên dùng lại mật khẩu cũ trên VPN/Webmail.

---

## Liên kết chéo trong GitBook
* Xem quy trình trinh sát kỹ thuật chi tiết từng bước tại: [Reconnaissance Methodology](recon-methodology.md)
* Xem cách Blue Team quản lý và theo dõi IOC/CTI rò rỉ tại: [CTI & IOC Management](../../blue-team/05-hunting-cti/cti-ioc.md)