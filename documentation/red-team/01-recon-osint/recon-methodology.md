---
description: "Quy trình trinh sát kỹ thuật 5 bước chuẩn thực chiến: liệt kê ASN/dải IP, Subdomain Enumeration (Passive & Active), Live Web Probing, Port/Service Scanning và Content/Parameter Fuzzing."
---

# Reconnaissance Methodology

Quy trình trinh sát kỹ thuật bài bản đi theo hình phễu từ rộng đến hẹp: **Tổ chức / ASN -> Tên miền & Subdomain -> Dịch vụ Web & Cổng mở -> Đường dẫn & Tham số ẩn**.

```text
[1. ASN & IP Blocks] -> [2. Subdomain Enum] -> [3. Live Web Probing] -> [4. Port & Service] -> [5. Content & Param Fuzz]
  (whois, asnmap)        (subfinder, dnsx)       (httpx, gowitness)       (naabu, nmap)         (ffuf, feroxbuster)
```

---

## Bước 1: Liệt kê Tổ chức, ASN & Dải IP (IP Space Discovery)

Xác định toàn bộ dải địa chỉ IPv4/IPv6 thuộc quyền sở hữu trực tiếp của tổ chức mục tiêu (nếu có hạ tầng tự vận hành):

```bash
# Tra cứu thông tin đăng ký tên miền và Name Server
whois target.com

# Tìm ASN và dải CIDR của tổ chức qua ProjectDiscovery asnmap
asnmap -org "Target Organization" -silent
asnmap -d target.com -silent

# Tra cứu ngược bản ghi PTR trên dải IP tìm được
dnsx -ptr -resp-only -l cidr_list.txt
```

* **Nguồn bổ sung:** Tra cứu trực quan mối quan hệ BGP/ASN và dải IP tại `https://bgp.he.net/`.

---

## Bước 2: Liệt kê Subdomain (Passive & Active Enumeration)

### 2.1. Passive Subdomain Enumeration (Không chạm mục tiêu)
Tổng hợp subdomain từ Certificate Transparency Logs (`crt.sh`), VirusTotal, SecurityTrails và AlienVault OTX:

```bash
# Thu thập thụ động bằng subfinder
subfinder -d target.com -all -recursive -o subs_passive.txt

# Truy vấn trực tiếp Certificate Transparency Log (crt.sh)
curl -s "[https://crt.sh/?q=%25.target.com&output=json](https://crt.sh/?q=%25.target.com&output=json)" | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u >> subs_passive.txt
sort -u subs_passive.txt -o subs_passive.txt
```

### 2.2. Active DNS Bruteforce & Permutation
Phát hiện các subdomain nội bộ hoặc môi trường staging/dev không xuất hiện trên chứng chỉ SSL công khai:

```bash
# Kiểm tra phân giải DNS sống (loại bỏ Wildcard DNS) bằng dnsx
dnsx -l subs_passive.txt -a -resp -o subs_resolved.txt

# Dò vét subdomain từ wordlist chuẩn (SecLists) bằng puredns
puredns bruteforce /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt target.com -r resolvers.txt -w subs_brute.txt
```

### 2.3. Virtual Host (VHost) Discovery
Nhiều ứng dụng nội bộ (như `admin.internal.target.com` hoặc `dev.target.com`) không có bản ghi DNS công khai nhưng lại chạy chung IP với Web Server chính qua cấu hình Virtual Host:

```bash
# Dò Virtual Host ẩn qua HTTP Host Header (lọc bỏ kích thước trang mặc định -fs)
ffuf -u [https://target.com](https://target.com) -H "Host: FUZZ.target.com" \
  -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
  -fs 1234
```

---

## Bước 3: Kiểm tra Web Sống & Phân loại Bề mặt (Live Web Probing)

Lọc ra các dịch vụ HTTP/HTTPS đang hoạt động trên nhiều cổng phổ biến (`80, 443, 8080, 8443, 8000, 8888`) và chụp ảnh màn hình để rà soát nhanh giao diện đăng nhập hoặc trang quản trị:

```bash
# Kiểm tra status code, tiêu đề trang, web server và công nghệ backend
httpx -l subs_resolved.txt -ports 80,443,8080,8443,8000,8888 \
  -sc -title -server -td -follow-redirects \
  -o live_web.txt

# Chụp ảnh màn hình hàng loạt để nhận diện nhanh trang login / dashboard
gowitness scan file -f live_web.txt --threads 10
```

---

## Bước 4: Quét Cổng & Nhận diện Dịch vụ (Port & Service Scanning)

Kết hợp công cụ quét nhanh (`naabu`) để tìm cổng mở trước, sau đó mới dùng `nmap` chạy script nhận diện phiên bản trên đúng các cổng mở nhằm tối ưu thời gian và giảm nhiễu:

```bash
# 1. Quét nhanh top 1000 cổng mở (loại trừ CDN như Cloudflare nếu cần)
naabu -l subs_resolved.txt -top-ports 1000 -exclude-cdn -rate 500 -o open_ports.txt

# 2. Quét chi tiết phiên bản dịch vụ (-sV) và script mặc định (-sC) bằng Nmap
nmap -sC -sV -O -Pn --open -p 21,22,25,80,443,445,1433,3306,3389,5432,6379,8080,8443 \
  -iL target_ips.txt -oA nmap_detailed
```

> **Lưu ý OPSEC:** Trong môi trường kiểm thử cần giữ bí mật (Stealth), ưu tiên dùng `-sS` (SYN Scan), giới hạn tốc độ bằng `--max-rate 100` và chỉ quét các cổng mục tiêu trọng yếu.

---

## Bước 5: Dò Thư mục, Endpoint & Tham số Ẩn (Content Discovery)

Sau khi xác định được các ứng dụng web mục tiêu, tiến hành rà soát các đường dẫn quản trị, file sao lưu, API endpoint và tham số chưa được công khai:

```bash
# 1. Dò thư mục và file sao lưu (.bak, .zip, .env, .git) bằng feroxbuster
feroxbuster -u [https://app.target.com](https://app.target.com) \
  -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
  -x php,asp,aspx,jsp,json,bak,zip,txt,env \
  -t 20 --rate-limit 50 -o ferox_app.txt

# 2. Thu thập endpoint từ lịch sử Wayback/CommonCrawl và file JavaScript
gau target.com --subs | grep -E "\.(js|json|php|aspx|jsp)$" | sort -u > js_endpoints.txt
katana -u [https://app.target.com](https://app.target.com) -jc -d 3 -o katana_urls.txt

# 3. Dò tham số GET/POST ẩn trên endpoint nghi ngờ
arjun -u [https://app.target.com/api/v1/user](https://app.target.com/api/v1/user)
```

---

## Góc nhìn Phòng thủ (Blue Team Detection)
* **Dấu hiệu trên WAF / Web Server Logs:** Hàng nghìn request `404 Not Found` liên tiếp từ một IP trong vài giây kèm chuỗi `User-Agent` đặc trưng (`ffuf`, `feroxbuster`, `httpx`, `Nmap Scripting Engine`).
* **Dấu hiệu trên Firewall / IDS:** Quét tuần tự nhiều cổng đích (`SYN` packet không hoàn tất bắt tay 3 bước) từ một nguồn ngoài Internet.
* **Biện pháp giảm thiểu:** Bật Rate Limiting trên WAF/Reverse Proxy, tắt hiển thị phiên bản Server (`ServerTokens Prod`), và ẩn các cổng quản trị sau VPN/Zero Trust.

---

## Liên kết chéo trong GitBook
* Xem kỹ thuật OSINT nâng cao, Dorking và Shodan/Censys tại: [Attack Surface Mapping](attack-surface-mapping.md)
* Xem cách giám sát và phát hiện hoạt động quét biên ngoài trên SIEM tại: [SIEM Query Cheatsheet](../../blue-team/02-soc-detection/siem-queries.md)