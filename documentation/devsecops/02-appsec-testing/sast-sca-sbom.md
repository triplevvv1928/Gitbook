---
description: "Kỹ thuật triển khai SAST (Semgrep, CodeQL), SCA (Trivy, Grype) và tạo SBOM (Syft) chuẩn CycloneDX/SPDX trong quy trình CI/CD."
---

# SAST, SCA & SBOM

Kết hợp **SAST** (kiểm tra mã nguồn nội bộ) và **SCA** (kiểm tra thư viện bên thứ ba) giúp bao phủ cả hai mặt của bề mặt tấn công ứng dụng hiện đại, nơi hơn 70% mã thực thi thường đến từ các gói thư viện mã nguồn mở.

---

## 1. Static Application Security Testing (SAST)

### 1.1. Quét mã nguồn đa ngôn ngữ với Semgrep
**Semgrep** sử dụng cây cú pháp trừu tượng (AST) để tìm kiếm mẫu mã không an toàn với tốc độ cao và cho phép viết quy tắc tùy chỉnh theo quy chuẩn nội bộ:

```bash
# Chạy Semgrep với bộ quy tắc bảo mật chuẩn OWASP và bí mật rò rỉ
semgrep scan --config "p/default" --config "p/owasp-top-ten" --config "p/secrets" \
  --severity ERROR --error --sarif --output semgrep-results.sarif .
```

### 1.2. Ví dụ Viết Custom Semgrep Rule (Chặn thuật toán băm yếu MD5/SHA1)
Lưu thành tệp **`.semgrep/weak-crypto.yaml`** để tự động cảnh báo lập trình viên khi dùng hàm băm không an toàn cho mật khẩu:

```yaml
rules:
  - id: python-weak-hash-md5
    patterns:
      - pattern: hashlib.md5(...)
    message: "Không sử dụng MD5 cho dữ liệu nhạy cảm. Hãy chuyển sang SHA-256 hoặc Argon2/bcrypt cho mật khẩu."
    languages: [python]
    severity: ERROR
```

### 1.3. Phân tích Luồng Dữ liệu Sâu với GitHub CodeQL
**CodeQL** biên dịch mã nguồn thành cơ sở dữ liệu truy vấn được, giúp truy vết chính xác đường đi của dữ liệu không tin cậy (**Source -> Sanitizer -> Sink**) qua nhiều hàm và tệp khác nhau nhằm phát hiện SQL Injection, Command Injection và Path Traversal với tỷ lệ cảnh báo giả thấp.

---

## 2. Software Composition Analysis (SCA)

**SCA** đối chiếu danh sách thư viện trực tiếp và thư viện bắc cầu (*Transitive Dependencies*) với cơ sở dữ liệu lỗ hổng (NVD, GitHub Advisory Database, OSV):

```bash
# Quét thư viện phụ thuộc của dự án bằng Trivy (chỉ báo lỗi khi gặp mức HIGH/CRITICAL đã có bản vá)
trivy fs --scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 .
```

### Nguyên tắc Quản lý Rủi ro Thư viện Phụ thuộc
1. **Khóa phiên bản chính xác (`Lockfiles`):** Luôn commit các tệp `package-lock.json`, `poetry.lock`, `go.sum`, `Cargo.lock` lên Git để đảm bảo mọi môi trường build sử dụng cùng một mã băm gói thư viện.
2. **Phòng chống Dependency Confusion:** Cấu hình file `.npmrc` hoặc `pip.conf` ưu tiên tuyệt đối kho lưu trữ nội bộ (*Private Registry* như Nexus/Artifactory) và khai báo phạm vi tên gói (`@company/*`) để ngăn trình quản lý gói tải nhầm gói trùng tên từ kho công khai.
3. **Tự động hóa cập nhật bản vá:** Kích hoạt **Dependabot** hoặc **Renovate** để tự động tạo Pull Request nâng cấp phiên bản khi thư viện phát hành bản vá bảo mật.

---

## 3. Software Bill of Materials (SBOM) & VEX

**SBOM** là bảng kê khai chi tiết toàn bộ thành phần phần mềm, phiên bản, nhà cung cấp và giấy phép bản quyền đóng gói bên trong ứng dụng — yếu tố bắt buộc trong quản trị rủi ro chuỗi cung ứng phần mềm (theo tiêu chuẩn EO 14028 và ISO/IEC 5962).

### Tạo và Quét SBOM bằng Syft & Grype
```bash
# 1. Xuất SBOM chuẩn CycloneDX JSON từ thư mục mã nguồn hoặc Container Image
syft dir:. -o cyclonedx-json=sbom.cdx.json

# 2. Quét lỗ hổng trực tiếp trên tệp SBOM mà không cần truy cập lại mã nguồn
grype sbom:./sbom.cdx.json --fail-on high
```

* **Tài liệu hóa ngoại lệ với <Expansion term="VEX">Vulnerability Exploitability eXchange — tài liệu đi kèm SBOM xác nhận một CVE cụ thể trong thư viện có thực sự khai thác được trong ngữ cảnh ứng dụng hay không.</Expansion>:** Giúp đội ngũ bảo mật loại bỏ các cảnh báo lỗ hổng nằm trong hàm không bao giờ được gọi tới (*Unreachable Code*).

---

## Góc nhìn Phòng thủ & Tấn công (Red vs. Blue)
* **Góc nhìn Red Team:** Kẻ tấn công thường rà soát các thư viện cũ phổ biến trên ứng dụng công khai (như Log4j, Spring4Shell, Jackson, Struts) hoặc tìm kiếm tệp `package.json` / `composer.json` lộ trên web server để xác định phiên bản chứa CVE khai thác trực tiếp.
* **Góc nhìn Blue Team:** Lưu trữ tệp SBOM gắn kèm từng phiên bản phát hành (*Release Artifact*) để khi có lỗ hổng Zero-day mới công bố, SOC/AppSec có thể truy vấn ngay trong vài giây xem hệ thống nào đang chạy thành phần bị ảnh hưởng.