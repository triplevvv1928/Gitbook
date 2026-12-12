---
description: "Kỹ thuật gia cố bảo mật kho mã nguồn Git và hệ thống CI/CD: Branch Protection, Signed Commits, Secret Scanning với Gitleaks/TruffleHog, xác thực OIDC không dùng khóa tĩnh và bảo mật GitHub Actions."
---

# Git & CI/CD Pipeline Hardening

Kho mã nguồn và hệ thống CI/CD là "chìa khóa vạn năng" dẫn thẳng vào hạ tầng đám mây và môi trường Production. Gia cố tầng này giúp ngăn chặn rò rỉ thông tin xác thực ngay từ máy lập trình viên và vô hiệu hóa các cuộc tấn công chiếm quyền điều khiển luồng build (**Poisoned Pipeline Execution**).

---

## 1. Gia cố Kho Mã nguồn Git (Repository Hardening)

1. **Quy tắc Bảo vệ Nhánh (`Branch Protection Rules / Rulesets`):**
   * Chặn đẩy mã trực tiếp (`Push`) và buộc ghi đè lịch sử (`Force Push`) vào các nhánh trọng yếu (`main`, `release/*`).
   * Bắt buộc tạo **Pull Request (PR)** với tối thiểu **1–2 lượt phê duyệt (Approvals)** từ chủ sở hữu mã nguồn qua tệp **`.github/CODEOWNERS`** (đặc biệt khóa chặt quyền sửa thư mục `.github/workflows/`, `terraform/`, `k8s/`).
   * Bắt buộc toàn bộ các bước kiểm tra bảo mật tự động (**Status Checks**: SAST, Secret Scan, Unit Test) phải đạt trạng thái `Passed` trước khi cho phép Merge.
2. **Xác thực Tác giả bằng Chữ ký Số (`Signed Commits`):**
   * Yêu cầu lập trình viên ký mọi commit bằng khóa **GPG** hoặc **SSH Signing Key** để ngăn chặn hành vi giả mạo danh tính người gửi commit trong lịch sử Git:
   ```bash
   git config --global gpg.format ssh
   git config --global user.signingkey ~/.ssh/id_ed25519.pub
   git config --global commit.gpgsign true
   ```

---

## 2. Chặn Rò rỉ Secrets Tự động (`Pre-commit` & CI)

Khi một mật khẩu hoặc API Key đã bị đẩy lên Git, việc xóa dòng đó ở commit tiếp theo **không** làm biến mất bí mật khỏi lịch sử Git (kẻ tấn công vẫn trích xuất được qua `git log -p`). Do đó phải chặn từ **2 lớp**: ngay trên máy lập trình viên (`pre-commit`) và trên CI pipeline.

### 2.1. Cài đặt Hook kiểm tra trước khi Commit (`pre-commit` + `Gitleaks`)
Tạo tệp **`.pre-commit-config.yaml`** ở thư mục gốc dự án:

```yaml
repos:
  - repo: [https://github.com/gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)
    rev: v8.21.2
    hooks:
      - id: gitleaks
```

Kích hoạt trên máy lập trình viên:
```bash
pip install pre-commit
pre-commit install
```

### 2.2. Quét toàn bộ lịch sử Commit & Kiểm tra Key sống trên CI
```bash
# Quét toàn bộ lịch sử commit của repo bằng Gitleaks
gitleaks detect --source . --verbose --redact

# Quét và tự động gọi API kiểm tra xem key rò rỉ còn hoạt động hay không bằng TruffleHog
trufflehog git file://. --only-verified --fail
```

---

## 3. Bảo mật GitHub Actions & CI/CD Pipeline

### 3.1. Nguyên tắc Đặc quyền Tối thiểu & Cố định Phiên bản Action
* Luôn khai báo quyền mặc định của `GITHUB_TOKEN` ở mức chỉ đọc (`permissions: read-all`) ở đầu tệp workflow và chỉ cấp quyền ghi cho đúng job cần thiết.
* **Cố định phiên bản Action theo Commit SHA đầy đủ** thay vì dùng tag di động (`@v4` hoặc `@main`), tránh rủi ro bị tấn công chuỗi cung ứng nếu kho Action bên thứ ba bị chiếm quyền:

```yaml
name: Hardened CI Security Check

on:
  pull_request:
    branches: [ "main" ]

# Khóa toàn bộ quyền mặc định của GITHUB_TOKEN
permissions: read-all

jobs:
  secret-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      # Pin chính xác commit SHA của actions/checkout thay vì dùng tag @v4
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0

      - name: Run Gitleaks
        uses: gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7 # v2.3.9
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

### 3.2. Thay thế Khóa Tĩnh bằng Xác thực OIDC (Keyless Authentication)
Thay vì lưu cặp khóa dài hạn `AWS_ACCESS_KEY_ID` và `AWS_SECRET_ACCESS_KEY` trong GitHub Secrets (rủi ro bị đánh cắp nếu pipeline bị khai thác), sử dụng **OpenID Connect (OIDC)** để CI/CD xin cấp token tạm thời có hiệu lực chỉ 15–60 phút trực tiếp từ AWS/GCP/Azure:

```yaml
permissions:
  id-token: write # Cho phép GitHub cấp JWT OIDC Token
  contents: read

steps:
  - name: Configure AWS Credentials via OIDC
    uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c263071112e301903c # v4.0.2
    with:
      role-to-assume: arn:aws:iam::123456789012:role/GitHubActionsDeployRole
      aws-region: ap-southeast-1
```

### 3.3. Cô lập Môi trường Thực thi (Runner Hardening)
* **Ưu tiên Ephemeral Runners (Máy ảo dùng một lần):** Mỗi job chạy trên một container/VM sạch mới khởi tạo và tự hủy hoàn toàn ngay sau khi kết thúc job.
* **Không dùng Self-Hosted Runner cho Public Repository:** Nếu bật Self-hosted Runner cho kho công khai, bất kỳ người lạ nào mở Pull Request đều có thể chạy mã tùy ý trên hạ tầng nội bộ của tổ chức.
* **Tránh Script Injection qua biến ngữ cảnh không tin cậy:** Không chèn trực tiếp `${{ github.event.pull_request.title }}` hay `${{ github.head_ref }}` vào khối lệnh `run:`; hãy truyền qua biến môi trường trung gian (`env:`) để tránh lỗi chèn lệnh Shell.

---

## Góc nhìn Phòng thủ & Tấn công (Red vs. Blue)
* **Góc nhìn Red Team:** Kẻ tấn công thường tìm kiếm các workflow kích hoạt bằng sự kiện `pull_request_target` (sự kiện chạy dưới ngữ cảnh quyền ghi và có quyền truy cập Secrets ngay cả khi PR đến từ nhánh fork ngoài) để thực thi mã độc và trích xuất biến môi trường.
* **Góc nhìn Blue Team:** Giám sát Audit Log của GitHub/GitLab đối với các sự kiện: tắt quy tắc Branch Protection, thêm Self-hosted Runner mới, thay đổi tệp `.github/workflows/*`, hoặc truy xuất Secrets từ nhánh lạ.