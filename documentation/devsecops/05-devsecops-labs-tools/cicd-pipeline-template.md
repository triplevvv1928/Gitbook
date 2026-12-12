---
description: "Mẫu pipeline CI/CD DevSecOps hoàn chỉnh trên GitHub Actions: tích hợp Secret Scanning, SAST, SCA, IaC Scan, Container Hardening, SBOM, ký số OIDC với Cosign và DAST."
---

# End-to-End CI/CD Pipeline Template

Tài liệu này cung cấp mẫu cấu hình đường ống CI/CD hoàn chỉnh cho một ứng dụng hiện đại triển khai bằng **Docker** và **Terraform**, áp dụng nguyên tắc đặc quyền tối thiểu, xác thực không dùng khóa tĩnh (**OIDC**) và chuẩn hóa báo cáo **SARIF**.

---

## 1. Luồng Thực thi của Pipeline

```text
[Push / Pull Request]
         │
         ├───> [Job 1: Code & Secrets] ──> Gitleaks + Semgrep (SAST) + Trivy FS (SCA)
         │
         ├───> [Job 2: IaC Security]   ──> Hadolint (Dockerfile) + Checkov (Terraform)
         │
         ▼ (Chỉ chạy khi Job 1 & 2 đạt chuẩn trên nhánh main)
[Job 3: Build, SBOM & Sign] ───────────> Docker Build -> Trivy Image Scan -> Syft SBOM -> Cosign OIDC Sign
         │
         ▼
[Job 4: Staging Deploy & DAST] ────────> Deploy Staging -> OWASP ZAP Baseline Scan -> SARIF Upload
```

---

## 2. Cấu hình GitHub Actions Hoàn chỉnh (`.github/workflows/devsecops-pipeline.yml`)

Sao chép tệp cấu hình dưới đây vào thư mục `.github/workflows/` của dự án và điều chỉnh tên Registry/Image tương ứng:

```yaml
name: End-to-End DevSecOps Pipeline

on:
  push:
    branches: [ "main" ]
  pull_request:
    branches: [ "main" ]

# Khóa toàn bộ quyền mặc định của GITHUB_TOKEN theo nguyên tắc đặc quyền tối thiểu
permissions: read-all

env:
  REGISTRY: ghcr.io
  IMAGE_NAME: ${{ github.repository }}

jobs:
  # =========================================================================
  # GIAI ĐOẠN 1: SECRET SCANNING, SAST & SCA
  # =========================================================================
  code-and-dependency-security:
    name: Secret Scan, SAST & SCA
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # Cho phép tải báo cáo SARIF lên tab Security
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0

      - name: Run Gitleaks Secret Scan
        uses: gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7 # v2.3.9
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

      - name: Run Semgrep SAST
        uses: returntocorp/semgrep-action@713efdd345f3035192eaa63f56867b88e63e4e5d # v1
        with:
          config: >-
            p/default
            p/owasp-top-ten
            p/secrets
          generateSarif: "1"

      - name: Upload Semgrep SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@2d04e677a91318a91b8f09159d56026079e028a2 # v3
        with:
          sarif_file: semgrep.sarif
          category: semgrep-sast

      - name: Run Trivy SCA (Dependencies & Secrets)
        uses: aquasecurity/trivy-action@915b19bbe73b92a6cf82a1bc12b087c9a19a5fe2 # 0.29.0
        with:
          scan-type: "fs"
          scan-ref: "."
          scanners: "vuln,secret"
          severity: "HIGH,CRITICAL"
          ignore-unfixed: true
          exit-code: "1"
          format: "sarif"
          output: "trivy-fs.sarif"

      - name: Upload Trivy SCA SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@2d04e677a91318a91b8f09159d56026079e028a2 # v3
        with:
          sarif_file: trivy-fs.sarif
          category: trivy-sca

  # =========================================================================
  # GIAI ĐOẠN 2: DOCKERFILE LINTING & INFRASTRUCTURE AS CODE (IaC) SCAN
  # =========================================================================
  iac-and-dockerfile-security:
    name: Dockerfile & IaC Security
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Lint Dockerfile with Hadolint
        if: hashFiles('Dockerfile') != ''
        uses: hadolint/hadolint-action@54c9adbab1582c2ef04b2016b760714a4bfde3cf # v3.1.0
        with:
          dockerfile: Dockerfile
          failure-threshold: error

      - name: Run Checkov IaC Scan
        if: hashFiles('terraform/**/*.tf') != ''
        uses: bridgecrewio/checkov-action@54e6916834e70716f710d8b2163106f22789a452 # v12
        with:
          directory: terraform/
          framework: terraform
          check: HIGH,CRITICAL
          output_format: cli,sarif
          output_file_path: console,checkov.sarif
          soft_fail: false

  # =========================================================================
  # GIAI ĐOẠN 3: CONTAINER BUILD, IMAGE SCAN, SBOM & COSIGN SIGNING
  # =========================================================================
  build-scan-and-sign:
    name: Build, Scan, SBOM & Sign Image
    needs: [code-and-dependency-security, iac-and-dockerfile-security]
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
      id-token: write # Bắt buộc cho ký số không dùng khóa tĩnh (Keyless Cosign OIDC)
      security-events: write
    outputs:
      image_digest: ${{ steps.build.outputs.digest }}
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Log in to Container Registry
        uses: docker/login-action@9780b0c442fbb1117ed29e0efdff1e18412f7567 # v3.3.0
        with:
          registry: ${{ env.REGISTRY }}
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}

      - name: Build and Push Container Image
        id: build
        uses: docker/build-push-action@4f58ea79222b3b9dc2c8bbdd6debcef730109a75 # v6.9.0
        with:
          context: .
          push: true
          tags: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}:${{ github.sha }}

      - name: Scan Container Image with Trivy
        uses: aquasecurity/trivy-action@915b19bbe73b92a6cf82a1bc12b087c9a19a5fe2 # 0.29.0
        with:
          image-ref: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}@${{ steps.build.outputs.digest }}
          format: "sarif"
          output: "trivy-image.sarif"
          severity: "HIGH,CRITICAL"
          ignore-unfixed: true
          exit-code: "1"

      - name: Generate CycloneDX SBOM with Syft
        uses: anchore/sbom-action@78fc58e266e87a38d4194b2137a3d4e9bcaf7ca1 # v0.17.8
        with:
          image: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}@${{ steps.build.outputs.digest }}
          format: cyclonedx-json
          output-file: sbom.cdx.json

      - name: Install Cosign
        uses: sigstore/cosign-installer@3454372f433912948909859e0670421599f62467 # v3.7.0

      - name: Sign Container Image Keylessly (OIDC)
        run: |
          cosign sign --yes ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}@${{ steps.build.outputs.digest }}

  # =========================================================================
  # GIAI ĐOẠN 4: KIỂM THỬ ĐỘNG (DAST) TRÊN MÔI TRƯỜNG STAGING
  # =========================================================================
  dast-staging-verification:
    name: OWASP ZAP Baseline Scan
    needs: [build-scan-and-sign]
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Checkout repository
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2

      - name: Run OWASP ZAP Baseline Scan
        if: vars.STAGING_URL != ''
        uses: zaproxy/action-baseline@05411c52d255e30f9f2a33592023879892622706 # v0.14.0
        with:
          target: ${{ vars.STAGING_URL }}
          fail_action: false
```

---

## 3. Lộ trình Triển khai Quality Gates (Tránh làm gián đoạn Đội phát triển)

Khi mới đưa pipeline bảo mật vào một dự án đang vận hành, bật chặn build ngay từ ngày đầu thường tạo ra hàng trăm cảnh báo tồn đọng khiến lập trình viên tìm cách tắt kiểm tra. Nên áp dụng lộ trình **3 giai đoạn**:

1. **Giai đoạn 1 — Visibility Mode (Tuần 1–2):** Chạy toàn bộ công cụ ở chế độ chỉ ghi nhận (`exit-code: "0"` hoặc `soft_fail: true`), đẩy kết quả về tab Security / DefectDojo để đo lường số lượng cảnh báo thực tế và lọc bỏ False Positive.
2. **Giai đoạn 2 — Differential / Critical Blocking (Tuần 3–4):** Chặn Merge đối với **Secret rò rỉ mới** và lỗ hổng mức **Critical** phát sinh trong phần mã mới thay đổi của Pull Request.
3. **Giai đoạn 3 — Full Enforcement (Từ Tuần 5 trở đi):** Bật chặn build cho cả mức **High** và **Critical** đã có bản vá (`--ignore-unfixed`), kết hợp bắt buộc kiểm tra chữ ký số Cosign trên cụm Kubernetes Staging/Production.