---
description: "Kỹ thuật gia cố Container Image và Docker Runtime: Multi-stage Build, Distroless Base Image, Non-root User, Hadolint, quét lỗ hổng với Trivy và ký số xác thực Image bằng Cosign."
---

# Container Image Hardening

Một Container Image tiêu chuẩn (như `ubuntu:latest` hoặc `node:20`) thường chứa hàng trăm tiện ích hệ thống (`bash`, `curl`, `wget`, `gcc`, trình quản lý gói) không cần thiết khi vận hành, làm phình to kích thước image và cung cấp sẵn công cụ cho kẻ tấn công nếu ứng dụng bị RCE.

---

## 1. Quy chuẩn Viết Dockerfile An toàn

1. **Sử dụng Multi-stage Build & Distroless Base Image:** Biên dịch mã nguồn ở giai đoạn `builder`, sau đó chỉ sao chép tệp thực thi sang image tối giản (**Distroless** hoặc **Alpine**), loại bỏ hoàn toàn shell (`/bin/sh`) và trình quản lý gói.
2. **Cố định phiên bản Image bằng SHA256 Digest:** Tránh dùng thẻ di động như `:latest` để ngăn ngừa rủi ro bị chèn mã độc nếu thẻ bị ghi đè trên Registry.
3. **Chạy ứng dụng dưới quyền Non-Root User:** Tạo người dùng riêng (`UID >= 10001`) và khai báo chỉ thị `USER` rõ ràng.
4. **Không lưu Secrets trong `ARG` hoặc `ENV`:** Giá trị truyền qua `ARG` vẫn lưu lại dưới dạng văn bản rõ trong lịch sử lớp image (`docker history`). Hãy sử dụng **BuildKit Secrets (`--mount=type=secret`)** khi cần xác thực lúc build.
5. **Cấu hình tệp `.dockerignore`:** Loại trừ thư mục `.git/`, `.env`, `*.pem`, `node_modules/`, và khóa SSH khỏi build context.

### Ví dụ Dockerfile Chuẩn Bảo mật (Go / Microservice)

```dockerfile
# --- GIAI ĐOẠN 1: BUILDER ---
FROM golang:1.23-alpine@sha256:c694a4d291a13a9f9d949123a8302930a79e51946897049219a0123456789abc AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download && go mod verify

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /app/service ./cmd/server

# --- GIAI ĐOẠN 2: RUNTIME (DISTROLESS - KHÔNG SHELL, KHÔNG ROOT) ---
FROM gcr.io/distroless/static-debian12:nonroot@sha256:9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba

WORKDIR /app
COPY --from=builder --chown=65532:65532 /app/service /app/service

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/app/service"]
```

---

## 2. Kiểm tra Cú pháp & Quét Lỗ hổng Image trong CI/CD

### 2.1. Linting Dockerfile với Hadolint
**Hadolint** phân tích `Dockerfile` theo các quy tắc bảo mật chuẩn (DL3002 không chạy user root, DL3007 không dùng tag `:latest`, DL3020 ưu tiên `COPY` thay vì `ADD`):

```bash
hadolint --failure-threshold error Dockerfile
```

### 2.2. Quét lỗ hổng hệ điều hành, thư viện và cấu hình sai với Trivy
```bash
# Quét image cục bộ, chỉ chặn build khi phát hiện lỗ hổng HIGH/CRITICAL đã có bản vá
trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 myapp:1.4.2

# Quét cả lỗi cấu hình (Misconfiguration) như chạy user root hoặc lộ port nhạy cảm
trivy image --scanners vuln,misconfig,secret myapp:1.4.2
```

---

## 3. Ký số và Xác thực Tính toàn vẹn Image với Cosign (Sigstore)

Để đảm bảo cụm Kubernetes chỉ triển khai đúng các Container Image được xây dựng từ CI/CD pipeline chính thức (chống tấn công tráo đổi image trên Registry), sử dụng **Cosign** để ký số không cần khóa tĩnh (**Keyless Signing qua OIDC**):

```bash
# 1. Ký số image trên CI/CD (sử dụng danh tính OIDC của GitHub Actions / GitLab CI)
cosign sign --yes ghcr.io/org/myapp@sha256:4a5b6c7d8e9f...

# 2. Xác minh chữ ký trước khi triển khai
cosign verify \
  --certificate-identity="[https://github.com/org/myapp/.github/workflows/ci.yml@refs/heads/main](https://github.com/org/myapp/.github/workflows/ci.yml@refs/heads/main)" \
  --certificate-oidc-issuer="[https://token.actions.githubusercontent.com](https://token.actions.githubusercontent.com)" \
  ghcr.io/org/myapp@sha256:4a5b6c7d8e9f...
```

---

## 4. Gia cố Tham số Chạy Docker Runtime

Khi chạy container độc lập trên máy chủ Linux, áp dụng bộ cờ khóa chặt quyền hệ thống:

```bash
docker run -d --name payment-api \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop=ALL \
  --security-opt="no-new-privileges:true" \
  --pids-limit=100 \
  --memory="512m" --cpus="1.0" \
  -p 127.0.0.1:8080:8080 \
  ghcr.io/org/myapp:1.4.2
```

---

## Góc nhìn Phòng thủ & Tấn công (Red vs. Blue)
* **Góc nhìn Red Team:** Khi chiếm được quyền thực thi lệnh bên trong container, kẻ tấn công thường kiểm tra tệp `/.dockerenv`, `capsh --print`, tìm kiếm tệp `/var/run/docker.sock` được mount vào container hoặc kiểm tra xem container có chạy với cờ `--privileged` hay không để mount ổ đĩa của máy chủ vật lý (`/dev/sda1`) và thoát ly ra ngoài.
* **Góc nhìn Blue Team:** Cấm tuyệt đối việc mount `docker.sock` vào container ứng dụng; bật giới hạn tài nguyên (`pids-limit`, `memory`) để chống tấn công Fork Bomb làm sập máy chủ host; và dùng **Distroless** để loại bỏ công cụ tải/biên dịch mã độc bên trong container.