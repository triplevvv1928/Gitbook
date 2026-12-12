---
description: "Kỹ thuật bảo mật cụm Kubernetes (K8s): CIS Benchmark (Kubescape), Pod Security Standards (PSS), RBAC Least Privilege, Network Policies, Kyverno Admission Control và giám sát Runtime với Falco."
---

# Kubernetes Security & Runtime

**Kubernetes** điều phối hàng trăm container phân tán trên nhiều nút mạng. Một cấu hình lỏng lẻo tại **ServiceAccount**, **RBAC** hoặc **Pod Security** có thể cho phép kẻ tấn công từ một Pod bị xâm nhập di chuyển ngang sang toàn bộ Cluster.

---

## 1. Đánh giá Cấu hình Cụm theo CIS Benchmark (`Kubescape`)

Sử dụng **Kubescape** để rà soát toàn bộ cấu hình Cluster, API Server, Kubelet và các tệp manifest YAML theo khung **NSA-CISA Kubernetes Hardening Guidance** và **MITRE ATT&CK for Containers**:

```bash
# Quét toàn bộ cụm Kubernetes đang kết nối theo khung chuẩn NSA và MITRE
kubescape scan framework nsa,mitre --exclude-namespaces kube-system

# Quét trực tiếp thư mục chứa tệp cấu hình Kubernetes YAML trong CI/CD trước khi deploy
kubescape scan ./k8s-manifests/ --severity-threshold high
```

---

## 2. Pod Security Standards (PSS) & SecurityContext

Kích hoạt **Pod Security Admission (PSA)** ở mức **`restricted`** cho các namespace chạy ứng dụng Production:

```bash
kubectl label namespace production \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted
```

### Cấu hình `securityContext` Chuẩn Bảo mật cho Deployment

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: order-service
  namespace: production
spec:
  replicas: 2
  selector:
    matchLabels:
      app: order-service
  template:
    metadata:
      labels:
        app: order-service
    spec:
      automountServiceAccountToken: false # Không tự động gắn token K8s API nếu Pod không cần gọi API
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: ghcr.io/org/order-service@sha256:4a5b6c7d8e9f...
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              cpu: "500m"
              memory: "512Mi"
            requests:
              cpu: "200m"
              memory: "256Mi"
          volumeMounts:
            - name: tmp-dir
              mountPath: /tmp
      volumes:
        - name: tmp-dir
          emptyDir:
            sizeLimit: 64Mi
```

---

## 3. Phân tách Mạng với Network Policies (`Default-Deny`)

Mặc định trong Kubernetes, mọi Pod trong cùng Cluster đều có thể giao tiếp tự do với nhau. Áp dụng chính sách **Default-Deny** cho toàn bộ namespace trước, sau đó chỉ mở luồng giao tiếp cần thiết:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-api-to-db
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: order-service
  policyTypes:
    - Egress
  egress:
    # Cho phép phân giải DNS nội bộ (CoreDNS)
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
    # Chỉ cho phép kết nối tới PostgreSQL ở cổng 5432
    - to:
        - podSelector:
            matchLabels:
              app: postgres-db
      ports:
        - protocol: TCP
          port: 5432
```

---

## 4. Chính sách Tự động tại Admission Controller (`Kyverno`)

**Kyverno** chặn các cấu hình nguy hiểm ngay tại thời điểm lệnh `kubectl apply` hoặc GitOps (ArgoCD) gửi yêu cầu tới Kubernetes API Server:

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-latest-tag-and-privileged
spec:
  validationFailureAction: Enforce
  rules:
    - name: require-image-digest-or-tag
      match:
        any:
          - resources:
              kinds: ["Pod"]
      validate:
        message: "Không được phép triển khai Container Image sử dụng thẻ :latest hoặc thiếu tag."
        pattern:
          spec:
            containers:
              - image: "*:*"
                =(image): "!*:latest"
    - name: deny-privileged-containers
      match:
        any:
          - resources:
              kinds: ["Pod"]
      validate:
        message: "Cấm chạy Container ở chế độ privileged."
        pattern:
          spec:
            containers:
              - =(securityContext):
                  =(privileged): "false"
```

---

## 5. Giám sát Hành vi Thời gian thực với Falco (`Runtime Detection`)

Khi phòng thủ tĩnh đã hoàn thiện, **Falco** (sử dụng eBPF / Kernel Module) giám sát trực tiếp các lời gọi hệ thống (**Syscalls**) của từng container theo thời gian thực để phát hiện hành vi xâm nhập bất thường và đẩy cảnh báo về **SIEM**:

* **Các hành vi trọng tâm Falco phát hiện ngay lập tức:**
  * Mở tiến trình shell tương tác (`/bin/bash`, `/bin/sh`) bên trong container đang vận hành trên Production.
  * Đọc các tệp nhạy cảm của hệ thống (`/etc/shadow`, `/var/run/secrets/kubernetes.io/serviceaccount/token`).
  * Ghi tệp nhị phân thực thi mới vào thư mục hệ thống (`/usr/bin`, `/bin`) bên trong container.
  * Thiết lập kết nối mạng ra ngoài tới IP lạ không nằm trong danh sách cho phép (dấu hiệu Reverse Shell hoặc đào tiền ảo).

```yaml
# Ví dụ quy tắc Falco phát hiện mở Shell bên trong Container
- rule: Terminal shell in container
  desc: Phát hiện hành vi khởi chạy shell tương tác bên trong container
  condition: >
    spawned_process and container
    and shell_procs and proc.tty != 0
  output: >
    Shell spawned in container (user=%user.name container=%container.name
    image=%container.image.repository cmd=%proc.cmdline pod=%k8s.pod.name ns=%k8s.ns.name)
  priority: WARNING
  tags: [container, shell, mitre_execution]
```

---

## Góc nhìn Phòng thủ & Tấn công (Red vs. Blue)
* **Góc nhìn Red Team:** Khi chiếm được quyền RCE trong một Pod, kẻ tấn công thường đọc token tại `/var/run/secrets/kubernetes.io/serviceaccount/token`, dùng `kubectl` hoặc gọi trực tiếp Kubernetes API để kiểm tra quyền RBAC (`kubectl auth can-i --list`), tìm quyền `create pods`, `impersonate` hoặc đọc `secrets` trong toàn cụm.
* **Góc nhìn Blue Team:** Tắt `automountServiceAccountToken` cho mọi Pod không tương tác với K8s API; tránh gán quyền `cluster-admin` hoặc wildcard (`*`) trong `ClusterRole`; bật **Kubernetes Audit Logging** ở mức `Metadata` hoặc `Request` để theo dõi mọi truy vấn tới `secrets` và `pods/exec`.