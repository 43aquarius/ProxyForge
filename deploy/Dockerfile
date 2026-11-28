# 阶段 1：静态编译 ProxyForge 单一二进制
FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev pkgconfig
WORKDIR /app
COPY . .
RUN cargo build --release --bin pf

# 阶段 2：极简运行镜像（包含 sing-box 内核与 CA 证书）
FROM alpine:3.20 AS runtime
RUN apk add --no-cache ca-certificates tzdata curl tar \
    && ARCH=$(uname -m) \
    && case "$ARCH" in \
         x86_64) SB_ARCH="amd64" ;; \
         aarch64) SB_ARCH="arm64" ;; \
         *) echo "Unsupported arch: $ARCH" && exit 1 ;; \
       esac \
    && curl -fsSL "https://github.com/SagerNet/sing-box/releases/download/v1.10.1/sing-box-1.10.1-linux-${SB_ARCH}.tar.gz" \
       | tar -xz -C /tmp \
    && mv /tmp/sing-box-*/sing-box /usr/local/bin/sing-box \
    && rm -rf /tmp/sing-box-*

WORKDIR /app
COPY --from=builder /app/target/release/pf /usr/local/bin/pf
COPY config.example.toml /app/config.toml

EXPOSE 8080
VOLUME ["/app/data", "/app/dist"]
ENTRYPOINT ["pf"]
CMD ["-c", "/app/config.toml", "serve", "--run-on-start"]
