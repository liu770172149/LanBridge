# syntax=docker/dockerfile:1

# ─────────────────────────────────────────────────────────────────────────────
# LanBridge — 跨平台局域网桥接
#
# 两阶段构建：第一阶段用完整 Go 工具链产出静态二进制，第二阶段只留
# 二进制 + CA 证书 + /dev/net/tun 的最小运行环境（约 6MB）。
#
# 运行需要 NET_ADMIN（建 TUN、改路由、写 iptables NAT）和 /dev/net/tun。
#
#   docker build -t lanbridge:0.1.0 .
#   docker run -d --name lanbridge \
#     --cap-add=NET_ADMIN --device=/dev/net/tun \
#     -p 47821:47821/udp -p 47821:47821/tcp \
#     -v lb_data:/data \
#     lanbridge:0.1.0
# ─────────────────────────────────────────────────────────────────────────────

FROM golang:1.24-alpine AS build

WORKDIR /src

# 先只拷 go.mod：依赖为空，这一层几乎不占空间，但能保证源码变动时
# 缓存依然命中。
COPY go.mod ./
RUN go mod download

COPY . .

# CGO 关掉是为了让产物静态链接，能直接扔进 scratch/alpine 里跑。
# -trimpath 去掉构建机路径，-s -w 去掉符号表和调试信息。
RUN CGO_ENABLED=0 GOOS=linux go build \
        -trimpath -ldflags "-s -w" \
        -o /out/lanbridge ./cmd/lanbridge

# 自检二进制只在构建阶段跑，验证通过才出镜像。
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/selftest ./cmd/selftest \
 && /out/selftest

# ─────────────────────────────────────────────────────────────────────────────

FROM alpine:3.20

# iptables 用于 MASQUERADE；iproute2 用于 ip addr/route；tini 做 PID 1
# 以便正确转发 SIGTERM（否则 docker stop 会等满 10 秒才 SIGKILL）。
RUN apk add --no-cache iptables iproute2 tini ca-certificates \
 && mkdir -p /data

COPY --from=build /out/lanbridge /usr/local/bin/lanbridge

# 配置写在 /data，挂卷即可持久化。
ENV LANBRIDGE_CONFIG=/data/config.json

# 47821/udp：ICE 打洞与隧道数据
# 47821/tcp：候选交换（信令）
EXPOSE 47821/udp 47821/tcp

# 管理界面只监听环回，容器外要通过 docker exec 或另做端口映射才访问得到。
# 这是刻意的：UI 能改路由，不能直接暴露。

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/lanbridge"]
CMD ["run"]
