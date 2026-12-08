#!/bin/sh
# LanBridge 在 Docker 上的一键部署脚本。
#
# 用法（在宿主机上，不是容器里）：
#   ./run.sh hub   [共享网段]                      # 装成主控端
#   ./run.sh spoke HUB_URL SECRET SESSION [网段]    # 装成接入端
#   ./run.sh status
#   ./run.sh logs
#   ./run.sh stop
#
# 为什么需要 --cap-add=NET_ADMIN 与 --device=/dev/net/tun：
#   容器默认没有创建网络设备的权限，而 LanBridge 的全部工作就是建一条虚拟
#   网卡、改路由表、在主控端做 SNAT。它不是普通应用，是网络设备驱动，
#   这个权限绕不过去。
#
# 为什么用 --network host：
#   ICE 打洞必须看到宿主机真实的 IPv6/IPv4 地址与真实端口。桥接网络会把
#   候选地址全变成 172.17.x.x，对端永远打不通，srflx 探测也失去意义。

set -eu

IMAGE="${IMAGE:-lanbridge:0.1.0}"
NAME="${NAME:-lanbridge}"
DATA_VOLUME="${DATA_VOLUME:-lanbridge_data}"
PORT="${PORT:-47821}"

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "需要 root（docker 与网络配置都要求提权，试试 sudo）" >&2
        exit 1
    fi
}

start_container() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker run -d --name "$NAME" \
        --network host \
        --cap-add=NET_ADMIN \
        --device=/dev/net/tun \
        --restart unless-stopped \
        -v "$DATA_VOLUME":/data \
        "$IMAGE" run
}

wait_ready() {
    # 信号服务启动需要几百毫秒。等它就绪再继续，否则下一步 exec 会撞上
    # "还没监听" 而让用户以为装坏了。
    i=0
    while [ $i -lt 40 ]; do
        if docker exec "$NAME" lanbridge version >/dev/null 2>&1; then
            return 0
        fi
        i=$((i + 1))
        sleep 0.25
    done
    echo "警告：容器未就绪，查看日志：docker logs $NAME" >&2
    return 1
}

case "${1:-}" in
hub)
    need_root
    ROUTES="${2:-}"

    # 先起容器只是为了拿到一个能执行 init 的环境；init 只写文件，
    # 写完必须 restart 才生效。
    start_container
    wait_ready || true

    if [ -n "$ROUTES" ]; then
        INVITE=$(docker exec "$NAME" lanbridge init --role hub --routes "$ROUTES")
    else
        INVITE=$(docker exec "$NAME" lanbridge init --role hub)
    fi

    docker restart "$NAME" >/dev/null
    wait_ready || true

    # 注意：只调用一次 init。再调一次会生成新的密钥和会话，让刚才复制走的
    # 邀请串立即失效，并且与正在运行的实例不一致。
    echo
    echo "── 主控端就绪 ─────────────────────────────────────────"
    echo "$INVITE"
    echo "───────────────────────────────────────────────────────"
    echo
    echo "把上面的邀请串拿到另一台设备执行："
    echo "  ./run.sh spoke <主控端地址> <密钥> <会话标识> [网段]"
    ;;

spoke)
    need_root
    HUB="${2:?缺少主控端地址，例如 http://[240e::1]:47821}"
    SECRET="${3:?缺少密钥（主控端 init 会打印）}"
    SESSION="${4:?缺少会话标识（主控端 init 会打印）}"
    ROUTES="${5:-}"

    start_container
    wait_ready || true

    if [ -n "$ROUTES" ]; then
        docker exec "$NAME" lanbridge init \
            --role spoke --hub "$HUB" --secret "$SECRET" --session "$SESSION" --routes "$ROUTES"
    else
        docker exec "$NAME" lanbridge init \
            --role spoke --hub "$HUB" --secret "$SECRET" --session "$SESSION"
    fi

    docker restart "$NAME" >/dev/null
    wait_ready || true

    echo
    echo "接入完成。现在在浏览器里直接访问主控端局域网的 IP 即可。"
    echo "查看连通状态：./run.sh status"
    ;;

status)
    # 真正的隧道状态在管理界面的 /api/status 里；容器内没有 curl，
    # 所以用 lanbridge 自己的 status 子命令读配置 + 打印运行态。
    docker exec "$NAME" lanbridge status
    ;;

logs)
    docker logs -f --tail 200 "$NAME"
    ;;

stop)
    docker stop "$NAME" >/dev/null && docker rm "$NAME" >/dev/null
    echo "已停止。配置仍保留在卷 $DATA_VOLUME 里。"
    ;;

*)
    sed -n '2,18p' "$0"
    exit 1
    ;;
esac
