# ipsec — IKEv2 用户态协商守护进程

基于 RFC 7296 的 IKEv2/IPsec 协商框架，通过 Netlink XFRM 将 Child SA 安装到 Linux 内核 ESP。

## 架构

```
配置中心 (ConfigCenter)
        │ create_tunnel
        ▼
IKEv2 Manager (IkeManager)
        │
   ┌────┼────┐
   ▼    ▼    ▼
状态机  编解码  重传/DPD/Rekey
   │    │    │
   └────┼────┘
        ▼
Crypto Provider (OpenSSL)
        ▼
SA Database (IKE SA / Child SA)
        ▼
NETLINK/XFRM → Linux Kernel ESP
```

## 目录结构

```
ipsec/
├── include/ipsec/     # 公共头文件
├── config/            # 配置中心
├── ike/               # IKE 协商核心
├── sa/                # SA 生命周期与数据库
├── crypto/            # DH / PRF / HMAC
├── transport/         # UDP 500/4500
├── netlink/           # XFRM 内核 SA/Policy
├── timer/             # 定时器轮
└── main.cpp
```

## 构建

```bash
./build.sh                  # Release 编译
./build.sh clean            # 仅清理 build 目录
./build.sh rebuild          # 清理后重编
./build.sh -d               # Debug
./build.sh -c               # 清理后编译
./build.sh --install-deps   # 安装依赖 (apt)
```

或手动：

```bash
sudo apt install build-essential cmake libssl-dev
mkdir build && cd build
cmake ..
make -j$(nproc)
```

## 运行

```bash
# 仅监听
./ipsec-daemon

# 主动发起 IKE_SA_INIT
./ipsec-daemon --initiate
```

需 root/CAP_NET_ADMIN 才能通过 Netlink 安装 XFRM SA（当前 XFRM 消息构造为骨架，可接 libnl 完善）。

## 协商流程

| 阶段 | Exchange | 说明 |
|------|----------|------|
| 1 | IKE_SA_INIT | SA/KE/Nonce，派生 SK_* |
| 2 | IKE_AUTH | ID/Auth/TS，建立 IKE SA |
| 3 | (内嵌) Child SA | AUTH 中携带 ESP 提案与 TS |
| 4 | Informational | DPD、Delete、Rekey 通知 |

## 扩展

- `netlink/xfrm_handler.cpp`：补全 `XFRM_MSG_ALUSHA` / `XFRM_MSG_NEWPOLICY` 属性
- `ike_session.cpp`：响应方 IKE_SA_INIT 回复、加密载荷 (SK_e/SK_a)
- 证书认证：替换 PSK `AUTH` 载荷逻辑
