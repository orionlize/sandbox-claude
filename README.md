# sandbox-claude (`sc`)

轻量级跨平台（Linux + macOS）Claude Code 隔离沙盒 Wrapper（Rust 实现）。

无需 Docker Daemon，毫秒级启动，直接挂载当前工作目录，原生支持 Claude Pro/Max OAuth 登录，并内置**独立代理内核托管（`sing-box` / `mihomo` / `xray`）+ Linux 免 root 专属 `tun0` 虚拟网卡 + 宿主机网络波动紧急断网（Fail-Closed Kill-Switch）**。

## 核心特性

1. **轻量 OS 原生隔离（Linux + macOS）**
   - **Linux**：基于 `bubblewrap` (`bwrap --unshare-all --clearenv`) 隔离 Mount / PID / IPC / UTS / User / Net 命名空间，内置 Rust Loopback ↔ Unix Socket Relay（**无需额外安装 `socat`**）。
   - **macOS**：基于 `sandbox-exec` 动态生成 Seatbelt SBPL，整棵阻断宿主机 `$HOME` 与宿主机 Keychain，仅放行隔离家目录、当前工作区与受鉴权的本地 Gate 代理端口。
2. **`.claude` 多账号隔离与启动自由切换**
   - 始终与宿主机 `~/.claude` 彻底隔离，各账号凭证与会话互不干扰（支持多窗口同时登录不同账号并行运行）。
   - 支持登录任意多个账号：`sc login` 首次登录 `default`，已有已登录账号时再执行 `sc login` 或在 `sc` 内执行 `/login` 换登新账号会自动新增为新账号（按邮箱自动命名，保留原账号不被覆盖），也可用 `sc login work` 手动指定名称。
   - **启动即切换**：已存在 2 个及以上账号时，交互启动 `sc` 自动弹出账号选择菜单（回车即用默认账号）；也可通过 `sc -a <账号名>` / `sc --account <账号名>` 直接指定、`sc --pick-account` 手动选号、或 `sc account use <账号名>` 切换默认账号（可在 `config.toml` 配置 `account_prompt = "auto" | "always" | "never"`）。
   - 同时保留单沙盒独立模式（`--no-shared-claude` / `[claude] shared = false`）。
3. **独立网络层（多沙盒共用单一 TUN 出口 + Sidecar 独立代理内核 + 宿主机网络波动紧急断网）**
   - **所有沙盒共用单一网络出口（默认 `shared_egress = true`）**：首次启动 `sc` 时自动拉起一个后台共享出口守护进程（单份 `sing-box`/`mihomo`/`xray` Sidecar + 单份 Gate 代理 + 单份 Watchdog/Kill-Switch + Linux 单份共享 `tun0` 命名空间），开多个 Claude Code 窗口全部共用这一个 `tun0` 出口，省资源、毫秒级秒开、一键统一断网/恢复；各沙盒仍保持各自独立的 Mount（各自工作区）/ PID / IPC / UTS 隔离与零 Capabilities。
   - 沙盒内零直连外网；Gate 代理同时支持 **HTTP/CONNECT + SOCKS5** 双协议入口，完全忽略宿主机系统代理。
   - **统一配置目录（Linux + macOS 一致）**：所有配置与代理文件统一放在 **`~/.config/sandbox-claude/`**（主配置 `~/.config/sandbox-claude/config.toml`，代理配置 `~/.config/sandbox-claude/proxies/`）。
   - **独立 Sidecar 代理内核（Linux + macOS 通用）**：原生托管独立的 `sing-box` / `mihomo`（Clash）/ `xray` 实例，使用沙盒专属配置文件；默认开启自动净化（`sanitize_config = true`），**自动剥离宿主机 TUN、局域网端口与控制面板，改写为临时随机 `127.0.0.1:<port>` SOCKS5 入站**，绝不与宿主机代理冲突、绝不修改宿主机路由。
   - **Linux 免 root 沙盒专属共享 `tun0` 虚拟网卡（`--tun` / `stack = "tun"`）**：在独立 User + Network Namespace 中零 root 创建唯一共享 `tun0` 网卡与内置 Fake-DNS（`198.18.0.0/15`）+ 用户态 `smoltcp` 协议栈，每个沙盒通过 `setns()` 免 root 加入该 `tun0` 网络命名空间，透明接管所有 TCP/DNS 流量（含无视 `HTTP_PROXY` 的程序）；`bwrap` 进程仍以非 root UID、零 Capabilities 运行，宿主机完全看不到 `tun0`。
   - **启动强校验（Fail-Closed）**：未配置独立 TUN 出口（`stack = "tun"` + 独立代理/Sidecar/网卡）直接拒绝启动；每次启动 `sc` 前都会真实经由共享 `tun0`（Fake-DNS → `tun0` TCP → Gate → Sidecar）探测 `claude.ai:443` 的 TLS 握手连通性，不通则直接拦截不启动 Claude Code。
   - **Sidecar 自愈与无损热切换（不动 `tun0`）**：宿主机切换 Wi-Fi / 休眠唤醒后，若 Sidecar 代理内核（如 Hysteria2/QUIC/Mux）僵死或意外退出，`sc net resume` / 自动恢复 / `sc net reload` 会原地热重启 Sidecar 并原子替换 Gate 上游，**`tun0` 命名空间与运行中的 Claude Code 会话全程不断**；通过 `sc use` 切换代理也会直接热生效。
   - 内置 **Network Watchdog**：Linux 监听内核 **Netlink**、macOS 监听 **BSD `PF_ROUTE`**，叠加定时上游探活与可选出口 IP 锁定（`pin_egress_ip`）。
   - 宿主机网卡/路由一旦波动或出口 IP 漂移，毫秒级触发熔断并**仅切断共享沙盒出口（断开所有活跃代理连接并拒绝新连接），不会强行退出任何 Claude Code 进程**，保留当前会话上下文；默认 `auto` 模式待网络稳定 5 秒后自动验证并恢复联网（必要时自动热重启 Sidecar 适配新网卡 IP），也可手动执行 `sc net resume` 或切为 `manual` 模式。
4. **直接挂载工作目录 + 防逃逸加固**
   - 自动保护 `.git/hooks` 只读，屏蔽宿主机 `~/.ssh`、`~/.aws` 等敏感目录及环境变量。
5. **Linux 设备指纹隐藏与持久化虚拟设备画像（`[privacy]`，默认全开启）**
   - 每个账号池自动生成并持久化一份逼真、自洽的虚拟设备身份（`pools/<account>/device-profile.json`），既不暴露宿主机真实指纹，又保证同一账号跨会话设备画像稳定、多账号互不关联。
   - 通过 `bwrap` 内存直注（`--ro-bind-data`，零临时文件、不泄露宿主机路径）全量屏蔽/伪造：UTS `hostname`、虚拟 UID/GID (`1000`)、`/etc/machine-id`、`/var/lib/dbus/machine-id`、`/etc/hostname`、`/etc/hosts`、`/etc/passwd`、`/etc/group`、`/etc/subuid`、`/etc/subgid`、`/etc/fstab`、`/etc/crypttab`、`/etc/ssh`（空 tmpfs）、`/proc/sys/kernel/random/boot_id`、`/proc/cmdline`、`/proc/version`、`/proc/cpuinfo`（架构一致）、`/proc/meminfo`、`/proc/uptime`、时区与语言环境。
   - 隐藏 `SANDBOX_CLAUDE_*` 沙盒特征环境变量，默认将当前项目重映射为 `/workspace/<目录名>`、宿主机 `$HOME` 工具链重映射至 `/var/local/toolchains/`，彻底避免宿主机真实用户名泄露到 `PWD`/`PATH`。
   - 支持随时查看或轮换指定账号的虚拟设备画像：`sc account identity [账号名] [--rotate]`。

## 快速开始（极简用法）

```bash
# 1. 编译并安装到 ~/.local/bin（同时创建短命令 `sc`）
cargo build --release
./target/release/sandbox-claude install

# 2. 检查环境
sc doctor

# 3. 绑定沙盒专属代理（必需！默认自动开启 TUN 出口，自动识别 sing-box / mihomo / xray 并导入 ~/.config/sandbox-claude/proxies/）
sc use ~/sing-box.json              # 自动开启 tun0（macOS 自动走隔离双协议代理）
# 或：
sc use ~/mihomo.yaml
sc use ~/xray.json
sc use socks5h://127.0.0.1:10808    # 或直接用现成代理地址

# 也可直接把配置放到 ~/.config/sandbox-claude/proxies/ 后按短名切换：
sc use sing-box                     # 自动匹配 ~/.config/sandbox-claude/proxies/sing-box.json
sc use mihomo                       # 自动匹配 ~/.config/sandbox-claude/proxies/mihomo.yaml
sc use                              # 查看当前配置及已保存的代理列表
sc use off                          # 清除代理与 TUN（之后 `sc` 会拒绝启动直到重新配置）

# 4. OAuth 登录（支持自动新增多个隔离账号，绝不碰宿主机 ~/.claude）
sc login                            # 首次登录 default；再次运行登录不同账号会自动新增（不覆盖原账号）
sc login work                       # 手动命名并登录 work 账号
sc login personal --default         # 登录 personal 并设为默认账号
# 在 `sc` 的 Claude Code 里执行 `/login` 换登另一个账号，退出后也会自动保存为新账号并保留原账号！

# 查看/切换/重命名/删除已登录账号
sc account                          # 列出所有账号及登录状态（别名：sc accounts / sc acc）
sc account use work                 # 将默认账号切换为 work
sc account rename alice-corp work   # 重命名自动生成的账号名（别名：mv）
sc account rm personal              # 删除 personal 账号目录
sc account identity work            # 查看 work 账号的 Linux 虚拟设备画像
sc account identity work --rotate   # 轮换 work 账号的 Linux 虚拟设备画像

# 5. 以后每天直接启动（多账号时交互启动自动弹出选择菜单，回车用默认账号；所有参数原样透传给 claude）
sc
sc -a work                          # 直接使用 work 账号启动（跳过选择菜单）
sc -a personal -p "解释这个项目的结构"
sc --pick-account                   # 强制弹出账号选择菜单
sc --dangerously-skip-permissions

# 临时切一次代理（支持短名、文件路径或 URL，不改保存的配置）
sc --proxy mihomo
sc --proxy ~/xray.json --tun
sc --proxy socks5h://127.0.0.1:10808

# 单沙盒独立 .claude 模式
sc --no-shared-claude               # 当前项目独立 .claude 目录

# 共享出口守护进程管理、状态查询、热重载、手动紧急断网与恢复
sc net status                       # 查看共享 TUN 出口状态与已接入沙盒数
sc net reload                       # 热重载配置 / 热重启 Sidecar（不动 tun0，运行中的 Claude 不断线）
sc net cut                          # 一键切断所有沙盒网络（不退 Claude Code）
sc net resume                       # 一键恢复所有沙盒网络（Sidecar 僵死/退出时自动热重启自愈）
sc net up / down / restart          # 手动启停/重启共享出口（默认随 `sc` 自动拉起）

# 实时查看代理放行/拦截日志或熔断日志（默认持续刷新，加 --no-follow 仅打印后退出）
sc logs
sc logs --blocked
sc logs --killswitch
sc logs --no-follow -n 100
```

## 配置文件目录（`~/.config/sandbox-claude/`）

执行 `sc init` 会自动生成带完整中文注释的 `config.toml` 以及全套代理示例模板：

```text
~/.config/sandbox-claude/
├── config.toml                           # 带逐字段中文注释的主配置（Linux 与 macOS 统一路径）
└── proxies/                              # 沙盒专属代理配置目录（权限 0700）
    ├── sing-box.example.json             # sing-box 示例（VLESS-Reality / Hysteria2 / SS / Trojan）
    ├── sing-box-wireguard.example.json   # WireGuard 用户态出站示例（双端零 root）
    ├── mihomo.example.yaml               # mihomo / Clash Meta 示例
    └── xray.example.json                 # Xray 示例（VLESS-Reality / Trojan / SS）
```

`~/.config/sandbox-claude/config.toml` 示例：

```toml
[network]
mode = "strict"           # strict | dev | open
shared_egress = true      # 所有沙盒共用一个 TUN/Sidecar/Kill-Switch 出口
stack = "tun"             # Linux: "tun"(共享虚拟网卡) 或 "proxy"；macOS 自动使用共享双协议代理(HTTP+SOCKS5)

[network.sidecar]
enabled = true
engine = "sing-box"       # "sing-box" | "mihomo" | "clash" | "xray"
config = "~/.config/sandbox-claude/proxies/sing-box.json"
sanitize_config = true    # 自动去除宿主机 TUN/控制端口，注入临时 127.0.0.1 随机 SOCKS5 入站

[network.killswitch]
enabled = true
watch_host_network = true
recovery = "auto"         # 宿主机网络波动只断沙盒网，不退 Claude Code；网络稳定后自动恢复（也可改为 "manual"）

[privacy]
enabled = true            # Linux 设备指纹屏蔽 + 按账号持久化虚拟设备画像
mask_os_identity = true   # 伪造 hostname/UID/machine-id/boot_id/passwd/ssh/fstab 等
mask_hardware_info = true # 伪造 /proc/cpuinfo、/proc/meminfo、/proc/uptime
hide_sandbox_markers = true
virtual_workspace = true  # 工作区映射至 /workspace/<目录名>，避免泄露宿主机用户名
timezone = "UTC"
locale = "C.UTF-8"
```
