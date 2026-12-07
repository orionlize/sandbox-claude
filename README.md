# sandbox-claude（`sc`）

为 Claude Code 打造的轻量级 OS 原生沙盒 Wrapper（Rust 实现，单一二进制）。

在**不需要 Docker Daemon、不需要 root** 的前提下，把「OS 原生沙盒隔离 + 多账号 OAuth 凭证隔离 + 独立网络出口（共享 `tun0` + Sidecar 代理内核）+ 宿主机网络波动紧急熔断」融合成一条 `sc` 命令：毫秒级启动，直接在当前目录开工。

| 平台 | 状态 | 说明 |
| --- | --- | --- |
| **Linux** | ✅ 开发完成 | 日常可用：`bwrap` 隔离 + 免 root 共享 `tun0` + 设备指纹伪装 |
| **macOS** | 🚧 开发中 | Seatbelt 与 MicroVM（lima / vfkit）两条后端代码已写完，但尚未在 macOS 上编译与实机验证，详见 [macOS 开发进度](#macos-开发进度) |

---

## 项目背景

Claude Code 是一个能力很强的终端 Agent：它会读写项目文件、执行命令、访问网络。直接把它跑在宿主机上，会遇到几类问题：

1. **宿主机暴露面过大** —— 进程默认继承宿主机全部权限，`~/.ssh`、`~/.aws`、浏览器配置、系统 Keychain、其他代码仓都可见；`.git/hooks` 这类可写路径还可能成为逃逸口。
2. **多账号互相污染** —— Claude Pro/Max 走 OAuth 登录，凭证与会话都落在 `~/.claude`。想同时跑工作号、个人号或多个订阅，只能来回切换或手工改环境变量，还容易覆盖彼此的登录态。
3. **代理与沙盒互相打架** —— 访问 `claude.ai` 往往需要代理。只给 Claude Code 设 `HTTP_PROXY` 会有 DNS 泄漏、UDP/QUIC 绕过、忽视代理环境变量的程序直连等问题；而宿主机上的全局 TUN 代理又会劫持沙盒内的代理外连，形成"套娃"甚至断流。
4. **网络波动会打断会话** —— 切 Wi-Fi、休眠唤醒后，代理内核（尤其 QUIC / Hysteria2 / Mux）常常僵死。传统做法是重启整个容器，丢掉当前会话上下文。
5. **Docker 太重** —— 容器方案启动慢、需要 Daemon，挂载与凭证管理麻烦，也不便于"在当前目录直接开工"。

sandbox-claude 就是为解决这些问题而写的，设计上坚持四条原则：

- **Fail-Closed**：任何不确定都拒绝启动或拒绝放行，绝不降级为直连。
- **宿主机零可见、零改动**：不改宿主机路由、不碰宿主机 `~/.claude`、不需要 root，宿主机完全看不到沙盒的 `tun0`。
- **只断网、不杀进程**：网络异常时仅切断沙盒出口，Claude Code 进程与会话上下文保留。
- **单二进制多角色**：一个 `sandbox-claude` 通过隐藏子命令扮演共享出口守护进程、`tun0` 持有者、连通性探针、沙盒内中继等角色。

---

## 已完成的功能（Linux）

### 1. OS 原生沙盒隔离（`bubblewrap`）

- 启动参数（默认 TUN 路径）：`bwrap --unshare-all --unshare-user --disable-userns --share-net --cap-drop ALL --die-with-parent --clearenv --seccomp <fd>`。Mount / PID / IPC / UTS / User 命名空间各自独立、零 Capabilities；网络命名空间由 `setns()` 加入共享 `tun0`（见第 3 节）。
- **内核面加固（所有启动路径）**：`--disable-userns` 禁止沙盒内再建 user namespace（收掉 nf_tables、overlayfs 挂载等只有拿到命名空间内能力才可达的内核攻击面）。seccomp 过滤器（含 32 位兼容 ABI，x86_64 上整体拒绝 x32 调用）：拒绝 `TIOCSTI` / `TIOCLINUX`，防止沙盒往共享的宿主终端注入按键、在 `sc` 退出后由宿主 shell 执行（CVE-2017-5226 类逃逸）；拒绝 `keyctl` / `add_key` / `request_key`（内核密钥环不分命名空间，否则沙盒与宿主登录会话共享同一个 session keyring：Kerberos 票据、fscrypt / ecryptfs 密钥等）和 `syslog`（`dmesg` 会暴露真实主机名、磁盘 / 文件系统 UUID、硬件与 USB 设备）；拒绝 `bpf`、`perf_event_open`、`userfaultfd`（`EPERM`），io_uring 三个调用返回 `ENOSYS`（libuv 等会自动回退到普通系统调用）。无法过滤且内核允许 `TIOCSTI` 时拒绝启动。`sc doctor` 显示过滤器状态与相关宿主 sysctl（`dmesg_restrict`、`unprivileged_bpf_disabled`、`io_uring_disabled` 等，属于沙盒外的纵深防御）。
- **共享终端的残余面**：沙盒和宿主共用同一个终端，`TIOCSTI` 被拦后不能再往终端里塞按键，但沙盒输出的转义序列仍会原样交给你的终端模拟器处理。
  - **OSC 52**：可以改写系统剪贴板；部分终端还允许读取剪贴板，相当于把剪贴板内容交给沙盒。
  - **OSC 0 / 2、OSC 8**：前者改窗口标题，后者生成可点击的超链接，显示文字可以和实际地址不同。
  - **个别老式"回报"序列**：会把文字回显成终端输入，现代终端默认都已禁用。
  - 建议在终端或复用器里关闭 OSC 52 读取，最好连写入一起关。例如 tmux 可用 `set -g set-clipboard off`，kitty 默认读取剪贴板前会先询问，Alacritty 用 `terminal.osc52` 控制。`sc` 目前不做 PTY 过滤转发。
- **宿主机 `$HOME` 整体被空 tmpfs 覆盖**（`--tmpfs /home`），只 bind 隔离家目录：宿主机 `~/.ssh`、`~/.aws`、`~/.claude`、其他代码仓全部不可见。
- `/etc` 是全新 tmpfs + 白名单：只按需只读注入 CA 证书、`ld.so.cache`、`nsswitch.conf`、`resolv.conf`、`os-release` 等，再叠加伪造的身份文件（见第 5 节）。
- 工作区读写直挂（默认重映射为 `/workspace/<目录名>`）；`deny_workspace_paths` 中的文件替换为空只读文件、目录覆盖为空 tmpfs（条目必须是工作区内相对路径，途经符号链接则拒绝启动）。
- **Git 逃逸防护（`protect_git_hooks = true`）**：沙盒写入的 Git 配置（`core.fsmonitor` / `core.hooksPath` / `core.pager` / filter 驱动 / `!` 别名 / include…）、hooks（`post-index-change` 在普通 `git status` 时就会执行）、gitlink 或 `commondir` 重定向，都会在宿主机下一次 git 命令——往往是 shell 提示符或 IDE 自动执行的 `git status`——时运行。这对 Git 能到达的每个仓库都成立：顶层仓库、子模块（`.git/modules/**`，`git status` 会经索引里的 gitlink 自动进入）、链接工作树（`.git/worktrees/*`），以及嵌套 / 内嵌的仓库。防护分两层：
  - **启动前（挂载层阻止）**：顶层 `.git` 内部的一切——仓库本身、子模块 Git 目录、工作树管理目录，以及它们之间的每一级目录——都绑定为挂载点（挂载点无法被改名或删除，堵住"把目录整个改名再重建"的绕过）；其上 `config`、`hooks`、已存在的 `commondir` / `config.worktree` 只读，`.git/config` 里 include 到工作区内的文件也只读；缺失的 `hooks` 目录 / `config` 文件会先在宿主机上建好再只读挂载。`.git` 为 gitlink 文件时整文件只读。以上任一为符号链接直接拒绝启动（防止上一次会话借符号链接让启动器把宿主路径挂进沙盒）。沙盒内 `git commit` / `checkout` / 子模块 fetch 等正常可用；`git config` 写入、`git worktree remove/prune`、删除子模块 Git 目录会失败。
  - **退出后（审计并隔离）**：宿主侧重新扫描整个工作区（不跟随符号链接）和顶层索引里的 gitlink，找出本次会话新建或改动的 Git 元数据：嵌套仓库、gitlink 文件、内嵌裸仓库、新的 `commondir` / `config.worktree`、`core.hooksPath` 目录（如 `.husky/_`）里新增或改动的 hook、新出现的 include 目标。凡是可能执行命令的——配置里有白名单外的键或任何 include、非 `*.sample` 的 hook、指向非受保护 / 不干净 Git 目录的 `commondir` 或 gitlink——在 `sc` 把控制权交回 shell 之前重命名为 `*.sandbox-quarantine-<时间>` 并列出。待继续的 rebase / cherry-pick todo 里若有沙盒写入的 `exec` 步骤也会提示。会话前就存在且未被改动的嵌套仓库不受影响。
  - **局限**：会话进行期间新建的元数据只能靠退出后的审计处理，所以**会话运行时宿主机上在该工作区跑 git 的工具（IDE 的 Git 集成、其他终端的 git 提示符）可能先一步触发**；扫描超过 100 万个目录项或遇到不可读目录时会明确提示审计不完整。`sc` 被强制杀死（`SIGKILL`）时不会审计。macOS Seatbelt 按路径写保护顶层 `.git`，MicroVM 只挂载保护顶层 `.git`，二者都依赖同一套退出后审计覆盖子模块与嵌套仓库。
  - 仍需注意：工作区其他内容（`Makefile`、`package.json` scripts、`.husky/` 里的项目 hook 脚本、`.envrc`、`.vscode/`、项目内 `.claude/settings.json` hooks）同样由沙盒写入，在宿主机上执行前请当作不可信代码审阅。仓库配置若让 Git 运行工作区里的脚本（如 `core.fsmonitor = ./scripts/x`），那些脚本也属于此类。
- 环境变量 `--clearenv` 后按白名单重建：强制覆写 `HOME` / `USER` / `CLAUDE_CONFIG_DIR` / `XDG_*` / `TMPDIR` 与各包管理器缓存目录，强制剔除所有 `*_PROXY` 变量，注入 `DISABLE_AUTOUPDATER=1`。
- 启动参数经 memfd 以 `bwrap --args` 传入，沙盒内 `/proc/1/cmdline` 不泄露宿主机路径与用户名（但见第 5 节关于 `/proc/self/mountinfo` 的限制）。
- 内置 Rust 异步中继（loopback TCP ↔ Unix Socket），L7 Proxy 模式下也无需额外安装 `socat`。

### 2. 多账号 `.claude` 隔离与启动即切换

- 始终与宿主机 `~/.claude` 彻底隔离。每个账号一个池目录 `pools/<账号>/home/.claude`（0700），凭证文件 0600，可多窗口同时登录不同账号并行运行。
- **登录不覆盖**：`sc login` 首次登录 `default`；默认账号已登录时再次执行 `sc login`（或在 `sc` 会话内 `/login` 换登）会走暂存目录登录，结束后按 `accountUuid` / 邮箱对账——是新号就按邮箱自动命名新增账号，是老号就刷新凭证，原账号永不被覆盖（会话内换登还会把原账号目录还原为启动前的内存快照）。
- **启动即切换**：存在 2 个及以上账号时，交互启动 `sc` 自动弹出账号选择菜单（回车即用默认账号）；也可用 `sc -a <账号名>`、`sc --pick-account`、`sc account use <账号名>`，或在 `config.toml` 里配置 `account_prompt = "auto" | "always" | "never"`。
- 保留单沙盒独立模式：`[claude] shared = false` 时每个项目目录独立一份 `.claude`。
- ⚠️ 共享账号池意味着同一账号下的所有项目共用一份**可写**的沙盒 HOME：`~/.claude/settings.json`（hooks）、`CLAUDE.md`、自定义命令以及 shell 启动文件（claude 经登录 shell 启动，会加载它们）。一个恶意仓库可借此持久化并影响该账号下之后打开的所有项目。处理不可信仓库时请用独立账号池或 `shared = false`。
- 初始化账号目录时自动在隔离 `.claude/settings.json` 写入 `{"sandbox": {"enabled": false}}`，避免 Claude Code 内置沙盒与外层 `bwrap` 嵌套冲突。

### 3. 独立网络层（核心）

#### 3.1 多沙盒共用单一出口

> ⚠️ 共用出口即共用同一个网络命名空间：所有沙盒（包括不同账号）的 `127.0.0.1` 监听端口与 abstract Unix socket 互相可达（开发服务器、调试端口、MCP / IDE websocket 等）。需要账号或项目间网络隔离时设 `[network] shared_egress = false`，每个会话独立一份 `tun0`；检测到其他账号的会话在运行时，启动会给出提示。

首次启动 `sc` 自动拉起后台共享出口守护进程 `__net-daemon`（`flock` 防重入 + `[network]` 配置指纹）：**单份 `tun0` + 单份 Sidecar + 单份 Gate + 单份 Kill-Switch**。开多个 Claude Code 窗口全部共用这一个出口，省资源、秒开、可一键统一断网 / 热重载；各沙盒仍保持独立的 Mount（各自工作区）/ PID / IPC / UTS 隔离。

> 守护进程空闲时**不会自动退出**，需用 `sc net down` 停止。

#### 3.2 免 root 共享 `tun0` + Fake-DNS + 用户态协议栈

- 在**单线程**状态下 `unshare(CLONE_NEWUSER | CLONE_NEWNET)`，把私有 userns 内的 UID/GID 0 映射到宿主机当前普通用户（仅在该私有命名空间内拥有 `CAP_NET_ADMIN`，对宿主机零权限），再用裸 ioctl 配置 `tun0`（默认 `10.200.0.2/24`、MTU 1500、默认路由 `0.0.0.0/0`），全程不需要 root，也不依赖 `ip` / `ifconfig`。
- `netstack-smoltcp` 用户态 TCP/IP 栈 + 四个异步数据泵，把 `tun0` 上的原始 L3 报文转成带**原始域名**的 L7 代理连接，透明接管沙盒内所有 TCP / DNS 流量（含无视 `HTTP_PROXY` 的程序）。
- **内置 Fake-DNS**（`10.200.0.1:53`）：只应答 UDP:53（其余 UDP 静默丢弃，Fail-Closed）；A 记录从 `198.18.0.0/15` 分配 Fake-IP（TTL 60s），AAAA / HTTPS 返回空 NOERROR 促使客户端立即走 IPv4；出站 TCP 用 Fake-IP 反查还原真实域名，以 SOCKS5 `ATYP=DOMAINNAME` 交给 Gate——既保留透明 L3 拦截，又让 Gate 能做域名级白名单与审计。

#### 3.3 Gate 双协议代理与四道关卡

同一监听套接字按首字节自动识别协议（`0x05` → SOCKS5，否则 HTTP / HTTP CONNECT）。每条连接依次通过：

| 顺序 | 关卡 | 拦截结果 |
| --- | --- | --- |
| ① | Kill-Switch 熔断状态检查 | HTTP `503` / SOCKS5 `0x03`，日志 `KILLSWITCH` |
| ② | 域名策略（`mode` + `allow_domains`，支持 `*.example.com`）与 IP 字面量策略。默认 `mode = "open"` + `allow_ip_literals = true`：所有外部网站直接放行；需要白名单时改为 `"strict"` / `"dev"` | HTTP `403` / SOCKS5 `0x02`，日志 `BLOCKED` |
| ③ | 向熔断器注册连接（熔断期间直接失败） | — |
| ④ | 上游拨号 + 私网 / 特殊地址拦截（RFC1918、回环、链路本地、`169.254.169.254`、CGNAT、IPv6 ULA 等，防 SSRF） | `BLOCKED` / `UPSTREAM_ERR` |

- Linux 下 Gate 是权限 0600 的 Unix Socket（`shared-proxy.sock`）：TUN 模式下由宿主机侧的 `tun0` 持有者接入（沙盒进程接触不到该套接字），L7 Proxy 模式下才 bind-mount 进沙盒；macOS 走带 24 位随机 token 鉴权的本地 TCP。
- 审计日志按天滚动：`logs/egress-YYYYMMDD.log`，动作分为 `ALLOWED` / `BLOCKED` / `KILLSWITCH` / `UPSTREAM_ERR`（上游代理本身故障，计入熔断）/ `DIAL_ERR`（单个目标连不上，不计入熔断）。

#### 3.4 Sidecar 独立代理内核（自动净化 + 绕过宿主机 TUN）

- 原生托管独立的 `sing-box` / `mihomo`（Clash）/ `xray` 实例，按配置文件自动识别引擎；使用沙盒专属配置，绝不与宿主机代理冲突、绝不修改宿主机路由。
- **配置净化（`sanitize_config = true`，默认开启）**：最小化提取重构——丢弃原 `inbounds`、宿主机 TUN、局域网监听、控制面板 API、DNS 与规则集，注入一个临时随机 `127.0.0.1:<port>` SOCKS5 入站，并且每次启动都生成一对随机用户名 / 密码（只有 Gate 知道，日志、状态和标签里一律不显示），本机其他进程或其他用户扫到端口也借不了出口；链式代理（`detour` / `dialer-proxy` / `dialerProxy`）也能精准定位最终落地节点。直接拿 v2rayN / Clash Verge / Hiddify 导出的完整配置即可运行。
- **绝不直连**：净化后的配置不会把沙盒流量直接发出去。
  - 最终路由是 `direct` / `DIRECT` / `freedom`（或 mihomo 的 `type: direct` 节点），或者 xray 配置里根本没有代理出站时，直接拒绝启动。
  - 最终路由能到达的 selector / urltest / proxy-group 里的直连成员会被剔除并提示。原因：缓存的选择随 `cache_file` 一起被丢掉后，selector 会回到第一个成员；urltest 按延迟挑，直连通常最快。剔除后分组为空则拒绝启动。
  - mihomo 的 provider / `include-all` / `filter` 分组成员要到运行时才知道，分组为空时 mihomo 会走 `COMPATIBLE`（即 DIRECT），这一点无法静态排除，启动时会给出警告；建议在这类分组里至少放一个固定节点。
  - `sanitize_config = false` 时原样使用你的配置，不做这项检查。
- **绕过宿主机全局 TUN（`bypass_host_tun = true`）**：把 Sidecar 出站绑定到宿主机物理网卡 IP（sing-box `inet4_bind_address`、xray `sendThrough`），宿主机怎么切代理都不会"套娃"。
- **自愈与无损热切换**：Sidecar 僵死 / 退出或配置变更时，用新随机端口拉起新实例并原子替换 Gate 上游，再优雅关闭旧实例——**`tun0` 命名空间与运行中的 Claude Code 会话全程不断**。`sc use` 切换代理、`sc net reload` 均直接热生效。

#### 3.5 启动强门禁（Fail-Closed）

启动 `sc` 必须同时满足，否则直接拒绝启动：

1. `network.stack = "tun"`，且已配置独立出口（Sidecar 配置文件 / `upstream` / `bind_interface` 至少一项）；
2. Linux 上 `/dev/net/tun` 可用；
3. **端到端预检通过**：真实走一遍 `Fake-DNS → tun0 → Gate → Sidecar`，对 `claude.ai:443`（可配置）发送手写 TLS 1.2/1.3 ClientHello 并校验 ServerHello，不通则不启动 Claude Code。

#### 3.6 Network Watchdog 与 Kill-Switch（只断网、不杀进程）

| 触发条件 | 说明 |
| --- | --- |
| 宿主机网卡 / IP / 路由变动 | Linux 监听内核 **Netlink**（`NETLINK_ROUTE`），毫秒级通知 |
| 上游连续失败 ≥ `max_consecutive_failures`（默认 2） | ① Gate 连不上上游代理、SOCKS 握手 / 认证失败（单个目标被拒、超时、解析失败**不计入**：目标由沙盒决定，计入的话任何沙盒连两次关闭端口就能让所有会话断网）；② 端到端探活：经上游向 `probe_target`（默认 `api.anthropic.com:443`）发 TLS ClientHello 并校验 ServerHello，健康时每 `max(probe_interval_sec, 30)` 秒一次，失败后按 `probe_interval_sec` 加密重试；开启 `pin_egress_ip` 时改为每个间隔查询一次出口 IP |
| Sidecar 进程意外退出 | Watchdog 巡检 |
| 出口 IP 漂移 | 需开启 `pin_egress_ip` |
| 启动初始校验失败 | Fail-Closed 直接熔断 |
| 手动 `sc net cut` | 一键紧急断网 |

- 熔断时 `trip()` 立即向所有已注册连接广播取消信号，毫秒级双向关闭全部活跃隧道并拒绝新连接；**不向任何 Claude Code / `bwrap` 进程发信号**，会话上下文完整保留。
- 恢复：`recovery = "auto"`（默认）在网络静默 `cooldown_sec`（默认 5 秒）后自动探活恢复，必要时自动热重启 Sidecar 适配新网卡 IP；`recovery = "manual"` 需手动 `sc net resume`。启动校验、自动恢复和 `sc net resume` 用的都是同一个端到端探活（TLS ServerHello 或出口 IP 查询），`probe_target` 留空且未开 `pin_egress_ip` 时则不做校验。
- 为什么不能只连 TCP：xray 的 SOCKS 入站在连上远端之前就回 CONNECT 成功，vless / trojan / shadowsocks 等协议也不会把远端拨号结果传回来，所以经 Sidecar 拨通 TCP 说明不了任何问题，必须等到目标服务器自己的应答。
- Netlink 降噪：忽略容器与虚拟网卡（`lo`、`veth*`、`docker*`、`br-*`、`cni*`、`podman*`、`virbr*`、`vnet*`、`lxc*`、`incus*`、`cali*`、`flannel*`、`cilium*`、`vboxnet*`、`vmnet*`）的 link / address / route 抖动，并忽略 `UP/RUNNING/LOWER_UP` 状态未变的 `RTM_NEWLINK`（如 Wi-Fi 扫描）。

#### 3.7 与宿主机网络的边界 & 端口转发

- **沙盒 → 宿主机**：始终隔离。Gate 拨号前拦截回环、RFC1918 私网、链路本地、云元数据、`0.0.0.0/8`、`198.18.0.0/15`、IPv4-mapped/compatible IPv6、NAT64 等地址以及 `localhost` / `*.localhost`（`block_private_ips = true`）；本地直连 / `socks5://` 解析结果会拦截，`socks5h://`（含 Sidecar）与 `http://` 上游的远端 DNS 解析结果则取决于远端代理服务器自身 ACL。
- **宿主机 → 沙盒**：沙盒运行在独立网络命名空间里，内部监听的端口（开发服务器、调试端口等）只有**被转发后**宿主机才能访问。转发能力默认开启，但默认**不转发任何端口**。

```toml
[network.port_forward]
enabled = true                    # 默认 true；false = 彻底关闭转发能力
ports = []                        # 默认为空；例如 ["3000", "8080:5173"]（宿主端口:沙盒端口），随 sc / sc shell 会话自动转发
bind = "127.0.0.1"                # "0.0.0.0" 会暴露给局域网
```

- 持有网络命名空间的进程（共享模式的 `__tun-holder`、独立模式的 `__tun-exec`）会在进入沙盒网络命名空间**之前**于 `run/`（0700，从不挂进 TUN 沙盒）绑定 0600 转发套接字（归属宿主 netns，因此在沙盒内 `/proc/net/unix` 不可见、不泄露宿主机路径）；宿主机侧监听 `bind:<宿主端口>`，每条连接转到沙盒内 `127.0.0.1:<沙盒端口>`（回落 `[::1]`）。`enabled = false` 时这个套接字根本不存在。方向只有宿主机 → 沙盒，沙盒内代码用不到它。
- `enabled` 属于共享出口守护进程的配置：修改后需关闭所有会话再 `sc net restart`。`ports` / `bind` 只影响各会话自己的宿主侧监听，改了不用重启守护进程，新会话直接生效。
- 临时转发：`sc port forward 3000 [8080:5173 …]`，前台运行到 Ctrl-C；有多个独立会话时用 `--session <PID>` 指定。查看沙盒内监听端口：`sc port ls`。
- 共享出口下所有沙盒共用同一个网络命名空间，转发到的是这个命名空间里的端口。

### 4. 工作区、挂载与开发体验

- **任意目录挂载（`[[filesystem.mounts]]`，默认一条都没有）**：每条可指定 `host`（支持 `~/` 与 `$VAR` / `${VAR}` 展开）、`guest`（`~/` = 沙盒 HOME，留空 = 与宿主机同路径）、`mode`（`ro` / `rw`）与 `enabled`。宿主机路径不存在时告警并跳过；挂到 `/usr`、`/etc`、`/proc`、`/run`、沙盒 HOME 根、`~/.claude`、工作区等会破坏沙盒的路径直接拒绝启动；会暴露 `~/.claude`、数据根目录或整个宿主 HOME 时启动告警。
- **工具链只读挂载 + `PATH` 重建**：按宿主 `$PATH` 顺序重建沙盒 `PATH`——系统根下可见的条目原样保留；宿主 `$HOME` / `/run/user` 下的条目自动只读挂载并映射到 `/var/local/toolchains/...`（不泄露真实用户名）；沙盒内不可达的条目直接丢弃，不留悬空项；最后追加沙盒 HOME 的 `~/.local/bin`、`~/.cargo/bin`、`~/.bun/bin`、`$GOPATH/bin`、`~/bin`。
  > ⚠️ 工具链是**整目录只读挂载，不做任何过滤**：目录里有什么，沙盒就能读到什么。自动发现的是 `~/.cargo/bin`、`~/.rustup`、`~/.local/share/pnpm`、`~/.local/share/fnm`、`~/.nvm`、`~/.pyenv`、`~/.local/share/uv`、`~/.volta`、`~/go/bin`，外加宿主 `PATH` 里位于 HOME / `/run/user` 下的目录（例如 `~/.local/bin`）。`~/.cargo` 只挂 `bin/`，`credentials.toml` 不会进沙盒；`~/.npmrc` 这类直接放在 HOME 下的文件也不会。
  >
  > 以下目录即使出现在 `PATH` 里也**一律跳过并告警**：宿主 HOME 本身或包含它的目录；包含数据根目录、`~/.ssh`、`~/.gnupg`、`~/.claude`、云凭据（`~/.aws` / `~/.azure` / `~/.kube` / `~/.config/gcloud` / `~/.config/gh`）、浏览器配置或密钥环的目录；`/run/user/<uid>` 本身；以及直接含有 Unix socket 的目录（socket 透过只读挂载照样能连，会话总线 / ssh-agent / gpg-agent 都是沙盒逃逸口）。
  >
  > 开启 `[privacy] virtual_workspace` 时，`filesystem.extra_ro_binds` 和 npm 安装版 Claude Code 的 `node_modules` 仍按宿主原路径挂载，沙盒里能看到真实的家目录路径（含用户名），启动时会告警；前者请改用带 `guest` 路径的 `[[filesystem.mounts]]`，后者请改用原生安装器。
- **跟随系统 shell（`[sandbox] shell = "auto"`）**：沙盒 shell 取宿主当前用户的登录 shell（读 `/etc/passwd`），不可达时回退 `/bin/bash` → `/bin/sh`，也可写绝对路径强制指定。`sc shell` 直接启动它；`sc` 会话由它以**登录 shell** 启动 claude（`<shell> -l -c "exec '<claude>' …"`），先加载用户 profile 再 `exec` 交出 TTY、信号与退出码。
- **自定义语言与时区（`[sandbox] locale` / `timezone`）**：与 `[privacy]` 完全解耦，不配置就继承宿主机。语言注入 `LANG` / `LC_ALL` / `LC_CTYPE`（接受 `zh_CN.UTF-8` 或 `zh-CN` / `en` 等简写），时区注入 `TZ`（任意 IANA 名称）并改写 `/etc/localtime` 与 `/etc/timezone`；值非法直接拒绝启动，`sc doctor` 显示最终取值、来源与宿主机可用性。
- `sc shell` 进入与 `sc` 完全相同的沙盒环境（同样的挂载、网络出口与账号目录）。

### 5. 设备指纹隐藏与持久化虚拟设备画像（`[privacy]`，默认全开）

- 每个账号池自动生成并持久化一份虚拟设备身份 `pools/<账号>/device-profile.json`（0600）：hostname、用户名、UID/GID `1000`、`machine-id`、`boot_id`、根分区 UUID（MAC、CPU 型号 / 核数 / 内存仅用于 macOS MicroVM 的规格，Linux `IFF_TUN` 为纯三层设备无 MAC）。同一账号跨会话画像稳定，多账号互不关联；宿主机重启后 `boot_id` 也会换新（和真机一样），而不是一个永远不变的 `boot_id`。
- **原则：只伪造沙盒里没有别的途径能核对的值，系统调用本来就能读到的值保持真实。** 自相矛盾的伪造（比如 `/proc/meminfo` 说 64 GiB、`sysinfo(2)` 说 16 GiB）本身就是比真实值更强的指纹。
- 沙盒内通过 `bwrap --ro-bind-data` **内存直注**（零临时文件、不泄露宿主机路径）屏蔽 / 伪造：UTS `hostname`、虚拟 UID/GID、`/etc/machine-id`、`/var/lib/dbus/machine-id`、`/etc/hostname`、`/etc/hosts`、`/etc/passwd`、`/etc/group`、`/etc/subuid`、`/etc/subgid`、`/etc/fstab`（文件系统类型 / btrfs 子卷与 mountinfo 一致）、`/etc/crypttab`、`/proc/sys/kernel/random/boot_id`、`/proc/sys/kernel/domainname`、`/proc/keys`、`/proc/key-users`；`/proc/version` 与 `/proc/cmdline` 按**真实运行的内核**（`uname -r` 无法伪造）生成，只替换编译者 `user@host` 和根分区 UUID。
- 隐藏硬件与宿主清单（`mask_hardware_info`）：`/proc/asound`、`/proc/bus`（输入设备名会直接暴露机型，如 `MacBookPro17,1 Touch Bar`）、`/proc/driver`、`/proc/dynamic_debug`、`/proc/fs`、`/proc/irq`、`/proc/pressure`、`/proc/scsi`、`/proc/acpi`、`/proc/sys/fs/binfmt_misc`、`/proc/tty` 以及 `/usr/lib/firmware`（含 merged-`/usr` 的 `/lib/firmware`）、`/usr/lib/modules`、`/usr/share/applications`、`/usr/local/share/applications` 盖上空的只读 tmpfs；`/proc/modules`、`kallsyms`、`config.gz`、`bootconfig`、`iomem`、`ioports`、`misc`、`fb`、`consoles`、`mtd`、`timer_list`、`sched_debug`、`schedstat`、`locks`、`crypto`、`softirqs`、`cgroups`、`swaps`、`devices`、`mdstat`、`filesystems`、`loadavg` 置空或中性化，`/proc/interrupts` 只留 CPU 表头；`/proc/partitions`、`/proc/diskstats` 只保留可见挂载背后的设备（及其父盘），其余分区布局（如 Apple Silicon 的 iBoot / macOS / 恢复分区）不再可见。
- **不伪造**：CPU 型号与核数（`MIDR_EL1` / `CPUID`、`sched_getaffinity` 能读到真实值）、内存总量（`sysinfo(2)`、`sysconf(_SC_PHYS_PAGES)`）、uptime（`CLOCK_BOOTTIME`、`/proc/stat` 的 `btime`）、内核版本（`uname(2)`）。这些熵很低，但自编内核的 release 字符串比较少见，介意的话换发行版内核。
- 隐藏沙盒特征：不注入 `SANDBOX_CLAUDE_*` 环境变量，内部入口挂到中性路径 `/run/bin/...`；当前项目重映射为 `/workspace/<目录名>`、宿主机 `$HOME` 工具链重映射至 `/var/local/toolchains/`，避免宿主机真实用户名出现在 `PWD` / `PATH`。
- 随时查看或轮换：`sc account identity [账号名] [--rotate]`。
- **轮换后自动迁移沙盒 HOME 引用**：虚拟用户名一变，沙盒 HOME 的挂载点就从 `/home/<旧用户>` 变成 `/home/<新用户>`，而沙盒里装过的东西仍指向旧路径（例如 Claude Code 安装器留下的绝对符号链接 `~/.local/bin/claude -> /home/adam/.local/share/claude/versions/…`），新用户会看到悬空链接、什么都访问不了。轮换时（以及每次启动沙盒时）会自动把沙盒 HOME 内指向旧 guest HOME 的绝对符号链接与纯文本配置/状态文件重写到新 guest HOME。已应用的 guest HOME 记录在 `pools/<账号>/guest-home.state`，一致时零开销跳过。二进制 / >4 MiB 文件、`.git` 目录以及把旧路径编码进**文件名**的缓存条目（如 nvim 的 `%2fhome%2f…luac`）不改动，会自行重建。
- 未伪造：`/etc/os-release`（宿主文件只读）、DMI / SMBIOS（沙盒里本来就没有 `/sys`）。
- ⚠️ **`statfs(2)` 的 `f_fsid`**：btrfs / ext4 的 `f_fsid` 由真实文件系统 UUID 推导而来，`stat -f /usr` 就能读到，而且在不重新格式化的前提下一直不变。这同样是内核行为，`bwrap` 改写不了。
- ⚠️ **`/proc/self/mountinfo` 会暴露绑定挂载的源路径**：显示的是源目录在其所在文件系统内的路径（如 btrfs 上的 `/@home/<真实用户名>/...`），与挂到哪、中间转绑几次无关。`/workspace/<名>` 与 `/var/local/toolchains` 的重映射只隐藏 `PWD` / `PATH`，挡不住读 mountinfo。`sc doctor` 的 `Mountinfo paths` 一项会列出当前目录启动时所有暴露宿主用户的挂载源；开启设备隐私时启动也会提示一行。这是内核行为，沙盒内无法屏蔽或改写；只有挂载源（解析符号链接后）本身不在 `$HOME` 下、不含用户名时才不会暴露。

### 6. 运维与可观测

- `sc doctor`：检查 OS / 架构、配置文件、代理目录、`.claude` 作用域与账号、沙盒语言 / 时区、生效挂载、沙盒后端（`bwrap`）、`/dev/net/tun`、设备隐私开关、`claude` 可执行文件、独立出口配置、已安装的 Sidecar 内核与 Sidecar 配置（任一项不通过则退出码为 1）。
- `sc sandbox list | info | rm`：统一管理所有沙盒作用域——shared 账号池 `shared:<pool>`（`pools/<pool>/home`）与 isolated 单项目沙盒 `isolated:<id>`（`sandboxes/<id>/home`）。`list` 给出作用域、类型、虚拟用户名、占用大小、最近使用、是否有活跃会话与所属工作区（已不存在的工作区标记为 `(gone)`；`--json` 机器可读）；`info` 展开路径、占用、虚拟设备画像、生效 guest `$HOME`、残留的旧 guest HOME 引用、Claude 账号登录状态与活跃会话；`rm` 只接受 `pools/` 与 `sandboxes/` 的直接子目录（拒绝符号链接与隐藏 staging 目录），作用域仍有会话在用时默认拒绝（`--force` 覆盖），且从不删除账号：`shared:<pool>` 只重置沙盒环境、保留登录 / settings.json / 会话与输入历史，`isolated:<id>` 删除前先把其中的登录保存为账号；macOS MicroVM 还会顺带 `limactl delete` 对应实例。`sc login` 或 `sc sandbox` 中途被强杀留下的隐藏临时目录会在下次运行这两类命令时自动清理。作用域 ↔ 工作区记录在 `<作用域>/sandbox.json`，活跃会话登记在 `run/session-<pid>.json`（退出即删，进程已死则自动清理）。
- `sc net status | up | down | reload | restart | cut | resume`：共享出口状态查询、启停、热重载、紧急断网与恢复。
- `sc port ls | forward <端口>…`：列出沙盒内监听端口、把沙盒端口转发到宿主机（见 3.7）。
- `sc logs [--blocked] [--killswitch] [-n N] [--no-follow]`：实时查看放行 / 拦截 / 熔断日志（默认持续跟随）。
- `sc init [--force]`：生成带逐字段中文注释的 `config.toml` 与全套代理示例模板。
- `sc install [--dir]`：把二进制安装到 `~/.local/bin` 并创建短命令 `sc`。

---

## 架构概览

```text
┌─ 沙盒 #1 … #N（各自独立 Mount / PID / IPC / UTS，零 Capabilities）
│   Claude Code ──► tun0 (10.200.0.2/24, 默认路由 0.0.0.0/0)
│   Fake-DNS 10.200.0.1:53  ──  A 记录 → 198.18.0.0/15 Fake-IP
└──────────────────────────┼────────────────────────────────────────────
                           ▼
   共享出口守护进程 __net-daemon（单实例，flock 防重入 + 配置指纹）
   __tun-holder：私有 userns + netns，netstack-smoltcp 用户态协议栈
                           │  Fake-IP 反查 → 还原域名（SOCKS5 ATYP=DOMAINNAME）
                           ▼
   Gate 代理（shared-proxy.sock, 0600；HTTP/CONNECT + SOCKS5）
     ① Kill-Switch 熔断检查      ② 域名白名单 / 禁 IP 字面量
     ③ 注册连接（可被毫秒级切断） ④ 上游拨号 + 私网 SSRF 拦截
                           ▼
   Sidecar 独立代理内核（sing-box / mihomo / xray）
     净化配置 + 随机 127.0.0.1 端口 + 绑定物理网卡 IP（绕过宿主 TUN）
                           ▼
   宿主机物理网卡 ──► 代理服务器 ──► claude.ai / api.anthropic.com

   Watchdog（Netlink / PF_ROUTE）+ Kill-Switch 贯穿 Gate 全链路
   控制面 daemon-ctl.sock（JSON-Lines RPC）驱动 sc net 全套命令
```

完整原理、时序与交互演示见 [`sandbox-architecture.html`](./sandbox-architecture.html)。

---

## 目录布局

```text
~/.config/sandbox-claude/            # 配置目录（Linux 与 macOS 统一）
├── config.toml                      # 主配置（sc init 生成，逐字段中文注释）
└── proxies/                         # 沙盒专属代理配置（0700，文件 0600）
    ├── sing-box.example.json
    ├── sing-box-wireguard.example.json
    ├── mihomo.example.yaml
    └── xray.example.json

~/.local/share/sandbox-claude/       # 数据与运行时目录（可用 $SANDBOX_CLAUDE_DATA_DIR 覆盖）
├── pools/<账号>/home/.claude/        # 多账号隔离池（永不碰宿主机 ~/.claude）
├── pools/<账号>/device-profile.json  # 该账号的虚拟设备画像
├── pools/<账号>/guest-home.state     # 沙盒 HOME 内容已对齐的 guest $HOME（迁移用）
├── pools/<账号>/sandbox.json         # 该作用域最近一次启动的工作区 / 首次与最近使用时间
├── sandboxes/<name-hash>/home/       # [claude] shared = false 时的单项目独立模式
├── run/                             # 控制与数据套接字（0700）
│   ├── daemon.pid / daemon.lock / daemon-ctl.sock
│   ├── shared-proxy.sock            # Linux 共享 Gate UDS
│   ├── client-<pid>.pid             # 活跃沙盒引用计数
│   └── session-<pid>.json           # 活跃会话登记（PID / 作用域 / 工作区），退出即删
└── logs/                            # daemon.log / sidecar-*.log
    ├── egress-YYYYMMDD.log          # 每日滚动放行 / 拦截日志
    └── killswitch-YYYYMMDD.log      # 每日滚动熔断 / 恢复日志
```

---

## 快速开始

### 依赖

- Linux（内核支持非特权 user namespace，且 `/dev/net/tun` 可用）
- [`bubblewrap`](https://github.com/containers/bubblewrap)（`bwrap`）
- 宿主机已安装 `claude`（在 `PATH` 中，或用 `[claude] binary` 指定；`sc shell` 不需要）
- 一个独立代理出口：`sing-box` / `mihomo` / `clash` / `xray` 任一内核 + 配置文件，或现成的 `socks5h://` / `http://` 上游地址
- 编译需要 Rust 1.85+（edition 2024）

### 步骤

```bash
# 1. 编译并安装（同时创建短命令 sc）
cargo build --release
./target/release/sandbox-claude install

# 2. 生成配置与代理示例模板，并检查环境
sc init
sc doctor

# 3. 绑定沙盒专属代理（必需！自动识别引擎、导入配置、开启 tun 出口）
sc use ~/sing-box.json              # 或 mihomo.yaml / xray.json
sc use socks5h://127.0.0.1:10808    # 或直接用现成代理地址
# 也可以把配置放进 ~/.config/sandbox-claude/proxies/ 后按短名切换：
sc use sing-box

# 4. OAuth 登录（隔离在沙盒内，绝不碰宿主机 ~/.claude）
sc login                            # 首次登录 default；再次运行登录其他账号会自动新增
sc login work                       # 手动命名
sc login personal --default         # 登录并设为默认账号

# 5. 日常启动（多账号时交互启动自动弹选号菜单，回车用默认账号；其余参数原样透传给 claude）
sc
sc -a work
sc -a personal -p "解释这个项目的结构"
sc --pick-account
sc --dangerously-skip-permissions
```

---

## 命令速查

```bash
# 代理与出口
sc use                              # 查看当前配置与已保存的代理列表
sc use <短名 | 文件路径 | URL>        # 切换代理（热生效，不动 tun0）
sc use off                          # 清除代理与 TUN（之后 sc 会拒绝启动，直到重新配置）
sc --proxy <短名 | 文件路径 | URL>    # 仅本次会话临时切换（独立出口，不改保存的配置）

# 账号
sc account                          # 列出所有账号及登录状态（别名：accounts / acc）
sc account use work                 # 切换默认账号（别名：switch / default）
sc account current                  # 显示当前默认账号
sc account rename alice-corp work   # 重命名（别名：mv）
sc account rm personal              # 删除账号目录（别名：delete）
sc account identity work            # 查看虚拟设备画像（别名：id / device）
sc account identity work --rotate   # 轮换虚拟设备画像

# 沙盒作用域管理（shared:<账号池> 与 isolated:<id> 统一管理）
sc sandbox                           # 列出所有沙盒作用域（别名：sandboxes / sb）
sc sandbox list --json               # 机器可读输出
sc sandbox info shared:default       # 详情：路径 / 占用 / 虚拟身份 / 残留旧引用 / 活跃会话
sc sandbox info ~/projects/my-app    # 也可直接给工作区路径（定位其 isolated 沙盒）
sc sandbox rm isolated:my-app-1a2b3c4d   # 删除 isolated 沙盒；其中的 Claude 登录先保存为账号（已有同一账号则只合并会话历史）
sc sandbox rm shared:default         # 重置账号池的沙盒环境：清空 HOME / 缓存 / 虚拟设备身份，保留账号（登录、settings.json、会话与输入历史）

# 共享出口守护进程
sc net status                       # 共享 TUN 出口状态与已接入沙盒数
sc net reload                       # 热重载配置 / 热重启 Sidecar（不动 tun0，会话不断线）
sc net cut                          # 紧急切断所有沙盒网络（不退出 Claude Code）
sc net resume                       # 恢复联网（Sidecar 僵死 / 退出时自动热重启自愈）
sc net up | down | restart          # 手动启停 / 重启共享出口（默认随 sc 自动拉起）

# 日志
sc logs                             # 实时跟随放行 / 拦截日志
sc logs --blocked                   # 只看拦截
sc logs --killswitch                # 只看熔断 / 恢复事件
sc logs --no-follow -n 100          # 打印最近 100 行后退出

# 沙盒内 shell
sc shell                            # 在完全相同的沙盒环境里开一个交互 shell
```

> 除 `--proxy` / `-a` / `--pick-account` 与全局 `--config <路径>` 外，其余运行参数只在 `config.toml` 里配置。旧的命令行开关（`--tun` / `--net` / `--upstream` / `--sidecar-*` / `--no-killswitch` / `--macos-backend` / `--no-shared-claude` / `--locale` / `--timezone` / `--sandbox` / `--workspace` / `--claude-pool`）已移除：启动路径上会提示并原样透传给 claude，子命令上则直接报错。

---

## 配置要点

完整配置以 `sc init` 生成的模板为准（每个字段都有中文注释）。最常调整的部分：

```toml
[claude]
shared = true                # false = 每个项目独立 .claude
pool = "default"             # 默认账号
account_prompt = "auto"      # auto | always | never

[network]
mode = "open"                # open（默认）| strict | dev
shared_egress = true         # 所有沙盒共用一个 tun0 / Sidecar / Kill-Switch
stack = "tun"                # 启动门禁要求必须是 "tun"（sc use 会自动设置）
upstream = ""                # 不使用 Sidecar 时的独立上游，如 socks5h://127.0.0.1:10808
# allow_domains = ["*.example.com"]  # strict / dev 模式下额外放行的域名；不写沿用默认 8 个开发源，写了会整体覆盖
block_private_ips = true     # 拦截私网 / 回环 / 链路本地 / 云元数据 IP
allow_ip_literals = true     # 默认 true（open 模式下放行公网 IP 字面量）；strict/dev 模式下建议设为 false

[network.sidecar]
enabled = true
engine = "sing-box"          # sing-box | mihomo | clash | xray
config = "~/.config/sandbox-claude/proxies/sing-box.json"
sanitize_config = true       # 自动剥离宿主机 TUN / 面板，改写为临时随机 127.0.0.1 SOCKS5 入站（每次启动随机凭据）
bypass_host_tun = true       # 出站绑定物理网卡 IP，绕过宿主机全局 TUN

[network.killswitch]
enabled = true
watch_host_network = true    # 监听宿主机网卡 / IP / 路由变动
recovery = "auto"            # auto：稳定后自动恢复；manual：需 sc net resume
pin_egress_ip = false        # 锁定启动时的公网出口 IP，漂移即熔断

[filesystem]
protect_git_hooks = true     # Git 逃逸防护：.git 内部（含子模块/工作树）挂载点化 + config/hooks 只读 + 退出后审计并隔离嵌套仓库/gitlink/重定向
auto_mount_toolchains = true # 自动只读挂载宿主用户级工具链
deny_workspace_paths = []    # 工作区内需要屏蔽的相对路径

# 任意目录挂载，默认不挂载任何宿主机目录
[[filesystem.mounts]]
enabled = true
host = "~/.config"           # 支持 ~/ 与 $VAR / ${VAR}
guest = "~/.config"          # ~/ = 沙盒 HOME；留空 = 与 host 同路径
mode = "ro"                  # ro（默认）| rw（会直接修改宿主机文件）

[sandbox]
shell = "auto"               # 跟随宿主登录 shell；也可写绝对路径
locale = "zh_CN.UTF-8"       # 不写 = 继承宿主机；也接受 zh-CN / en 等简写
timezone = "Asia/Shanghai"   # 不写 = 继承宿主机

[privacy]
enabled = true               # Linux 设备指纹屏蔽 + 按账号持久化虚拟设备画像
mask_os_identity = true
mask_hardware_info = true
hide_sandbox_markers = true
virtual_workspace = true     # 工作区映射到 /workspace/<目录名>，避免泄露宿主机用户名

[macos]                      # 仅 macOS 生效，Linux 下自动忽略
backend = "seatbelt"         # seatbelt | microvm（开发中）
```

几点容易踩的默认值：

- 默认 `mode = "open"` + `allow_ip_literals = true`（放行所有公网域名与公网 IP 字面量，仍拦截私网 / 回环 / 云元数据 IP）；需要白名单时改为 `mode = "strict"`（默认 `allow_domains` 已包含 GitHub、npm、PyPI、crates.io 等 8 个开发源）或 `"dev"`（再追加 GitLab、Go、RubyGems、Debian / Ubuntu 等），并建议把 `allow_ip_literals` 设为 `false`。
- `sc init` 生成的配置是 `stack = "proxy"`，必须先执行一次 `sc use <代理>` 才能启动 `sc`。
- `sc use` / `sc account use` / `sc login --default` / `sc account rename` 会按模板重写整个 `config.toml`，手写的未知键会丢失。

---

## macOS 开发进度

macOS 侧**不是空壳**：`src/sandbox/macos.rs`（Seatbelt）与 `src/sandbox/macos_vm.rs`（MicroVM）两个模块合计约 2100 行，连同其他模块里的 macOS 分支约 2400 行；配置、鉴权、watchdog、Sidecar 的 macOS 分支也都写完了。但目前状态是"代码写完、尚未验证"。

### 已实现（代码层面）

| 模块 | 内容 |
| --- | --- |
| Seatbelt 后端（默认） | 每次启动动态生成 SBPL：`(deny default)`、整棵拒绝宿主机 `$HOME`、阻断 `com.apple.SecurityServer` / `com.apple.securityd.xpc`（无法访问宿主机 Keychain）、只放行沙盒家目录 / 工作区 / 配置挂载、`.git` 自身 / `config` / `hooks` / `commondir` / `config.worktree` 按路径写保护、拒绝 LaunchServices / Apple Events / 剪贴板等可在沙盒外启动进程的 Mach 服务、`signal` 仅限同沙盒、tty 写权限仅限当前终端、`(deny network*)` 仅放行本地 Gate 端口 |
| macOS Gate | 本地 TCP 代理 + 24 位随机 token 鉴权（HTTP `Basic gate:<token>` / SOCKS5 RFC 1929），防止宿主机其他进程蹭代理；启动前同样做 `claude.ai:443` TLS 预检 |
| MicroVM（`lima`，`vmType: vz`） | 渲染 Lima YAML（virtiofs 挂载、vzNAT + 定制 MAC、关闭 hostResolver / 端口转发）、guest provision 脚本（hostname、`machine-id`、时区与 locale、虚拟用户、`.git` 挂载点化且 `config` / `hooks` 只读、内核级 Fail-Closed 防火墙）、按配置哈希创建 / 重建 / 启动实例、经 SSH 反向隧道把 guest 流量送进宿主机 Gate |
| MicroVM（`vfkit`） | 生成 `vfkit` 参数（CPU / 内存 / 内核或 EFI / rootfs / virtio-fs / virtio-vsock / 可选 virtio-net）、写 guest 侧 `.sc-vm-identity.json` 与 `.sc-vm-mounts.json`、生成 locale / timezone 应用脚本、Unix ↔ TCP 桥接 |
| 硬件指纹定制 | 按账号定制虚拟 CPU 核数、内存、磁盘、MAC、主机名、`machine-id`、用户名与 UID/GID（范围校验 + 自动限幅） |
| Watchdog | `PF_ROUTE` 原始路由套接字监听 `RTM_ADD/DELETE/CHANGE/NEWADDR/DELADDR/IFINFO` |
| Sidecar | 物理接口优先匹配 `en0..en9`，`IP_BOUND_IF` 免 root 绕过宿主机 `utun`；mihomo / clash 额外注入 `interface-name` |
| 语言 / 时区 | Seatbelt 仅注入环境变量；lima 写 `/etc/localtime`、`/etc/timezone`、`/etc/default/locale`；vfkit 由 guest init 调用生成的脚本；MicroVM guest 无宿主机可继承，默认 `C.UTF-8` / `UTC` |

### 当前状态与待完成项

- **纯逻辑部分已在 Linux 上随主程序编译并有 11 项单元测试**（SBPL 生成、Lima YAML、provision 脚本、vfkit 参数、locale / timezone 脚本等）。
- **所有 `#[cfg(target_os = "macos")]` 运行时路径尚未在 macOS 上编译或运行过**（仓库没有 macOS target、没有 CI，`macos_vm.rs` 与 `examples/vfkit/` 还是未跟踪文件）。首次在 macOS 上编译预计需要一轮修复。
- **`vfkit` 引擎目前不会真正进入 guest 跑会话**：只写宿主机侧文件并 `exec vfkit`，不注入代理环境、不启动 claude；guest init 完全由用户提供，`examples/vfkit/guest-init.example.sh` 里的代理桥接只有注释。视作实验性功能。
- **MicroVM guest 内未预装 `claude`**：首次需要用户自行在 guest 内安装（会提示并以 127 退出）。
- **MicroVM 端到端仍有未验证风险**：虚拟用户固定 UID 1000，可能与 lima 默认用户冲突；guest 防火墙按 UID 拒绝所有非 `lo` 出站，可能误伤自身 SSH 反向隧道；工作区路径写死在 Lima YAML 里，换项目会触发 `limactl delete` 重建 VM（guest 内已装的 claude 也会丢）。
- **指纹定制是部分的**：MicroVM 只定制 MAC / 主机名 / `machine-id` / 用户 / UID-GID / CPU / 内存 / 磁盘；`/proc/cpuinfo`、内核版本、`boot_id`、根分区 UUID 仍是真实值。Seatbelt 无法伪造任何硬件指纹，`[privacy]` 在 Seatbelt 下不生效。
- **macOS Watchdog 比 Linux 弱**：没有容器 / 虚拟网卡降噪，只解析每次 `recv` 的第一条消息，MicroVM 自身的 vzNAT 路由抖动可能触发熔断；`detect_host_physical_ipv4` 的 macOS 分支不看路由表，可能选错 `en*`。
- **MicroVM 模式忽略** `deny_workspace_paths`、`extra_ro_binds` 与工具链自动挂载（只支持 `[[filesystem.mounts]]` 与 `protect_git_hooks`）。
- **配置门禁不一致**：macOS 没有 TUN，但启动门禁同样要求 `network.stack = "tun"`（随后自动降级为双协议 Gate）。手写 `stack = "proxy"` 的 macOS 配置会被拒绝启动。

在 macOS 上编译验证、补充实机测试是当前最需要的帮助。

---

## 已知限制与注意事项

- **工具链挂载不过滤目录内凭据**：自动挂载的 `~/.nvm`、`~/.pyenv`、`~/.volta`、`~/.local/bin` 等目录是整目录只读暴露（`~/.cargo` 仅挂载 `bin/`，不含 `credentials.toml`；`~/.npmrc` 也不会挂载）；若有敏感内容请改用精确挂载或关闭 `auto_mount_toolchains`。
- **受保护的 guest 路径是精确匹配**：只拒绝 `/usr`、`/etc`、`/proc`、`/run` 等本身，`/usr/local`、`/etc/foo` 这类子路径不会被拒绝。
- **`sc --proxy` 临时切换**：本次会话内会自动启用 `tun` 栈并绕过共享守护进程，拉起独立的 Sidecar / Gate / Kill-Switch / `tun0`，不改写保存的 `config.toml`。
- **共享守护进程不会空闲自动退出**，请用 `sc net down` 停止。
- **`socks5h://`（含所有 Sidecar）与 `http://` 上游无法在本地校验远端解析后的 IP**：Gate 拦截字面量私网 IP 以及 `localhost` / `*.localhost`，远端 DNS 解析结果依赖代理服务器自身 ACL 防 SSRF。
- **`bypass_host_tun` 对 mihomo / clash 在 Linux 上无效**（`interface-name` 仅在 macOS 注入），且对 Linux 下使用 `not fwmark` 策略路由或 `0.0.0.0/1` 路由的宿主机全局 TUN 无法单靠绑定物理网卡 IP 绕过。
- **`allow_host_fallback` 是空配置项**：目前没有任何代码读取它，Fail-Closed 不会因此被削弱。
- **`recovery = "manual"` 或手动 `sc net cut` / `sc use off` 熔断时**：新启动的 `sc` 会拒绝自动恢复并提示先运行 `sc net resume`，避免后台静默恢复网络。
- **Linux Gate 无 token 鉴权**：依赖 0600 的 Unix Socket 权限（TUN 模式下沙盒进程根本接触不到该套接字，由宿主机侧的 `tun0` 持有者接入）；token 鉴权只在 macOS 的 TCP Gate 上启用。

---

## 相关文档

- [`sandbox-architecture.html`](./sandbox-architecture.html)：架构原理全景（分层架构图、启动与请求全链路、免 root `tun0` 与协议栈、Sidecar 净化、Gate 策略模拟器、Watchdog 与热自愈、多账号与控制面、源码模块索引）。
- [`examples/proxies/`](./examples/proxies/)：内置代理配置示例（sing-box / sing-box-wireguard / mihomo / xray），`sc init` 会写入 `~/.config/sandbox-claude/proxies/`。
- [`examples/vfkit/guest-init.example.sh`](./examples/vfkit/guest-init.example.sh)：vfkit guest init 参考示例（实验性）。
