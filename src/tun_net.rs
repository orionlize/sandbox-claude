//! Linux rootless in-sandbox TUN virtual NIC (`tun0`) + Fake-DNS + `netstack-smoltcp` bridge.
//!
//! Architecture:
//! 1. While still single-threaded, `enter_rootless_tun_netns` calls `unshare(CLONE_NEWUSER | CLONE_NEWNET)`
//!    mapping `0 -> real_uid`, opens `/dev/net/tun`, creates `tun0`, assigns `10.200.0.2/24` + MTU,
//!    brings `lo` and `tun0` UP, and adds default route `0.0.0.0/0 dev tun0`.
//!    The host network namespace is 100% untouched and never sees `tun0`.
//! 2. Once Tokio starts inside this private netns:
//!    - `netstack-smoltcp` turns raw IP packets on `tun0` into async TCP streams & UDP datagrams.
//!    - A built-in Fake-DNS server (`10.200.0.1:53`) maps queried domains to `198.18.0.0/15`.
//!    - Every intercepted TCP stream looks up its domain via Fake-DNS and dials the host
//!      `sandbox-claude` Unix socket using SOCKS5 (`ATYP=DOMAINNAME`), preserving full domain
//!      allowlisting, independent sidecar/upstream routing, and Kill-Switch protection.
//! 3. Finally, `bwrap --unshare-all --share-net --uid <real_uid> --gid <real_gid> --cap-drop ALL`
//!    runs Claude Code inside this private netns with non-root UID and ZERO Linux capabilities.

#[cfg(target_os = "linux")]
mod linux_impl {
    use anyhow::{Context, Result, bail};
    use futures_util::{SinkExt, StreamExt};
    use netstack_smoltcp::StackBuilder;
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
    const SIOCSIFADDR: libc::c_ulong = 0x8916;
    const SIOCSIFNETMASK: libc::c_ulong = 0x891c;
    const SIOCSIFMTU: libc::c_ulong = 0x8922;
    const SIOCADDRT: libc::c_ulong = 0x890b;
    const RTF_UP: libc::c_ushort = 0x0001;

    pub struct TunSetup {
        pub tun_file: File,
        pub mtu: u16,
    }

    #[repr(C)]
    struct IfReqFlags {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    #[repr(C)]
    struct IfReqAddr {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_addr: libc::sockaddr,
        _pad: [u8; 8],
    }

    #[repr(C)]
    struct IfReqMtu {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_mtu: libc::c_int,
        _pad: [u8; 20],
    }

    /// MUST be called while the process is strictly SINGLE-THREADED (before Tokio runtime init!).
    /// Enters an isolated User + Network Namespace and configures `lo` + `tun0` + default route.
    pub fn enter_rootless_tun_netns(
        real_uid: u32,
        real_gid: u32,
        tun_name: &str,
        tun_addr: Ipv4Addr,
        prefix_len: u8,
        mtu: u16,
    ) -> Result<TunSetup> {
        unsafe {
            // Ensure this helper dies if parent sandbox-claude dies
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);

            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) != 0 {
                bail!(
                    "unshare(CLONE_NEWUSER | CLONE_NEWNET) failed: {} (unprivileged user namespaces may be restricted by kernel)",
                    std::io::Error::last_os_error()
                );
            }
        }

        // Map uid/gid 0 inside our private userns -> real host uid/gid so we hold CAP_NET_ADMIN
        // strictly inside this private netns (zero privilege on host!).
        let _ = fs::write("/proc/self/setgroups", "deny");
        fs::write("/proc/self/uid_map", format!("0 {} 1\n", real_uid))
            .context("failed to write /proc/self/uid_map")?;
        fs::write("/proc/self/gid_map", format!("0 {} 1\n", real_gid))
            .context("failed to write /proc/self/gid_map")?;

        // Open /dev/net/tun and create virtual interface
        let c_tun_path = CString::new("/dev/net/tun").unwrap();
        let fd = unsafe {
            libc::open(
                c_tun_path.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            bail!(
                "failed to open /dev/net/tun: {} (ensure /dev/net/tun is accessible)",
                std::io::Error::last_os_error()
            );
        }
        let tun_file = unsafe { File::from_raw_fd(fd) };

        let mut req = IfReqFlags {
            ifr_name: make_ifr_name(tun_name)?,
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        if unsafe { libc::ioctl(tun_file.as_raw_fd(), TUNSETIFF as _, &mut req) } < 0 {
            bail!(
                "ioctl(TUNSETIFF) failed for `{}`: {}",
                tun_name,
                std::io::Error::last_os_error()
            );
        }

        // Configure loopback + tun0 + default route via standard AF_INET ioctls (zero `ip` binary needed)
        let ctrl_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if ctrl_fd < 0 {
            bail!(
                "failed to open AF_INET control socket: {}",
                std::io::Error::last_os_error()
            );
        }

        let cfg_res = (|| -> Result<()> {
            bring_interface_up(ctrl_fd, "lo")?;
            set_interface_ipv4(ctrl_fd, tun_name, tun_addr, prefix_len)?;
            set_interface_mtu(ctrl_fd, tun_name, mtu)?;
            bring_interface_up(ctrl_fd, tun_name)?;
            add_default_route(ctrl_fd, tun_name)?;
            Ok(())
        })();

        unsafe {
            libc::close(ctrl_fd);
        }
        cfg_res?;

        Ok(TunSetup { tun_file, mtu })
    }

    fn make_ifr_name(name: &str) -> Result<[libc::c_char; libc::IFNAMSIZ]> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
            bail!("invalid network interface name `{}`", name);
        }
        let mut out = [0 as libc::c_char; libc::IFNAMSIZ];
        for (i, b) in bytes.iter().enumerate() {
            out[i] = *b as libc::c_char;
        }
        Ok(out)
    }

    fn ipv4_to_sockaddr(ip: Ipv4Addr) -> libc::sockaddr {
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        };
        unsafe { std::mem::transmute_copy(&sin) }
    }

    fn prefix_to_netmask(prefix_len: u8) -> Ipv4Addr {
        let mask: u32 = if prefix_len == 0 {
            0
        } else if prefix_len >= 32 {
            u32::MAX
        } else {
            !0u32 << (32 - prefix_len)
        };
        Ipv4Addr::from(mask)
    }

    fn bring_interface_up(ctrl_fd: RawFd, name: &str) -> Result<()> {
        let mut req = IfReqFlags {
            ifr_name: make_ifr_name(name)?,
            ifr_flags: 0,
            _pad: [0u8; 22],
        };
        if unsafe { libc::ioctl(ctrl_fd, SIOCGIFFLAGS as _, &mut req) } < 0 {
            bail!(
                "SIOCGIFFLAGS failed for `{}`: {}",
                name,
                std::io::Error::last_os_error()
            );
        }
        req.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if unsafe { libc::ioctl(ctrl_fd, SIOCSIFFLAGS as _, &mut req) } < 0 {
            bail!(
                "SIOCSIFFLAGS failed for `{}`: {}",
                name,
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    fn set_interface_ipv4(
        ctrl_fd: RawFd,
        name: &str,
        addr: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<()> {
        let mut req_addr = IfReqAddr {
            ifr_name: make_ifr_name(name)?,
            ifr_addr: ipv4_to_sockaddr(addr),
            _pad: [0u8; 8],
        };
        if unsafe { libc::ioctl(ctrl_fd, SIOCSIFADDR as _, &mut req_addr) } < 0 {
            bail!(
                "SIOCSIFADDR failed for `{}`: {}",
                name,
                std::io::Error::last_os_error()
            );
        }

        let mask = prefix_to_netmask(prefix_len);
        let mut req_mask = IfReqAddr {
            ifr_name: make_ifr_name(name)?,
            ifr_addr: ipv4_to_sockaddr(mask),
            _pad: [0u8; 8],
        };
        if unsafe { libc::ioctl(ctrl_fd, SIOCSIFNETMASK as _, &mut req_mask) } < 0 {
            bail!(
                "SIOCSIFNETMASK failed for `{}`: {}",
                name,
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    fn set_interface_mtu(ctrl_fd: RawFd, name: &str, mtu: u16) -> Result<()> {
        let mut req = IfReqMtu {
            ifr_name: make_ifr_name(name)?,
            ifr_mtu: mtu as libc::c_int,
            _pad: [0u8; 20],
        };
        if unsafe { libc::ioctl(ctrl_fd, SIOCSIFMTU as _, &mut req) } < 0 {
            bail!(
                "SIOCSIFMTU failed for `{}`: {}",
                name,
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    fn add_default_route(ctrl_fd: RawFd, dev_name: &str) -> Result<()> {
        let c_dev = CString::new(dev_name)?;
        let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
        rt.rt_dst = ipv4_to_sockaddr(Ipv4Addr::UNSPECIFIED);
        rt.rt_genmask = ipv4_to_sockaddr(Ipv4Addr::UNSPECIFIED);
        rt.rt_gateway = ipv4_to_sockaddr(Ipv4Addr::UNSPECIFIED);
        rt.rt_flags = RTF_UP;
        rt.rt_dev = c_dev.as_ptr() as *mut libc::c_char;

        if unsafe { libc::ioctl(ctrl_fd, SIOCADDRT as _, &rt) } < 0 {
            bail!(
                "SIOCADDRT (default route dev `{}`) failed: {}",
                dev_name,
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    struct TunBridgeTasks {
        rx_task: tokio::task::JoinHandle<()>,
        tx_task: tokio::task::JoinHandle<()>,
        dns_task: Option<tokio::task::JoinHandle<()>>,
        tcp_task: Option<tokio::task::JoinHandle<()>>,
        runner_task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    }

    impl TunBridgeTasks {
        fn abort_all(self) {
            self.rx_task.abort();
            self.tx_task.abort();
            if let Some(t) = self.dns_task {
                t.abort();
            }
            if let Some(t) = self.tcp_task {
                t.abort();
            }
            if let Some(t) = self.runner_task {
                t.abort();
            }
        }
    }

    fn spawn_tun_bridge_tasks(
        setup: TunSetup,
        gate_sock: &Path,
        fake_ip_cidr: &str,
    ) -> Result<TunBridgeTasks> {
        let fake_dns = Arc::new(FakeDnsTable::from_cidr(fake_ip_cidr)?);

        let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .enable_icmp(true)
            .mtu(setup.mtu as usize)
            .build()
            .context("failed to initialize userspace smoltcp network stack")?;

        let runner_task = runner.map(tokio::spawn);

        // SAFETY: `setup.tun_file` is a valid, exclusively owned `File` wrapping the TUN fd
        // and remains owned by `AsyncFd` until dropped.
        let tun_async = Arc::new(
            unsafe { AsyncFd::register(setup.tun_file) }
                .context("failed to wrap TUN fd in tokio AsyncFd")?,
        );
        let (mut stack_sink, mut stack_stream) = stack.split();

        // Pump 1: TUN fd -> smoltcp stack
        let tun_reader = Arc::clone(&tun_async);
        let read_mtu = setup.mtu as usize;
        let rx_task = tokio::spawn(async move {
            let mut buf = vec![0u8; read_mtu + 64];
            loop {
                let Ok(mut guard) = tun_reader.readable().await else {
                    break;
                };
                match guard.try_io(|inner| inner.get_ref().read(&mut buf)) {
                    Ok(Ok(n)) if n > 0 => {
                        if let Err(e) = stack_sink.send(buf[..n].to_vec()).await {
                            // Skip a single malformed IP packet rather than killing the entire
                            // TUN receive loop; break only on fatal channel/sink closure.
                            if e.kind() == std::io::ErrorKind::InvalidInput {
                                continue;
                            }
                            break;
                        }
                    }
                    Ok(Ok(_)) => break,
                    Ok(Err(e))
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        continue;
                    }
                    Ok(Err(_)) => break,
                    Err(_would_block) => continue,
                }
            }
        });

        // Pump 2: smoltcp stack -> TUN fd
        let tun_writer = Arc::clone(&tun_async);
        let tx_task = tokio::spawn(async move {
            while let Some(item) = stack_stream.next().await {
                let Ok(pkt) = item else {
                    continue;
                };
                loop {
                    let Ok(mut guard) = tun_writer.writable().await else {
                        return;
                    };
                    match guard.try_io(|inner| inner.get_ref().write(&pkt)) {
                        Ok(Ok(_)) => break,
                        Ok(Err(e))
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::Interrupted =>
                        {
                            continue;
                        }
                        Ok(Err(_)) => break,
                        Err(_would_block) => continue,
                    }
                }
            }
        });

        // Pump 3: UDP port 53 -> Built-in Fake-DNS responder (fail-closed for non-DNS UDP)
        let dns_task = udp_socket.map(|udp| {
            let fake_dns = Arc::clone(&fake_dns);
            let (mut udp_read, mut udp_write) = udp.split();
            tokio::spawn(async move {
                while let Some((payload, src_addr, dst_addr)) = udp_read.next().await {
                    if dst_addr.port() != 53 {
                        continue;
                    }
                    if let Some(reply) = build_fake_dns_reply(&payload, &fake_dns) {
                        let _ = udp_write.send((reply, dst_addr, src_addr)).await;
                    }
                }
            })
        });

        // Pump 4: Intercepted TCP streams -> host Gate Unix socket (SOCKS5 ATYP=DOMAINNAME / IP)
        // Bound concurrent streams to prevent memory amplification (~1.3 MiB/socket in smoltcp).
        const MAX_CONCURRENT_TUN_TCP: usize = 512;
        let tcp_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TUN_TCP));
        let tcp_task = tcp_listener.map(|mut listener| {
            let fake_dns = Arc::clone(&fake_dns);
            let sock_path = gate_sock.to_path_buf();
            tokio::spawn(async move {
                while let Some((tcp_stream, _local_addr, remote_addr)) = listener.next().await {
                    let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                        drop(tcp_stream);
                        continue;
                    };
                    let fake_dns = Arc::clone(&fake_dns);
                    let sock_path = sock_path.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ =
                            forward_tun_tcp_to_gate(tcp_stream, remote_addr, &sock_path, &fake_dns)
                                .await;
                    });
                }
            })
        });

        Ok(TunBridgeTasks {
            rx_task,
            tx_task,
            dns_task,
            tcp_task,
            runner_task,
        })
    }

    /// Runs the persistent shared `tun0` holder: stays alive serving all sandboxes that join
    /// this netns via `setns()`, until SIGTERM/SIGINT arrives.
    pub async fn run_tun_holder_forever(
        setup: TunSetup,
        gate_sock: &Path,
        fake_ip_cidr: &str,
        ready_file: &Path,
        forward_listener: Option<(std::path::PathBuf, std::os::unix::net::UnixListener)>,
    ) -> Result<i32> {
        let mut tasks = spawn_tun_bridge_tasks(setup, gate_sock, fake_ip_cidr)?;
        let (forward_sock_path, forward_task) = match forward_listener {
            Some((path, listener)) => (
                Some(path),
                Some(crate::port_forward::spawn_netns_forward_server_from_std(listener)?),
            ),
            None => (None, None),
        };
        fs::write(ready_file, format!("{}\n", std::process::id()))
            .with_context(|| format!("failed to write tun ready file {}", ready_file.display()))?;

        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut sigint =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        let mut exit_code = 0;
        tokio::select! {
            _ = sigterm.recv() => {}
            _ = sigint.recv() => {}
            _ = &mut tasks.rx_task => {
                eprintln!("[sandbox-claude-tun] TUN rx pump exited unexpectedly");
                exit_code = 1;
            }
            _ = &mut tasks.tx_task => {
                eprintln!("[sandbox-claude-tun] TUN tx pump exited unexpectedly");
                exit_code = 1;
            }
        }

        tasks.abort_all();
        if let Some(t) = forward_task {
            t.abort();
        }
        if let Some(p) = forward_sock_path {
            let _ = fs::remove_file(p);
        }
        let _ = fs::remove_file(ready_file);
        Ok(exit_code)
    }

    /// Runs the async `netstack-smoltcp` + Fake-DNS engine inside the private netns
    /// and spawns `bwrap` (which drops to non-root `real_uid` with ZERO capabilities).
    pub async fn run_tun_bridge_and_bwrap(
        setup: TunSetup,
        gate_sock: &Path,
        fake_ip_cidr: &str,
        bwrap_args_file: &Path,
        forward_listener: Option<(std::path::PathBuf, std::os::unix::net::UnixListener)>,
    ) -> Result<i32> {
        let args_raw = fs::read_to_string(bwrap_args_file).with_context(|| {
            format!(
                "failed to read bwrap args file {}",
                bwrap_args_file.display()
            )
        })?;
        let _ = fs::remove_file(bwrap_args_file);
        let plan: crate::sandbox::linux::BwrapLaunchPlan =
            serde_json::from_str(&args_raw).context("failed to parse bwrap launch plan JSON")?;

        let tasks = spawn_tun_bridge_tasks(setup, gate_sock, fake_ip_cidr)?;
        let (forward_sock_path, forward_task) = match forward_listener {
            Some((path, listener)) => (
                Some(path),
                Some(crate::port_forward::spawn_netns_forward_server_from_std(listener)?),
            ),
            None => (None, None),
        };

        // Launch `bwrap --unshare-all --share-net --uid <uid> --gid <gid> --cap-drop ALL ...`
        // with in-memory `--ro-bind-data` device identity overrides
        let mut child = crate::sandbox::linux::spawn_bwrap_plan(&plan, None)
            .context("failed to launch `bwrap` inside isolated TUN netns")?;

        let exit_res = crate::sandbox::wait_child_forwarding_signals(&mut child).await;
        tasks.abort_all();
        if let Some(t) = forward_task {
            t.abort();
        }
        if let Some(p) = forward_sock_path {
            let _ = fs::remove_file(p);
        }

        exit_res
    }

    async fn forward_tun_tcp_to_gate(
        mut tcp_stream: netstack_smoltcp::TcpStream,
        dst: SocketAddr,
        gate_sock: &Path,
        fake_dns: &FakeDnsTable,
    ) -> Result<()> {
        let port = dst.port();

        let mut unix = UnixStream::connect(gate_sock).await?;

        // 1. SOCKS5 No-Auth greeting to host Gate Unix socket
        unix.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greet_resp = [0u8; 2];
        unix.read_exact(&mut greet_resp).await?;
        if greet_resp != [0x05, 0x00] {
            bail!("host Gate SOCKS5 greeting rejected");
        }

        // 2. SOCKS5 CONNECT request (resolve Fake-IP back to original domain name!)
        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);

        match dst.ip() {
            IpAddr::V4(v4) => {
                if let Some(domain) = fake_dns.lookup_domain(v4) {
                    let bytes = domain.as_bytes();
                    if bytes.len() > 255 {
                        bail!("domain too long for SOCKS5");
                    }
                    req.push(0x03); // ATYP = DOMAINNAME
                    req.push(bytes.len() as u8);
                    req.extend_from_slice(bytes);
                } else {
                    req.push(0x01); // ATYP = IPv4
                    req.extend_from_slice(&v4.octets());
                }
            }
            IpAddr::V6(v6) => {
                req.push(0x04); // ATYP = IPv6
                req.extend_from_slice(&v6.octets());
            }
        }
        req.extend_from_slice(&port.to_be_bytes());
        unix.write_all(&req).await?;

        // 3. Read SOCKS5 reply
        let mut rep = [0u8; 4];
        unix.read_exact(&mut rep).await?;
        if rep[0] != 0x05 || rep[1] != 0x00 {
            // Blocked by domain policy or Kill-Switch engaged -> bound shutdown wait so a
            // half-open sandbox socket cannot pin smoltcp buffers for 7200s.
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                tcp_stream.shutdown(),
            )
            .await;
            return Ok(());
        }
        match rep[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                unix.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                unix.read_exact(&mut len).await?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                unix.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                unix.read_exact(&mut skip).await?;
            }
            _ => return Ok(()),
        }

        // 4. Bidirectional transparent copy
        let _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut unix).await;
        Ok(())
    }

    /// Thread-safe bidirectional Fake-IPv4 <-> Domain mapping table (default `198.18.0.0/15`).
    pub struct FakeDnsTable {
        base: u32,
        pool_size: u32,
        inner: Mutex<FakeDnsInner>,
    }

    struct FakeDnsInner {
        next_offset: u32,
        seq: u64,
        domain_to_ip: HashMap<String, Ipv4Addr>,
        ip_to_domain: HashMap<Ipv4Addr, (String, u64)>,
    }

    impl FakeDnsTable {
        pub fn from_cidr(cidr: &str) -> Result<Self> {
            let (ip_str, prefix_str) = cidr
                .split_once('/')
                .context("fake_ip_cidr must be in IPv4/prefix format (e.g. 198.18.0.0/15)")?;
            let ip: Ipv4Addr = ip_str
                .trim()
                .parse()
                .with_context(|| format!("invalid fake_ip_cidr IP: {}", ip_str))?;
            let prefix: u8 = prefix_str
                .trim()
                .parse()
                .with_context(|| format!("invalid fake_ip_cidr prefix: {}", prefix_str))?;
            if !(8..=28).contains(&prefix) {
                bail!("fake_ip_cidr prefix must be between /8 and /28");
            }
            let mask = !0u32 << (32 - prefix);
            let base = u32::from(ip) & mask;
            let host_count = (1u32 << (32 - prefix)).saturating_sub(2);
            Ok(Self {
                base,
                pool_size: host_count.max(1),
                inner: Mutex::new(FakeDnsInner {
                    next_offset: 1,
                    seq: 0,
                    domain_to_ip: HashMap::new(),
                    ip_to_domain: HashMap::new(),
                }),
            })
        }

        pub fn allocate(&self, domain: &str) -> Ipv4Addr {
            let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let mut guard = self.inner.lock().unwrap();
            guard.seq = guard.seq.saturating_add(1);
            let now = guard.seq;
            if let Some(&ip) = guard.domain_to_ip.get(&key) {
                if let Some(entry) = guard.ip_to_domain.get_mut(&ip) {
                    entry.1 = now;
                }
                return ip;
            }
            let ip = if (guard.ip_to_domain.len() as u32) < self.pool_size {
                let offset = guard.next_offset;
                guard.next_offset = offset.saturating_add(1);
                Ipv4Addr::from(self.base + offset)
            } else {
                // Pool full: evict the least-recently-used IP instead of wrapping over hot domains
                // (prevents a noisy sandbox from evicting `api.anthropic.com` for other sandboxes).
                let lru_ip = guard
                    .ip_to_domain
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(&ip, _)| ip)
                    .unwrap_or_else(|| Ipv4Addr::from(self.base + 1));
                if let Some((old_domain, _)) = guard.ip_to_domain.remove(&lru_ip) {
                    guard.domain_to_ip.remove(&old_domain);
                }
                lru_ip
            };
            guard.ip_to_domain.insert(ip, (key.clone(), now));
            guard.domain_to_ip.insert(key, ip);
            ip
        }

        pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
            let mut guard = self.inner.lock().unwrap();
            let next_seq = guard.seq.saturating_add(1);
            if let Some((domain, ts)) = guard.ip_to_domain.get_mut(&ip) {
                *ts = next_seq;
                let out = domain.clone();
                guard.seq = next_seq;
                Some(out)
            } else {
                None
            }
        }
    }

    /// Minimal RFC 1035 DNS parser + Fake-IP responder:
    /// - A (type 1): returns synthetic IPv4 from `FakeDnsTable` (TTL 60s).
    /// - AAAA (type 28) / HTTPS (type 65): returns empty NOERROR so clients use IPv4 Fake-IP immediately.
    pub fn build_fake_dns_reply(query: &[u8], table: &FakeDnsTable) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let qdcount = u16::from_be_bytes([query[4], query[5]]);
        if qdcount == 0 {
            return None;
        }

        // Parse first Question QNAME
        let mut idx = 12usize;
        let mut labels: Vec<String> = Vec::new();
        loop {
            if idx >= query.len() {
                return None;
            }
            let len = query[idx] as usize;
            idx += 1;
            if len == 0 {
                break;
            }
            if (len & 0xC0) != 0 || idx + len > query.len() {
                return None;
            }
            let label = String::from_utf8_lossy(&query[idx..idx + len]).into_owned();
            labels.push(label);
            idx += len;
        }

        if idx + 4 > query.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([query[idx], query[idx + 1]]);
        let qclass = u16::from_be_bytes([query[idx + 2], query[idx + 3]]);
        let q_end = idx + 4;
        let domain = labels.join(".");
        if domain.is_empty() {
            return None;
        }
        // Names with bytes outside letters / digits / `-` / `_` never become Fake-IP mappings
        // (and later Gate targets or log entries): answer NXDOMAIN.
        let valid_name = crate::proxy::is_valid_hostname(&domain);

        let mut resp = Vec::with_capacity(q_end + 32);
        // Transaction ID
        resp.extend_from_slice(&query[0..2]);
        // Flags: QR=1, Opcode=0, AA=0, TC=0, RD=copied, RA=1, RCODE=0 (3 = NXDOMAIN)
        let rd = query[2] & 0x01;
        resp.push(0x80 | rd);
        resp.push(if valid_name { 0x80 } else { 0x83 });
        // QDCOUNT = 1
        resp.extend_from_slice(&1u16.to_be_bytes());

        if !valid_name {
            resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
            resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
            resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
            resp.extend_from_slice(&query[12..q_end]);
            return Some(resp);
        }

        if qtype == 1 && qclass == 1 {
            // Keep `localhost` on loopback even when a runtime (Go/Node) queries DNS directly
            // instead of `/etc/hosts`, so it never routes out through the proxy.
            let answer_ip = if domain.eq_ignore_ascii_case("localhost") {
                Ipv4Addr::LOCALHOST
            } else {
                table.allocate(&domain)
            };
            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
            resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
            resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
            resp.extend_from_slice(&query[12..q_end]); // Echo Question

            // Answer RR: pointer to offset 12 (0xC00C), TYPE=A, CLASS=IN, TTL=60, RDLEN=4, IPv4
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&answer_ip.octets());
            Some(resp)
        } else {
            // AAAA / HTTPS / other -> NOERROR with 0 answers (forces immediate IPv4 Fake-IP use)
            resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
            resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
            resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
            resp.extend_from_slice(&query[12..q_end]);
            Some(resp)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn fake_dns_allocates_and_replies_a_record() {
            let table = FakeDnsTable::from_cidr("198.18.0.0/15").unwrap();

            // Build standard DNS query for "api.anthropic.com" (Type A, Class IN)
            let mut query = vec![
                0x12, 0x34, // ID
                0x01, 0x00, // RD=1
                0x00, 0x01, // QDCOUNT=1
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            for label in ["api", "anthropic", "com"] {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.push(0);
            query.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
            query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN

            let reply = build_fake_dns_reply(&query, &table).unwrap();
            assert_eq!(&reply[0..2], &[0x12, 0x34]);
            assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1); // ANCOUNT=1
            let ip_bytes = &reply[reply.len() - 4..];
            let fake_ip = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
            assert_eq!(fake_ip, Ipv4Addr::new(198, 18, 0, 1));
            assert_eq!(
                table.lookup_domain(fake_ip).as_deref(),
                Some("api.anthropic.com")
            );
        }

        #[test]
        fn fake_dns_answers_nxdomain_for_names_with_invalid_bytes() {
            let table = FakeDnsTable::from_cidr("198.18.0.0/15").unwrap();
            let mut query = vec![
                0x0A, 0x0B, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            for label in [&b"claude\x1b[31m"[..], b"ai"] {
                query.push(label.len() as u8);
                query.extend_from_slice(label);
            }
            query.push(0);
            query.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
            query.extend_from_slice(&1u16.to_be_bytes());

            let reply = build_fake_dns_reply(&query, &table).unwrap();
            assert_eq!(&reply[0..2], &[0x0A, 0x0B]);
            assert_eq!(reply[3] & 0x0F, 3); // RCODE=NXDOMAIN
            assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0); // ANCOUNT=0
            assert!(table.lookup_domain(Ipv4Addr::new(198, 18, 0, 1)).is_none());
        }

        #[test]
        fn fake_dns_returns_empty_noerror_for_aaaa() {
            let table = FakeDnsTable::from_cidr("198.18.0.0/15").unwrap();
            let mut query = vec![
                0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            query.push(9);
            query.extend_from_slice(b"claude.ai");
            query.push(0);
            query.extend_from_slice(&28u16.to_be_bytes()); // QTYPE=AAAA
            query.extend_from_slice(&1u16.to_be_bytes());

            let reply = build_fake_dns_reply(&query, &table).unwrap();
            assert_eq!(&reply[0..2], &[0xAB, 0xCD]);
            assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0); // ANCOUNT=0
            assert_eq!(reply[3] & 0x0F, 0); // RCODE=NOERROR
        }

        #[test]
        fn fake_dns_evicts_lru_and_keeps_localhost_on_loopback() {
            // /28 gives 14 usable Fake-IPs
            let table = FakeDnsTable::from_cidr("198.18.0.0/28").unwrap();
            let hot = table.allocate("api.anthropic.com");
            let cold = table.allocate("cold.example.com");
            for i in 0..12 {
                table.allocate(&format!("fill-{i}.example.com"));
            }
            // Touch `hot` via lookup so `cold` is now the LRU entry
            assert_eq!(table.lookup_domain(hot).as_deref(), Some("api.anthropic.com"));
            let reused = table.allocate("new.example.com");
            assert_eq!(reused, cold, "LRU entry must be evicted instead of hot domain");
            assert_eq!(table.lookup_domain(hot).as_deref(), Some("api.anthropic.com"));

            // `localhost` resolves to 127.0.0.1 instead of a Fake-IP
            let mut query = vec![
                0x55, 0x66, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ];
            query.push(9);
            query.extend_from_slice(b"localhost");
            query.push(0);
            query.extend_from_slice(&1u16.to_be_bytes());
            query.extend_from_slice(&1u16.to_be_bytes());
            let reply = build_fake_dns_reply(&query, &table).unwrap();
            assert_eq!(&reply[reply.len() - 4..], &[127, 0, 0, 1]);
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_impl::{
    enter_rootless_tun_netns, run_tun_bridge_and_bwrap, run_tun_holder_forever,
};
