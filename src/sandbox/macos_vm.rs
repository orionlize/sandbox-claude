#![allow(dead_code)]

//! macOS Apple `Virtualization.framework` MicroVM sandbox backend.
//!
//! Supports two Apple `Virtualization.framework` runners configured under `[macos.microvm]`:
//! 1. `lima` (default): invokes `limactl` with `vmType: "vz"` + native Apple `virtiofs`,
//!    custom vCPU / RAM / disk / `virtio-net` MAC address / hostname / `/etc/machine-id`,
//!    and a kernel-level Fail-Closed UID-1000 firewall forcing 100% of guest traffic over an
//!    SSH reverse tunnel into the authenticated macOS host Gate proxy.
//! 2. `vfkit`: invokes `vfkit` directly with Apple `Virtualization.framework` (`--cpus`,
//!    `--memory`, `virtio-fs`, `virtio-blk`, `virtio-vsock` bridged to the host Gate Unix
//!    socket, and optional `virtio-net,nat,mac=...`).

use crate::config::{MacOsMicroVmConfig, MacOsMicroVmEngine, MountMode};
use crate::device_identity::{DeviceProfile, is_valid_mac_address};
use crate::paths::sanitize_name;
use crate::sandbox::{ResolvedMount, SandboxSpec, SandboxTarget};
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

/// Official Ubuntu 24.04 LTS cloud images used by Lima (`vmType: vz`) when `macos.microvm.image` is empty.
const DEFAULT_UBUNTU_ARM64_IMAGE: &str =
    "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-arm64.img";
const DEFAULT_UBUNTU_AMD64_IMAGE: &str =
    "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img";

/// Fixed local port inside the Lima guest VM reverse-forwarded (`ssh -R`) to the macOS host Gate proxy.
pub const GUEST_GATE_TUNNEL_PORT: u16 = 18089;

/// Fully resolved hardware & OS fingerprint specification for a macOS Apple Virtualization.framework MicroVM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVmHardware {
    pub instance_name: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_gib: u32,
    pub mac_address: String,
    pub hostname: String,
    pub machine_id: String,
    pub hardware_uuid: String,
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub timezone: String,
    pub locale: String,
    pub guest_home: String,
    pub guest_workspace: String,
}

/// Resolves effective MicroVM hardware specs by combining `[macos.microvm]` explicit overrides
/// with the account's persistent `DeviceProfile`.
pub fn resolve_vm_hardware(spec: &SandboxSpec, profile: &DeviceProfile) -> Result<ResolvedVmHardware> {
    let vm = &spec.config.macos.microvm;

    let cpus = if vm.cpus > 0 {
        vm.cpus.clamp(1, 32)
    } else {
        profile.cpu_cores.clamp(2, 8)
    };

    let memory_mib = if vm.memory_mib > 0 {
        vm.memory_mib.clamp(512, 65_536)
    } else {
        // Safely cap auto-derived RAM so a 64 GiB virtual profile never OOMs a 16 GiB MacBook
        (profile.mem_total_kb / 1024).clamp(2048, 8192)
    };

    let disk_gib = vm.disk_gib.clamp(8, 512);

    let mac_address = if !vm.mac_address.trim().is_empty() {
        let m = vm.mac_address.trim().to_ascii_lowercase();
        if !is_valid_mac_address(&m) {
            bail!(
                "invalid `macos.microvm.mac_address` `{}` (expected 6 colon-separated unicast hex octets, e.g. `52:54:00:aa:bb:cc`)",
                vm.mac_address
            );
        }
        m
    } else {
        profile.mac_address.clone()
    };

    let hostname = if !vm.hostname.trim().is_empty() {
        let h = vm.hostname.trim().to_string();
        if !is_valid_hostname(&h) {
            bail!(
                "invalid `macos.microvm.hostname` `{}` (only ASCII alphanumeric and `-` allowed)",
                h
            );
        }
        h
    } else {
        profile.hostname.clone()
    };

    let machine_id = if !vm.machine_id.trim().is_empty() {
        let m = vm.machine_id.trim().to_ascii_lowercase();
        if m.len() != 32 || !m.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(
                "invalid `macos.microvm.machine_id` `{}` (expected 32 hex characters)",
                vm.machine_id
            );
        }
        m
    } else {
        profile.machine_id.clone()
    };

    // Language & timezone come from `[sandbox] locale|timezone`, independent of
    // `[privacy] enabled`. A MicroVM has no host locale to inherit, so an empty
    // value falls back to the neutral built-in defaults.
    let timezone = {
        let tz = spec.config.effective_sandbox_timezone_for_backend();
        if tz.is_empty() {
            crate::config::DEFAULT_SANDBOX_TIMEZONE.to_string()
        } else {
            tz
        }
    };

    let locale = {
        let loc = spec.config.effective_sandbox_locale_for_backend();
        if loc.is_empty() {
            crate::config::DEFAULT_SANDBOX_LOCALE.to_string()
        } else {
            loc
        }
    };

    // The names are interpolated into the guest provisioning script: reject anything that is
    // not a plain locale / IANA zone name before it reaches a shell.
    crate::config::validate_timezone_name(&timezone)
        .context("invalid sandbox timezone (`[sandbox] timezone`)")?;
    crate::config::validate_locale_name(&locale)
        .context("invalid sandbox locale (`[sandbox] locale`)")?;

    let ws_leaf = spec
        .workspace
        .file_name()
        .and_then(|n| n.to_str())
        .map(sanitize_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "project".to_string());
    let guest_workspace = format!("/workspace/{}", ws_leaf);
    let guest_home = format!("/home/{}", profile.username);

    let scope_slug = sanitize_vm_instance_slug(&spec.paths.scope_label);
    let instance_name = format!("sc-{}", scope_slug);

    Ok(ResolvedVmHardware {
        instance_name,
        cpus,
        memory_mib,
        disk_gib,
        mac_address,
        hostname,
        machine_id,
        hardware_uuid: profile.hardware_uuid.clone(),
        username: profile.username.clone(),
        uid: profile.uid,
        gid: profile.gid,
        timezone,
        locale,
        guest_home,
        guest_workspace,
    })
}

/// Renders a complete Lima YAML configuration backed by **Apple `Virtualization.framework`**
/// (`vmType: "vz"` + native `virtiofs` + custom MAC/vCPU/RAM/disk + Fail-Closed UID-1000 firewall).
pub fn render_lima_vz_yaml(spec: &SandboxSpec, hw: &ResolvedVmHardware) -> Result<String> {
    let vm = &spec.config.macos.microvm;
    let host_sandbox_home = canonical_or_raw(&spec.paths.sandbox_home);
    let host_workspace = canonical_or_raw(&spec.workspace);

    let images_val = if !vm.image.trim().is_empty() {
        let img = vm.image.trim();
        let arch = if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "x86_64"
        };
        serde_yaml_ng::Value::Sequence(vec![serde_yaml_ng::to_value(serde_json::json!({
            "location": img,
            "arch": arch,
        }))?])
    } else {
        serde_yaml_ng::Value::Sequence(vec![
            serde_yaml_ng::to_value(serde_json::json!({
                "location": DEFAULT_UBUNTU_ARM64_IMAGE,
                "arch": "aarch64",
            }))?,
            serde_yaml_ng::to_value(serde_json::json!({
                "location": DEFAULT_UBUNTU_AMD64_IMAGE,
                "arch": "x86_64",
            }))?,
        ])
    };

    let provision_script = build_lima_provision_script(spec, hw, vm.isolate_network);
    let mut mounts = vec![
        serde_json::json!({
            "location": host_sandbox_home,
            "mountPoint": hw.guest_home,
            "writable": true
        }),
        serde_json::json!({
            "location": host_workspace,
            "mountPoint": hw.guest_workspace,
            "writable": true
        }),
    ];
    // Configured directory mounts (`[[filesystem.mounts]]`) as additional virtiofs shares
    let configured = spec.resolve_mounts(Path::new(&hw.guest_home))?;
    crate::sandbox::reject_shadowed_guest_path(
        &configured,
        Path::new(&hw.guest_workspace),
        "the sandbox workspace",
    )?;
    for m in &configured {
        mounts.push(serde_json::json!({
            "location": canonical_or_raw(&m.host_path),
            "mountPoint": m.guest_path.to_string_lossy(),
            "writable": m.mode == MountMode::Rw
        }));
    }

    let doc = serde_json::json!({
        "vmType": "vz",
        "vmOpts": {
            "vz": {
                "rosetta": {
                    "enabled": vm.rosetta,
                    "binfmt": vm.rosetta
                }
            }
        },
        "cpus": hw.cpus,
        "memory": format!("{}MiB", hw.memory_mib),
        "disk": format!("{}GiB", hw.disk_gib),
        "mountType": "virtiofs",
        "mounts": mounts,
        "networks": [
            {
                "vzNAT": true,
                "macAddress": hw.mac_address
            }
        ],
        "hostResolver": {
            "enabled": false
        },
        "portForwards": [
            {
                "guestIP": "0.0.0.0",
                "proto": "any",
                "ignore": true
            }
        ],
        "containerd": {
            "system": false,
            "user": false
        },
        "provision": [
            {
                "mode": "system",
                "script": provision_script
            }
        ]
    });

    let mut mapping = serde_yaml_ng::to_value(&doc)?;
    if let Some(map) = mapping.as_mapping_mut() {
        map.insert(
            serde_yaml_ng::Value::String("images".to_string()),
            images_val,
        );
    }

    let rendered = serde_yaml_ng::to_string(&mapping)?;
    Ok(format!(
        "# Auto-generated by sandbox-claude (Apple Virtualization.framework `vz` MicroVM)\n\
         # Instance: {} | MAC: {} | Hostname: {} | Machine-ID: {}\n{}",
        hw.instance_name, hw.mac_address, hw.hostname, hw.machine_id, rendered
    ))
}

fn build_lima_provision_script(
    spec: &SandboxSpec,
    hw: &ResolvedVmHardware,
    isolate_network: bool,
) -> String {
    let mut s = String::new();
    s.push_str("#!/bin/sh\nset -eu\n\n");

    // 1. Apply synthetic hostname & hosts
    s.push_str(&format!(
        "printf '%s\\n' {h} > /etc/hostname\n\
         hostname {h} || true\n\
         cat > /etc/hosts <<'EOF'\n\
         127.0.0.1\tlocalhost\n\
         127.0.1.1\t{raw_h}\n\
         ::1\t\tlocalhost ip6-localhost ip6-loopback\n\
         EOF\n\n",
        h = shell_quote(&hw.hostname),
        raw_h = hw.hostname
    ));

    // 2. Apply persistent per-account machine-id
    s.push_str(&format!(
        "printf '%s\\n' {mid} > /etc/machine-id\n\
         chmod 0444 /etc/machine-id\n\
         mkdir -p /var/lib/dbus\n\
         printf '%s\\n' {mid} > /var/lib/dbus/machine-id\n\
         chmod 0444 /var/lib/dbus/machine-id\n\n",
        mid = shell_quote(&hw.machine_id)
    ));

    // 3. Apply timezone
    if !hw.timezone.contains("..") && !hw.timezone.starts_with('/') {
        s.push_str(&format!(
            "if [ -f /usr/share/zoneinfo/{tz} ]; then\n\
               ln -sf /usr/share/zoneinfo/{tz} /etc/localtime\n\
               printf '%s\\n' {tz_q} > /etc/timezone\n\
             else\n\
               echo '[sandbox-claude] warning: timezone {tz} is missing in the MicroVM image; keeping the image default' >&2\n\
             fi\n\n",
            tz = hw.timezone,
            tz_q = shell_quote(&hw.timezone)
        ));
    }

    // 3b. Apply locale (generated inside the guest when the image does not ship it yet)
    if !hw.locale.trim().is_empty() {
        let locale_base = hw
            .locale
            .split(['.', '@'])
            .next()
            .unwrap_or_default()
            .to_string();
        s.push_str(&format!(
            "if ! locale -a 2>/dev/null | tr 'A-Z' 'a-z' | tr -d '-' | grep -qx {key_q}; then\n\
               if command -v locale-gen >/dev/null 2>&1; then\n\
                 (grep -q '^{locale} UTF-8' /etc/locale.gen 2>/dev/null || printf '%s UTF-8\\n' {locale_q} >> /etc/locale.gen) \\\n\
                   && locale-gen {locale_q} || true\n\
               elif command -v localedef >/dev/null 2>&1; then\n\
                 localedef -i {base_q} -f UTF-8 {locale_q} || true\n\
               fi\n\
             fi\n\
             printf 'LANG=%s\\nLC_ALL=%s\\n' {locale_q} {locale_q} > /etc/default/locale 2>/dev/null || true\n\n",
            key_q = shell_quote(&hw.locale.to_ascii_lowercase().replace('-', "")),
            locale = hw.locale,
            locale_q = shell_quote(&hw.locale),
            base_q = shell_quote(&locale_base),
        ));
    }

    // 4. Create isolated non-root virtual user matching DeviceProfile (UID/GID 1000)
    //    No `-s`: the guest image's own default login shell applies (`/etc/default/useradd`),
    //    and every session resolves it from the guest passwd database instead of hardcoding bash.
    s.push_str(&format!(
        "if ! id -u {u} >/dev/null 2>&1; then\n\
           if ! getent group {gid} >/dev/null 2>&1; then\n\
             groupadd -g {gid} {u} 2>/dev/null || addgroup -g {gid} {u} 2>/dev/null || true\n\
           fi\n\
           useradd -M -u {uid} -g {gid} -d {home} {u} 2>/dev/null || true\n\
         fi\n\
         mkdir -p {home}/.claude {home}/.cache {home}/.config {home}/.local/share {home}/.local/state {home}/tmp\n\n",
        u = shell_quote(&hw.username),
        uid = hw.uid,
        gid = hw.gid,
        home = shell_quote(&hw.guest_home)
    ));

    // 5. Protect Git metadata inside the guest workspace: `.git` becomes its own mount point (so
    // it cannot be renamed away and recreated), with `config` / `hooks` read-only on top; a gitlink
    // file is bound read-only. Redirect files (`commondir`, `config.worktree`) are audited on the
    // host after the session.
    if spec.config.filesystem.protect_git_hooks {
        let git = format!("{}/.git", hw.guest_workspace);
        let config = format!("{git}/config");
        let hooks = format!("{git}/hooks");
        s.push_str(&format!(
            "if [ -d {git} ] && [ ! -L {git} ]; then\n\
               mount --bind {git} {git}\n\
               for p in {config} {hooks}; do\n\
                 if [ -e \"$p\" ] && [ ! -L \"$p\" ]; then\n\
                   mount --bind \"$p\" \"$p\" && mount -o remount,ro,bind \"$p\"\n\
                 fi\n\
               done\n\
             elif [ -f {git} ] && [ ! -L {git} ]; then\n\
               mount --bind {git} {git} && mount -o remount,ro,bind {git}\n\
             fi\n\n",
            git = shell_quote(&git),
            config = shell_quote(&config),
            hooks = shell_quote(&hooks),
        ));
    }

    // 6. Fail-Closed Egress Firewall: block ALL non-loopback packets from virtual user UID 1000
    // so processes inside the MicroVM can ONLY reach the reverse-forwarded macOS host Gate proxy!
    if isolate_network {
        s.push_str(&format!(
            "# Fail-closed network lockdown for sandbox user (UID {uid}): only `lo` loopback allowed.\n\
             if command -v nft >/dev/null 2>&1; then\n\
               nft delete table inet sc_egress 2>/dev/null || true\n\
               nft add table inet sc_egress\n\
               nft add chain inet sc_egress output '{{ type filter hook output priority 0; policy accept; }}'\n\
               nft add rule inet sc_egress output meta skuid {uid} oifname != \"lo\" reject\n\
             elif command -v iptables >/dev/null 2>&1; then\n\
               iptables -D OUTPUT -m owner --uid-owner {uid} ! -o lo -j REJECT 2>/dev/null || true\n\
               iptables -A OUTPUT -m owner --uid-owner {uid} ! -o lo -j REJECT\n\
               if command -v ip6tables >/dev/null 2>&1; then\n\
                 ip6tables -D OUTPUT -m owner --uid-owner {uid} ! -o lo -j REJECT 2>/dev/null || true\n\
                 ip6tables -A OUTPUT -m owner --uid-owner {uid} ! -o lo -j REJECT\n\
               fi\n\
             fi\n",
            uid = hw.uid
        ));
    }

    s
}

/// Builds the exact `vfkit` command-line argument list for a direct Apple `Virtualization.framework`
/// MicroVM (`--cpus`, `--memory`, `virtio-blk`, `virtio-fs`, `virtio-vsock`, optional `virtio-net`).
pub fn build_vfkit_args(
    spec: &SandboxSpec,
    hw: &ResolvedVmHardware,
    efi_vars_path: &Path,
) -> Result<Vec<String>> {
    let vm = &spec.config.macos.microvm;
    if vm.rootfs.trim().is_empty() {
        bail!(
            "`macos.microvm.engine = \"vfkit\"` requires `macos.microvm.rootfs` pointing to a Linux disk image (.img/.raw)"
        );
    }

    let mut args: Vec<String> = Vec::new();
    args.extend(["--cpus".into(), hw.cpus.to_string()]);
    args.extend(["--memory".into(), hw.memory_mib.to_string()]);

    if !vm.kernel.trim().is_empty() {
        let cmdline = format!(
            "console=hvc0 root=/dev/vda rw quiet sc.hostname={} sc.machine_id={} sc.vsock_port={}",
            hw.hostname, hw.machine_id, vm.vsock_port
        );
        let mut bl = format!("linux,kernel={}", expand_tilde(vm.kernel.trim(), &spec.host_home).display());
        if !vm.initrd.trim().is_empty() {
            bl.push_str(&format!(
                ",initrd={}",
                expand_tilde(vm.initrd.trim(), &spec.host_home).display()
            ));
        }
        bl.push_str(&format!(",cmdline={}", cmdline));
        args.extend(["--bootloader".into(), bl]);
    } else {
        args.extend([
            "--bootloader".into(),
            format!("efi,variable-store={},create", efi_vars_path.display()),
        ]);
    }

    let rootfs_path = expand_tilde(vm.rootfs.trim(), &spec.host_home);
    args.extend([
        "--device".into(),
        format!("virtio-blk,path={}", rootfs_path.display()),
    ]);

    args.extend([
        "--device".into(),
        format!(
            "virtio-fs,sharedDir={},mountTag=home",
            canonical_or_raw(&spec.paths.sandbox_home)
        ),
    ]);
    args.extend([
        "--device".into(),
        format!(
            "virtio-fs,sharedDir={},mountTag=workspace",
            canonical_or_raw(&spec.workspace)
        ),
    ]);

    // Configured directory mounts (`[[filesystem.mounts]]`) as extra virtio-fs shares.
    // The guest init mounts each tag at its guest path; see `write_vfkit_mount_manifest`.
    let configured = spec.resolve_mounts(Path::new(&hw.guest_home))?;
    crate::sandbox::reject_shadowed_guest_path(
        &configured,
        Path::new(&hw.guest_workspace),
        "the sandbox workspace",
    )?;
    for (idx, m) in configured.iter().enumerate() {
        args.extend([
            "--device".into(),
            format!(
                "virtio-fs,sharedDir={},mountTag={}",
                canonical_or_raw(&m.host_path),
                vfkit_mount_tag(idx)
            ),
        ]);
    }

    if let Some(gate_sock) = &spec.proxy_unix_sock {
        args.extend([
            "--device".into(),
            format!(
                "virtio-vsock,port={},socketURL={}",
                vm.vsock_port,
                gate_sock.display()
            ),
        ]);
    }

    if vm.attach_virtio_net {
        args.extend([
            "--device".into(),
            format!("virtio-net,nat,mac={}", hw.mac_address),
        ]);
    }

    args.extend(["--device".into(), "virtio-rng".into()]);
    args.extend(["--device".into(), "virtio-serial,stdio".into()]);

    Ok(args)
}

/// File name of the guest-side language/timezone helper written next to `.sc-vm-identity.json`.
pub const VFKIT_GUEST_LOCALE_SCRIPT_NAME: &str = ".sc-vm-apply-locale-timezone.sh";

/// Placeholder in [`VFKIT_GUEST_LOCALE_SCRIPT_TEMPLATE`] replaced by the guest path of
/// `.sc-vm-identity.json`.
const VFKIT_IDENTITY_PLACEHOLDER: &str = "__SC_VM_IDENTITY__";

/// Guest-side helper that applies the sandbox language & timezone inside a `vfkit` MicroVM.
///
/// `vfkit` boots a user-supplied rootfs, so the guest init owns mounting the `virtio-fs` shares
/// (`home`, `workspace`, `sc-mount-N`). This POSIX `sh` script is written into the sandbox home
/// (which the guest init mounts at `hw.guest_home`) so that init can run — or source — it after
/// mounting `home`; it reads `.sc-vm-identity.json` and needs no `jq`.
///
/// It never calls `exit` and never sets shell options, so sourcing it cannot terminate or
/// reconfigure the guest init.
const VFKIT_GUEST_LOCALE_SCRIPT_TEMPLATE: &str = r##"#!/bin/sh
# Auto-generated by sandbox-claude: applies the sandbox language & timezone inside a `vfkit` guest.
#
# `vfkit` boots a user-supplied rootfs, so the guest init owns mounting the virtio-fs shares.
# After mounting the `home` share at the guest home, run or source this script from that init:
#
#   sh <guest_home>/.sc-vm-apply-locale-timezone.sh   # run: writes /etc/localtime, /etc/timezone,
#   .  <guest_home>/.sc-vm-apply-locale-timezone.sh   #      /etc/default/locale, /etc/profile.d/...
#                                                     # source: also exports TZ/LANG/LC_ALL/LC_CTYPE
#                                                     #         into the current shell
#
# Override the identity file with SC_VM_IDENTITY=/path/to/.sc-vm-identity.json.
# Safe to run repeatedly; never exits the calling shell (so it can be sourced).

apply_sandbox_locale_timezone() {
  identity="${SC_VM_IDENTITY:-__SC_VM_IDENTITY__}"
  if [ ! -f "$identity" ]; then
    echo "[sandbox-claude] $identity not found; keeping the guest image language/timezone" >&2
    return 0
  fi

  # Top-level string field, without requiring jq.
  json_str() {
    sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$identity" | head -n 1
  }
  # Only ASCII letters, digits and _ - . @ + / may ever reach /etc or the shell.
  is_safe() {
    [ -n "$1" ] && [ -z "$(printf '%s' "$1" | tr -d 'A-Za-z0-9_.@+/-')" ]
  }
  # IANA zone names are relative and never contain `..` (no escaping the zoneinfo database).
  is_safe_zone() {
    case "$1" in
      /*|*..*) return 1 ;;
    esac
    is_safe "$1"
  }
  # Locale names never contain `/` or `..`.
  is_safe_locale() {
    case "$1" in
      */*|*..*) return 1 ;;
    esac
    is_safe "$1"
  }
  locale_key() {
    printf '%s' "$1" | tr 'A-Z' 'a-z' | tr -d '-'
  }
  locale_available() {
    case "$(locale_key "$1")" in
      c|posix|c.utf8) return 0 ;;
    esac
    locale -a 2>/dev/null | tr 'A-Z' 'a-z' | tr -d '-' | grep -qx "$(locale_key "$1")"
  }

  tz_name="$(json_str timezone)"
  locale_name="$(json_str locale)"

  if [ -n "$tz_name" ]; then
    if ! is_safe_zone "$tz_name"; then
      echo "[sandbox-claude] refusing suspicious timezone '$tz_name'" >&2
    elif [ -f "/usr/share/zoneinfo/$tz_name" ]; then
      ( ln -sf "/usr/share/zoneinfo/$tz_name" /etc/localtime ) 2>/dev/null || true
      ( printf '%s\n' "$tz_name" > /etc/timezone ) 2>/dev/null || true
      export TZ="$tz_name"
    else
      echo "[sandbox-claude] warning: timezone '$tz_name' is missing in the guest image; keeping the image default" >&2
    fi
  fi

  if [ -n "$locale_name" ]; then
    if ! is_safe_locale "$locale_name"; then
      echo "[sandbox-claude] refusing suspicious locale '$locale_name'" >&2
      return 0
    fi
    if ! locale_available "$locale_name"; then
      if command -v locale-gen >/dev/null 2>&1; then
        ( grep -q "^$locale_name UTF-8" /etc/locale.gen 2>/dev/null \
            || printf '%s UTF-8\n' "$locale_name" >> /etc/locale.gen ) \
          && locale-gen "$locale_name" >/dev/null 2>&1 || true
      elif command -v localedef >/dev/null 2>&1; then
        localedef -i "$(printf '%s' "$locale_name" | cut -d. -f1 | cut -d@ -f1)" \
          -f UTF-8 "$locale_name" >/dev/null 2>&1 || true
      fi
    fi
    if locale_available "$locale_name"; then
      ( mkdir -p /etc/default /etc/profile.d \
          && printf 'LANG=%s\nLC_ALL=%s\n' "$locale_name" "$locale_name" > /etc/default/locale \
          && printf 'export LANG=%s\nexport LC_ALL=%s\nexport LC_CTYPE=%s\n' \
               "$locale_name" "$locale_name" "$locale_name" > /etc/profile.d/sc-sandbox-locale.sh ) \
        2>/dev/null || true
      export LANG="$locale_name" LC_ALL="$locale_name" LC_CTYPE="$locale_name"
    else
      echo "[sandbox-claude] warning: locale '$locale_name' is not available in the guest image (generate it with locale-gen/localedef); keeping the image default" >&2
    fi
  fi

  return 0
}

apply_sandbox_locale_timezone
"##;

/// Renders the guest-side language/timezone helper for the `vfkit` MicroVM backend, with the
/// default identity path baked in (`<guest_home>/.sc-vm-identity.json`).
pub fn render_vfkit_guest_locale_timezone_script(guest_home: &str) -> String {
    // The path is interpolated into a double-quoted shell string: keep it to plain path characters.
    let safe_home = if !guest_home.is_empty()
        && guest_home
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
    {
        guest_home
    } else {
        "/home/sandbox"
    };
    VFKIT_GUEST_LOCALE_SCRIPT_TEMPLATE.replace(
        VFKIT_IDENTITY_PLACEHOLDER,
        &format!("{}/.sc-vm-identity.json", safe_home.trim_end_matches('/')),
    )
}

/// Writes the guest-side language/timezone helper (mode `0755`) into the sandbox home, next to
/// `.sc-vm-identity.json`, so a `vfkit` guest init can run or source it.
pub fn write_vfkit_guest_locale_timezone_script(
    sandbox_home: &Path,
    guest_home: &str,
) -> Result<PathBuf> {
    let path = sandbox_home.join(VFKIT_GUEST_LOCALE_SCRIPT_NAME);
    std::fs::write(
        &path,
        render_vfkit_guest_locale_timezone_script(guest_home),
    )
    .with_context(|| {
        format!(
            "failed to write vfkit guest locale/timezone helper {}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755));
    }
    Ok(path)
}

/// Resolves the macOS MicroVM engine binary (`limactl` or `vfkit`) from explicit config or `PATH`.
pub fn resolve_microvm_binary(vm: &MacOsMicroVmConfig) -> Result<PathBuf> {
    if !vm.binary.trim().is_empty() {
        let p = PathBuf::from(vm.binary.trim());
        if p.is_file() {
            return Ok(p);
        }
        bail!(
            "configured `macos.microvm.binary` not found: {}",
            p.display()
        );
    }
    let bin_name = match vm.engine {
        MacOsMicroVmEngine::Lima => "limactl",
        MacOsMicroVmEngine::Vfkit => "vfkit",
    };
    crate::claude_bin::which_in_path(bin_name).with_context(|| match vm.engine {
        MacOsMicroVmEngine::Lima => {
            "Apple Virtualization.framework MicroVM backend requires `limactl` (`brew install lima`)"
        }
        MacOsMicroVmEngine::Vfkit => {
            "Apple Virtualization.framework MicroVM backend requires `vfkit` (`brew install vfkit`)"
        }
    })
}

/// `virtio-fs` mount tag used for the Nth configured `[[filesystem.mounts]]` entry in `vfkit` mode.
pub fn vfkit_mount_tag(idx: usize) -> String {
    format!("sc-mount-{}", idx)
}

/// Writes the guest-side mount manifest consumed by the `vfkit` guest init: every entry maps a
/// `virtio-fs` tag to the guest path it must be mounted at (read-only unless `mode = "rw"`).
pub fn write_vfkit_mount_manifest(sandbox_home: &Path, mounts: &[ResolvedMount]) -> Result<PathBuf> {
    let entries: Vec<serde_json::Value> = mounts
        .iter()
        .enumerate()
        .map(|(idx, m)| {
            serde_json::json!({
                "tag": vfkit_mount_tag(idx),
                "host": m.host_path.to_string_lossy(),
                "guest": m.guest_path.to_string_lossy(),
                "mode": m.mode.to_string(),
            })
        })
        .collect();
    let path = sandbox_home.join(".sc-vm-mounts.json");
    std::fs::write(&path, serde_json::to_string_pretty(&entries)?)
        .with_context(|| format!("failed to write vfkit mount manifest {}", path.display()))?;
    Ok(path)
}

/// Main macOS MicroVM entry point (dispatches to Lima `vz` or direct `vfkit`).
#[cfg(target_os = "macos")]
pub async fn run_macos_microvm_sandbox(spec: &SandboxSpec) -> Result<i32> {
    let profile = match &spec.device_profile {
        Some(p) => p.clone(),
        None => crate::device_identity::load_or_create_profile(&spec.paths.sandbox_home)?,
    };
    let hw = resolve_vm_hardware(spec, &profile)?;

    match spec.config.macos.microvm.engine {
        MacOsMicroVmEngine::Lima => run_lima_vz_sandbox(spec, &hw).await,
        MacOsMicroVmEngine::Vfkit => run_vfkit_sandbox(spec, &hw).await,
    }
}

#[cfg(target_os = "macos")]
async fn run_lima_vz_sandbox(spec: &SandboxSpec, hw: &ResolvedVmHardware) -> Result<i32> {
    use std::process::Stdio;

    let limactl = resolve_microvm_binary(&spec.config.macos.microvm)?;
    let gate_port = spec
        .proxy_tcp_port
        .context("macOS Lima MicroVM requires host Gate TCP proxy port")?;

    let vm_dir = spec
        .paths
        .sandbox_home
        .parent()
        .unwrap_or(&spec.paths.sandbox_home)
        .join("vm");
    std::fs::create_dir_all(&vm_dir)?;
    let yaml_path = vm_dir.join("lima-vz.yaml");
    let hash_path = vm_dir.join("lima-vz.hash");

    let yaml = render_lima_vz_yaml(spec, hw)?;
    let new_hash = fnv1a_hex(yaml.as_bytes());
    let prev_hash = std::fs::read_to_string(&hash_path).unwrap_or_default();
    let config_changed = prev_hash.trim() != new_hash;
    std::fs::write(&yaml_path, &yaml)
        .with_context(|| format!("failed to write Lima vz config {}", yaml_path.display()))?;
    let yaml_path_str = yaml_path.to_string_lossy().into_owned();

    let instance_state = query_lima_instance_state(&limactl, &hw.instance_name).await;
    match instance_state.as_deref() {
        None => {
            eprintln!(
                "[sandbox-claude] Provisioning Apple Virtualization.framework MicroVM `{}` (cpus={}, mem={}MiB, mac={}, host={})...",
                hw.instance_name, hw.cpus, hw.memory_mib, hw.mac_address, hw.hostname
            );
            run_limactl_checked(
                &limactl,
                &[
                    "start",
                    "--name",
                    &hw.instance_name,
                    "--tty=false",
                    &yaml_path_str,
                ],
            )
            .await?;
            let _ = std::fs::write(&hash_path, &new_hash);
        }
        Some(_) if config_changed => {
            eprintln!(
                "[sandbox-claude] Updating Apple Virtualization.framework MicroVM `{}` for new workspace/hardware profile...",
                hw.instance_name
            );
            let _ = run_limactl_checked(&limactl, &["delete", "--force", &hw.instance_name]).await;
            run_limactl_checked(
                &limactl,
                &[
                    "start",
                    "--name",
                    &hw.instance_name,
                    "--tty=false",
                    &yaml_path_str,
                ],
            )
            .await?;
            let _ = std::fs::write(&hash_path, &new_hash);
        }
        Some("Running") => {}
        Some(_) => {
            eprintln!(
                "[sandbox-claude] Starting Apple Virtualization.framework MicroVM `{}`...",
                hw.instance_name
            );
            run_limactl_checked(&limactl, &["start", "--tty=false", &hw.instance_name]).await?;
        }
    }

    let lima_home = std::env::var_os("LIMA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| spec.host_home.join(".lima"));
    let ssh_config = lima_home.join(&hw.instance_name).join("ssh.config");
    if !ssh_config.is_file() {
        bail!(
            "Lima SSH config not found at {} after starting `{}`",
            ssh_config.display(),
            hw.instance_name
        );
    }

    let remote_cmd = build_lima_guest_exec_command(spec, hw, GUEST_GATE_TUNNEL_PORT);

    let mut ssh_cmd = tokio::process::Command::new("ssh");
    ssh_cmd
        .arg("-F")
        .arg(&ssh_config)
        .arg("-o")
        .arg("ExitOnForwardFailure=yes")
        .arg("-o")
        .arg("LogLevel=ERROR")
        .arg("-R")
        .arg(format!(
            "127.0.0.1:{}:127.0.0.1:{}",
            GUEST_GATE_TUNNEL_PORT, gate_port
        ));

    if crate::account::is_interactive_tty() {
        ssh_cmd.arg("-t");
    }

    ssh_cmd
        .arg(format!("lima-{}", hw.instance_name))
        .arg("--")
        .arg(remote_cmd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = ssh_cmd
        .spawn()
        .context("failed to attach to Apple Virtualization.framework MicroVM via SSH")?;
    let status = child.wait().await?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(target_os = "macos")]
async fn query_lima_instance_state(limactl: &Path, instance: &str) -> Option<String> {
    let out = tokio::process::Command::new(limactl)
        .args(["list", "--json", instance])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if val.get("name").and_then(|v| v.as_str()) == Some(instance) {
                return val
                    .get("status")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
async fn run_limactl_checked(limactl: &Path, args: &[&str]) -> Result<()> {
    use std::process::Stdio;
    let status = tokio::process::Command::new(limactl)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .with_context(|| format!("failed to run `{} {}`", limactl.display(), args.join(" ")))?;
    if !status.success() {
        bail!(
            "`limactl {}` exited with status {:?}",
            args.join(" "),
            status.code()
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn run_vfkit_sandbox(spec: &SandboxSpec, hw: &ResolvedVmHardware) -> Result<i32> {
    use std::process::Stdio;

    let vfkit = resolve_microvm_binary(&spec.config.macos.microvm)?;
    let vm_dir = spec
        .paths
        .sandbox_home
        .parent()
        .unwrap_or(&spec.paths.sandbox_home)
        .join("vm");
    std::fs::create_dir_all(&vm_dir)?;
    let efi_vars = vm_dir.join("efi-vars.fd");

    // Expose identity & proxy bootstrap metadata to the guest over virtiofs `home`
    let guest_meta = serde_json::json!({
        "hostname": hw.hostname,
        "username": hw.username,
        "uid": hw.uid,
        "gid": hw.gid,
        "machine_id": hw.machine_id,
        "hardware_uuid": hw.hardware_uuid,
        "mac_address": hw.mac_address,
        "timezone": hw.timezone,
        "locale": hw.locale,
        "workspace": hw.guest_workspace,
        "vsock_port": spec.config.macos.microvm.vsock_port,
        "proxy_token": spec.proxy_token,
    });
    let meta_path = spec.paths.sandbox_home.join(".sc-vm-identity.json");
    let _ = std::fs::write(&meta_path, serde_json::to_string_pretty(&guest_meta)?);

    // The guest init owns everything inside the VM, so hand it a ready-to-run helper that applies
    // the sandbox language & timezone from the identity JSON above.
    write_vfkit_guest_locale_timezone_script(&spec.paths.sandbox_home, &hw.guest_home)?;
    eprintln!(
        "[sandbox-claude] note: the `vfkit` guest init must apply the sandbox language/timezone: after mounting the `home` virtio-fs share at {}, run `sh {}/{}` (or source it); see examples/vfkit/guest-init.example.sh",
        hw.guest_home, hw.guest_home, VFKIT_GUEST_LOCALE_SCRIPT_NAME
    );

    // Configured mounts are exposed as extra `virtio-fs` tags; hand the guest init a manifest so it
    // knows where (and how) to mount them.
    let mounts = spec.resolve_mounts(Path::new(&hw.guest_home))?;
    let manifest_path = write_vfkit_mount_manifest(&spec.paths.sandbox_home, &mounts)?;
    if !mounts.is_empty() {
        eprintln!(
            "[sandbox-claude] note: `vfkit` exposes configured mounts as virtio-fs tags; the guest init must mount them (`mount -t virtiofs <tag> <guest>`, read-only unless mode = \"rw\"): see {}",
            manifest_path.display()
        );
    }

    // If host Gate is TCP-only (macOS shared daemon / standalone), spin up a local Unix->TCP bridge
    // so `vfkit`'s `virtio-vsock` maps directly to our authenticated host Gate proxy.
    let (effective_spec, bridge_task, bridge_sock) = if spec.proxy_unix_sock.is_some() {
        (spec.clone(), None, None)
    } else if let Some(tcp_port) = spec.proxy_tcp_port {
        use std::os::unix::fs::PermissionsExt;
        let sock_path = spec
            .paths
            .run_dir
            .join(format!("vfkit-vsock-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let listener = tokio::net::UnixListener::bind(&sock_path).with_context(|| {
            format!(
                "failed to bind vfkit vsock bridge socket {}",
                sock_path.display()
            )
        })?;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut unix_stream, _)) => {
                        tokio::spawn(async move {
                            if let Ok(mut tcp) =
                                tokio::net::TcpStream::connect(("127.0.0.1", tcp_port)).await
                            {
                                let _ = tokio::io::copy_bidirectional(&mut unix_stream, &mut tcp)
                                    .await;
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        });
        let mut s = spec.clone();
        s.proxy_unix_sock = Some(sock_path.clone());
        (s, Some(task), Some(sock_path))
    } else {
        (spec.clone(), None, None)
    };

    let args = build_vfkit_args(&effective_spec, hw, &efi_vars)?;
    let mut child = tokio::process::Command::new(&vfkit)
        .args(&args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to launch `vfkit` at {}", vfkit.display()))?;
    let status = child.wait().await?;

    if let Some(t) = bridge_task {
        t.abort();
    }
    if let Some(p) = bridge_sock {
        let _ = std::fs::remove_file(p);
    }
    Ok(status.code().unwrap_or(1))
}

/// Builds the remote command executed inside the Lima `vz` Linux guest as virtual user `hw.username` (UID 1000).
pub fn build_lima_guest_exec_command(
    spec: &SandboxSpec,
    hw: &ResolvedVmHardware,
    guest_proxy_port: u16,
) -> String {
    let (http_proxy, socks_proxy) = match &spec.proxy_token {
        Some(tok) => (
            format!("http://gate:{}@127.0.0.1:{}", tok, guest_proxy_port),
            format!("socks5h://gate:{}@127.0.0.1:{}", tok, guest_proxy_port),
        ),
        None => (
            format!("http://127.0.0.1:{}", guest_proxy_port),
            format!("socks5h://127.0.0.1:{}", guest_proxy_port),
        ),
    };

    // Sandbox PATH inside the guest: also used to resolve `claude` before a login shell runs.
    let guest_path = format!(
        "{}/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        hw.guest_home
    );

    let mut exports = vec![
        format!("HOME={}", shell_quote(&hw.guest_home)),
        format!("USER={}", shell_quote(&hw.username)),
        format!("LOGNAME={}", shell_quote(&hw.username)),
        format!("CLAUDE_CONFIG_DIR={}", shell_quote(&format!("{}/.claude", hw.guest_home))),
        format!("XDG_CACHE_HOME={}", shell_quote(&format!("{}/.cache", hw.guest_home))),
        format!("XDG_CONFIG_HOME={}", shell_quote(&format!("{}/.config", hw.guest_home))),
        format!("XDG_DATA_HOME={}", shell_quote(&format!("{}/.local/share", hw.guest_home))),
        format!("XDG_STATE_HOME={}", shell_quote(&format!("{}/.local/state", hw.guest_home))),
        format!("TMPDIR={}", shell_quote(&format!("{}/tmp", hw.guest_home))),
        format!("TZ={}", shell_quote(&hw.timezone)),
        format!("LANG={}", shell_quote(&hw.locale)),
        format!("LC_ALL={}", shell_quote(&hw.locale)),
        format!("HTTP_PROXY={}", shell_quote(&http_proxy)),
        format!("HTTPS_PROXY={}", shell_quote(&http_proxy)),
        format!("http_proxy={}", shell_quote(&http_proxy)),
        format!("https_proxy={}", shell_quote(&http_proxy)),
        format!("ALL_PROXY={}", shell_quote(&socks_proxy)),
        format!("all_proxy={}", shell_quote(&socks_proxy)),
        "NO_PROXY='localhost,127.0.0.1'".to_string(),
        "no_proxy='localhost,127.0.0.1'".to_string(),
        "DISABLE_AUTOUPDATER='1'".to_string(),
        format!("PATH={}", shell_quote(&guest_path)),
    ];
    exports.push("BROWSER='none'".to_string());

    // The guest owns its shell: resolve the virtual user's login shell from the guest passwd
    // database (never a hardcoded bash) before `env -i` wipes the environment.
    let mut prelude = format!(
        "SC_SHELL=\"$(getent passwd {u} 2>/dev/null | cut -d: -f7)\"; \
         [ -n \"$SC_SHELL\" ] || SC_SHELL=\"$(awk -F: -v u={u} '$1 == u {{ print $7 }}' /etc/passwd 2>/dev/null | head -n 1)\"; \
         [ -n \"$SC_SHELL\" ] && [ -x \"$SC_SHELL\" ] || SC_SHELL=/bin/sh; ",
        u = shell_quote(&hw.username)
    );

    let inner_cmd = match &spec.target {
        SandboxTarget::Shell { args } => {
            if args.is_empty() {
                "exec \"$SC_SHELL\" -l".to_string()
            } else {
                let quoted: Vec<String> = args.iter().map(|a| shell_quote(a)).collect();
                format!("exec \"$SC_SHELL\" {}", quoted.join(" "))
            }
        }
        SandboxTarget::Claude { args, .. } => {
            // A login shell may rewrite PATH, so `claude` is resolved with the sandbox PATH here
            // and handed to the shell by absolute path.
            prelude.push_str(&format!(
                "SC_CLAUDE=\"$(PATH={path}; export PATH; command -v claude 2>/dev/null || true)\"; \
                 if [ -z \"$SC_CLAUDE\" ]; then \
                   echo '[sandbox-claude] Linux `claude` binary not yet installed inside MicroVM. Install it inside `sc shell` (e.g. `curl -fsSL https://claude.ai/install.sh | bash`) through the isolated Gate proxy.' >&2; \
                   exit 127; \
                 fi; ",
                path = shell_quote(&guest_path)
            ));
            let quoted: Vec<String> = args.iter().map(|a| shell_quote(a)).collect();
            if quoted.is_empty() {
                "exec \"$SC_CLAUDE\"".to_string()
            } else {
                format!("exec \"$SC_CLAUDE\" {}", quoted.join(" "))
            }
        }
    };

    let user_script = format!(
        "{prelude}cd {ws} && exec env -i {exports} SHELL=\"$SC_SHELL\" SC_SHELL=\"$SC_SHELL\" SC_CLAUDE=\"$SC_CLAUDE\" \"$SC_SHELL\" -l -c {inner}",
        prelude = prelude,
        ws = shell_quote(&hw.guest_workspace),
        exports = exports.join(" "),
        inner = shell_quote(&inner_cmd)
    );

    format!(
        "sudo -n -u {} /bin/sh -c {}",
        shell_quote(&hw.username),
        shell_quote(&user_script)
    )
}

fn canonical_or_raw(p: &Path) -> String {
    std::fs::canonicalize(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn expand_tilde(path: &str, host_home: &Path) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        host_home.join(rest)
    } else {
        PathBuf::from(path)
    }
}

pub(crate) fn sanitize_vm_instance_slug(scope: &str) -> String {
    let cleaned: String = scope
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 63
        && !h.starts_with('-')
        && !h.ends_with('-')
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn shell_quote(s: &str) -> String {
    crate::sandbox::shell_quote(s)
}

fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, MacOsBackend};
    use crate::paths::GatePaths;

    fn sample_macos_vm_spec() -> (SandboxSpec, DeviceProfile) {
        let mut cfg = Config::default();
        cfg.macos.backend = MacOsBackend::Microvm;
        cfg.macos.microvm.engine = MacOsMicroVmEngine::Lima;
        cfg.macos.microvm.cpus = 4;
        cfg.macos.microvm.memory_mib = 4096;
        cfg.macos.microvm.mac_address = "52:54:00:aa:bb:cc".into();
        // Keep rendered VM configs deterministic: individual tests opt into mounts explicitly.
        cfg.filesystem.mounts.clear();

        let profile = DeviceProfile {
            version: 1,
            hostname: "workstation-77a1".into(),
            username: "alex".into(),
            uid: 1000,
            gid: 1000,
            machine_id: "0123456789abcdef0123456789abcdef".into(),
            boot_id: "11111111-2222-4333-8444-555555555555".into(),
            boot_id_btime: None,
            root_fs_uuid: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            hardware_uuid: "99999999-8888-4777-8666-555555555555".into(),
            mac_address: "52:54:00:11:22:33".into(),
            cpu_model: "ARM Neoverse-N1".into(),
            cpu_cores: 8,
            mem_total_kb: 32_458_624,
            uptime_base_sec: 12_345,
            kernel_cmdline: "ro quiet".into(),
            proc_version: "Linux version 6.8.0-49-generic".into(),
        };

        let spec = SandboxSpec {
            workspace: PathBuf::from("/Users/alice/projects/demo"),
            host_home: PathBuf::from("/Users/alice"),
            paths: GatePaths {
                data_root: PathBuf::from("/Users/alice/.local/share/sandbox-claude"),
                sandbox_home: PathBuf::from(
                    "/Users/alice/.local/share/sandbox-claude/pools/work/home",
                ),
                claude_config_dir: PathBuf::from(
                    "/Users/alice/.local/share/sandbox-claude/pools/work/home/.claude",
                ),
                run_dir: PathBuf::from("/Users/alice/.local/share/sandbox-claude/run"),
                logs_dir: PathBuf::from("/Users/alice/.local/share/sandbox-claude/logs"),
                shared_claude: true,
                scope_label: "shared:work".into(),
            },
            target: SandboxTarget::Shell { args: vec![] },
            config: cfg,
            proxy_unix_sock: Some(PathBuf::from("/Users/alice/.local/share/sandbox-claude/run/gate.sock")),
            proxy_tcp_port: Some(43210),
            proxy_token: Some("tok123".into()),
            shared_tun_holder_pid: None,
            shared_resolv_conf: None,
            toolchains: vec![],
            device_profile: Some(profile.clone()),
            workspace_guard: None,
        };

        (spec, profile)
    }

    #[test]
    fn lima_vz_yaml_uses_apple_virtualization_custom_hardware_and_fail_closed_firewall() {
        let (spec, profile) = sample_macos_vm_spec();
        let hw = resolve_vm_hardware(&spec, &profile).unwrap();
        assert_eq!(hw.instance_name, "sc-shared-work");
        assert_eq!(hw.cpus, 4);
        assert_eq!(hw.memory_mib, 4096);
        assert_eq!(hw.mac_address, "52:54:00:aa:bb:cc");
        assert_eq!(hw.hostname, "workstation-77a1");
        assert_eq!(hw.guest_workspace, "/workspace/demo");
        assert_eq!(hw.guest_home, "/home/alex");

        let yaml = render_lima_vz_yaml(&spec, &hw).unwrap();
        let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(&yaml).unwrap();
        assert_eq!(parsed["vmType"].as_str(), Some("vz"));
        assert_eq!(parsed["mountType"].as_str(), Some("virtiofs"));
        assert_eq!(parsed["cpus"].as_u64(), Some(4));
        assert_eq!(parsed["memory"].as_str(), Some("4096MiB"));
        assert_eq!(parsed["networks"][0]["vzNAT"].as_bool(), Some(true));
        assert_eq!(
            parsed["networks"][0]["macAddress"].as_str(),
            Some("52:54:00:aa:bb:cc")
        );
        assert_eq!(parsed["hostResolver"]["enabled"].as_bool(), Some(false));
        let script = parsed["provision"][0]["script"].as_str().unwrap();
        assert!(script.contains("0123456789abcdef0123456789abcdef"));
        assert!(script.contains("meta skuid 1000 oifname != \"lo\" reject"));
        // Host home `/Users/alice` root must never be mounted
        let mounts = parsed["mounts"].as_sequence().unwrap();
        assert_eq!(mounts.len(), 2);
        assert!(mounts
            .iter()
            .all(|m| m["location"].as_str() != Some("/Users/alice") && m["location"].as_str() != Some("~")));
    }

    #[test]
    fn microvm_applies_sandbox_locale_and_timezone_regardless_of_privacy() {
        let (mut spec, profile) = sample_macos_vm_spec();
        spec.config.privacy.enabled = false;
        spec.config.sandbox.locale = Some("zh-CN".into());
        spec.config.sandbox.timezone = Some("Asia/Shanghai".into());

        let hw = resolve_vm_hardware(&spec, &profile).unwrap();
        assert_eq!(hw.locale, "zh_CN.UTF-8");
        assert_eq!(hw.timezone, "Asia/Shanghai");

        let script = build_lima_provision_script(&spec, &hw, true);
        assert!(script.contains("/usr/share/zoneinfo/Asia/Shanghai"), "{script}");
        assert!(script.contains("locale-gen 'zh_CN.UTF-8'"), "{script}");
        assert!(script.contains("localedef -i 'zh_CN' -f UTF-8 'zh_CN.UTF-8'"), "{script}");

        // Guest exec exports the same values (shell-quoted inside `sh -c '...'`)
        let exec = build_lima_guest_exec_command(&spec, &hw, 18089);
        assert!(exec.contains("TZ=") && exec.contains("Asia/Shanghai"), "{exec}");
        assert!(exec.contains("LANG=") && exec.contains("zh_CN.UTF-8"), "{exec}");
        assert!(exec.contains("LC_ALL=") && exec.contains("zh_CN.UTF-8"), "{exec}");

        // Empty values fall back to the neutral built-in defaults (a VM has no host to inherit)
        spec.config.sandbox.locale = Some(String::new());
        spec.config.sandbox.timezone = Some(String::new());
        let hw = resolve_vm_hardware(&spec, &profile).unwrap();
        assert_eq!(hw.locale, crate::config::DEFAULT_SANDBOX_LOCALE);
        assert_eq!(hw.timezone, crate::config::DEFAULT_SANDBOX_TIMEZONE);

        // Malformed names never reach the provisioning shell
        spec.config.sandbox.timezone = Some("../../etc/shadow".into());
        assert!(resolve_vm_hardware(&spec, &profile).is_err());
        spec.config.sandbox.timezone = Some("UTC".into());
        spec.config.sandbox.locale = Some("zh CN".into());
        assert!(resolve_vm_hardware(&spec, &profile).is_err());
    }

    #[test]
    fn vfkit_guest_locale_timezone_script_is_written_and_is_valid_posix_sh() {
        let root = std::env::temp_dir().join(format!("sc-vfkit-locale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let path = write_vfkit_guest_locale_timezone_script(&root, "/home/alex").unwrap();
        assert_eq!(path, root.join(VFKIT_GUEST_LOCALE_SCRIPT_NAME));
        let script = std::fs::read_to_string(&path).unwrap();

        // Reads exactly the fields `run_vfkit_sandbox` writes into `.sc-vm-identity.json`
        assert!(
            script.contains("\"${SC_VM_IDENTITY:-/home/alex/.sc-vm-identity.json}\""),
            "{script}"
        );
        assert!(script.contains("json_str timezone"), "{script}");
        assert!(script.contains("json_str locale"), "{script}");
        // Applies timezone + locale inside the guest
        assert!(script.contains("/usr/share/zoneinfo/$tz_name"), "{script}");
        assert!(script.contains("/etc/localtime"), "{script}");
        assert!(script.contains("/etc/timezone"), "{script}");
        assert!(script.contains("locale-gen"), "{script}");
        assert!(script.contains("localedef"), "{script}");
        assert!(script.contains("/etc/profile.d/sc-sandbox-locale.sh"), "{script}");
        // Host-side validation is repeated in the guest before touching /etc
        assert!(script.contains("is_safe"), "{script}");
        // Must stay sourceable: no `exit`, no shell option changes
        assert!(!script.contains("\nexit "), "{script}");
        assert!(!script.contains("set -e"), "{script}");
        assert!(!script.contains("$(dirname \"$0\")"), "{script}");

        // A hostile guest home must never be interpolated into the shell string
        let evil = render_vfkit_guest_locale_timezone_script("/home/\"; rm -rf /; \"");
        assert!(
            evil.contains("\"${SC_VM_IDENTITY:-/home/sandbox/.sc-vm-identity.json}\""),
            "{evil}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_ne!(mode & 0o111, 0, "helper must be executable (mode {:o})", mode);
        }

        // Must stay valid POSIX sh
        if let Ok(status) = std::process::Command::new("sh")
            .arg("-n")
            .arg(&path)
            .status()
        {
            assert!(status.success(), "guest helper is not valid POSIX sh");
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn vfkit_args_configure_apple_vz_hardware_virtiofs_and_airgapped_vsock() {
        let (mut spec, profile) = sample_macos_vm_spec();
        spec.config.macos.microvm.engine = MacOsMicroVmEngine::Vfkit;
        spec.config.macos.microvm.rootfs = "/tmp/linux-rootfs.img".into();
        spec.config.macos.microvm.kernel = "/tmp/vmlinuz".into();
        spec.config.macos.microvm.initrd = "/tmp/initrd.img".into();
        spec.config.macos.microvm.vsock_port = 5050;
        spec.config.macos.microvm.attach_virtio_net = false;

        let hw = resolve_vm_hardware(&spec, &profile).unwrap();
        let args = build_vfkit_args(&spec, &hw, Path::new("/tmp/efi.fd")).unwrap();

        assert!(args.windows(2).any(|w| w == ["--cpus", "4"]));
        assert!(args.windows(2).any(|w| w == ["--memory", "4096"]));
        assert!(args.iter().any(|a| a.starts_with("linux,kernel=/tmp/vmlinuz,initrd=/tmp/initrd.img")));
        assert!(args.iter().any(|a| a == "virtio-blk,path=/tmp/linux-rootfs.img"));
        assert!(args.iter().any(|a| a.contains("virtio-fs") && a.contains("mountTag=workspace")));
        assert!(args.iter().any(|a| a.contains("virtio-vsock,port=5050,socketURL=")));
        assert!(!args.iter().any(|a| a.contains("virtio-net")));

        // Enabling attach_virtio_net attaches custom MAC address
        spec.config.macos.microvm.attach_virtio_net = true;
        let args_with_net = build_vfkit_args(&spec, &hw, Path::new("/tmp/efi.fd")).unwrap();
        assert!(args_with_net
            .iter()
            .any(|a| a == "virtio-net,nat,mac=52:54:00:aa:bb:cc"));
    }

    #[test]
    fn configured_mounts_become_virtiofs_shares_for_lima_and_vfkit() {
        let (mut spec, profile) = sample_macos_vm_spec();
        let root = std::env::temp_dir().join(format!("sc-vm-mounts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ro = root.join("ro-data");
        let rw = root.join("rw-data");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::create_dir_all(&rw).unwrap();
        spec.paths.sandbox_home = root.join("home");
        std::fs::create_dir_all(&spec.paths.sandbox_home).unwrap();
        spec.config.filesystem.mounts = vec![
            crate::config::MountConfig {
                enabled: true,
                host: ro.to_string_lossy().into_owned(),
                guest: "~/.config".into(),
                mode: MountMode::Ro,
            },
            crate::config::MountConfig {
                enabled: true,
                host: rw.to_string_lossy().into_owned(),
                guest: "/mnt/shared".into(),
                mode: MountMode::Rw,
            },
        ];

        let hw = resolve_vm_hardware(&spec, &profile).unwrap();

        // Lima: extra virtiofs mounts with per-mount writability
        let yaml = render_lima_vz_yaml(&spec, &hw).unwrap();
        let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(&yaml).unwrap();
        let mounts = parsed["mounts"].as_sequence().unwrap();
        assert_eq!(mounts.len(), 4);
        let cfg_mount = mounts
            .iter()
            .find(|m| m["mountPoint"].as_str() == Some("/home/alex/.config"))
            .expect("~/.config mount missing");
        assert_eq!(cfg_mount["writable"].as_bool(), Some(false));
        let rw_mount = mounts
            .iter()
            .find(|m| m["mountPoint"].as_str() == Some("/mnt/shared"))
            .expect("/mnt/shared mount missing");
        assert_eq!(rw_mount["writable"].as_bool(), Some(true));

        // vfkit: extra virtio-fs devices plus a guest-side manifest
        spec.config.macos.microvm.engine = MacOsMicroVmEngine::Vfkit;
        spec.config.macos.microvm.rootfs = "/tmp/linux-rootfs.img".into();
        let args = build_vfkit_args(&spec, &hw, Path::new("/tmp/efi.fd")).unwrap();
        assert!(args.iter().any(|a| a.contains("mountTag=sc-mount-0")));
        assert!(args.iter().any(|a| a.contains("mountTag=sc-mount-1")));

        let manifest_path = write_vfkit_mount_manifest(
            &spec.paths.sandbox_home,
            &spec.resolve_mounts(Path::new(&hw.guest_home)).unwrap(),
        )
        .unwrap();
        let manifest: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert_eq!(manifest[0]["tag"].as_str(), Some("sc-mount-0"));
        assert_eq!(manifest[0]["guest"].as_str(), Some("/home/alex/.config"));
        assert_eq!(manifest[0]["mode"].as_str(), Some("ro"));
        assert_eq!(manifest[1]["guest"].as_str(), Some("/mnt/shared"));
        assert_eq!(manifest[1]["mode"].as_str(), Some("rw"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_vm_hardware_rejects_invalid_mac_and_machine_id() {
        let (mut spec, profile) = sample_macos_vm_spec();
        spec.config.macos.microvm.mac_address = "ff:ff:ff:ff:ff:ff".into();
        assert!(resolve_vm_hardware(&spec, &profile).is_err());

        spec.config.macos.microvm.mac_address = "52:54:00:aa:bb:cc".into();
        spec.config.macos.microvm.machine_id = "too-short".into();
        assert!(resolve_vm_hardware(&spec, &profile).is_err());
    }

    #[test]
    fn guest_exec_command_injects_authenticated_tunnel_proxy_and_virtual_user() {
        let (spec, profile) = sample_macos_vm_spec();
        let hw = resolve_vm_hardware(&spec, &profile).unwrap();
        let cmd = build_lima_guest_exec_command(&spec, &hw, GUEST_GATE_TUNNEL_PORT);
        assert!(cmd.contains("sudo -n -u 'alex'"));
        assert!(cmd.contains("http://gate:tok123@127.0.0.1:18089"));
        assert!(cmd.contains("socks5h://gate:tok123@127.0.0.1:18089"));
        assert!(cmd.contains("/workspace/demo"));
    }

    #[test]
    fn guest_sessions_use_the_guest_login_shell_instead_of_hardcoded_bash() {
        let (mut spec, profile) = sample_macos_vm_spec();
        let hw = resolve_vm_hardware(&spec, &profile).unwrap();

        // Provisioning lets the guest image pick the login shell (`useradd` without `-s`).
        let provision = build_lima_provision_script(&spec, &hw, true);
        assert!(
            provision.contains("useradd -M -u 1000 -g 1000 -d '/home/alex' 'alex'"),
            "{provision}"
        );
        assert!(!provision.contains("/bin/bash"), "{provision}");

        // `sc shell`: the virtual user's own login shell, resolved from the guest passwd database.
        let shell_cmd = build_lima_guest_exec_command(&spec, &hw, GUEST_GATE_TUNNEL_PORT);
        assert!(!shell_cmd.contains("/bin/bash"), "{shell_cmd}");
        assert!(shell_cmd.contains("getent passwd"), "{shell_cmd}");
        assert!(shell_cmd.contains("SC_SHELL=/bin/sh"), "{shell_cmd}");
        assert!(shell_cmd.contains("\"$SC_SHELL\" -l -c"), "{shell_cmd}");
        assert!(shell_cmd.contains("exec \"$SC_SHELL\" -l"), "{shell_cmd}");
        assert_posix_sh(&shell_cmd);

        // `sc`: `claude` is resolved with the sandbox PATH before a login shell may rewrite it,
        // then handed to that shell by absolute path.
        spec.target = SandboxTarget::Claude {
            resolved: crate::claude_bin::ResolvedClaude {
                original_path: PathBuf::from("/Users/alice/.local/bin/claude"),
                real_path: PathBuf::from("/Users/alice/.local/share/claude/versions/2.1.0"),
                extra_ro_dirs: vec![],
            },
            args: vec!["--resume".into()],
        };
        let claude_cmd = build_lima_guest_exec_command(&spec, &hw, GUEST_GATE_TUNNEL_PORT);
        assert!(!claude_cmd.contains("/bin/bash"), "{claude_cmd}");
        assert!(claude_cmd.contains("command -v claude"), "{claude_cmd}");
        assert!(claude_cmd.contains("/home/alex/.local/bin"), "{claude_cmd}");
        assert!(claude_cmd.contains("exec \"$SC_CLAUDE\""), "{claude_cmd}");
        assert!(claude_cmd.contains("--resume"), "{claude_cmd}");
        assert_posix_sh(&claude_cmd);
    }

    /// The guest command is executed by `/bin/sh -c`, so nested quoting must stay valid POSIX sh.
    fn assert_posix_sh(cmd: &str) {
        use std::io::Write;
        let mut child = std::process::Command::new("sh")
            .arg("-n")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("failed to run `sh -n`");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(cmd.as_bytes())
            .unwrap();
        let status = child.wait().unwrap();
        assert!(status.success(), "guest command is not valid POSIX sh:\n{cmd}");
    }
}
