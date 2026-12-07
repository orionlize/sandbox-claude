//! Built-in pure-Rust Computer Use stdio MCP server (`sandbox-claude __computer-use-mcp`).
//!
//! Runs strictly INSIDE the Linux sandbox against its isolated virtual `Xvfb` display
//! (`DISPLAY` + `XAUTHORITY`). Uses `x11rb` (+ `XTEST` extension) and `png` with zero C
//! dependencies and zero external CLI requirements (`xdotool`, `scrot`, `xclip` not needed).

use anyhow::Result;
use serde_json::{Value, json};
use std::io::{BufRead, Write};

const MCP_DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// Concise capability-routing guidance returned in MCP `initialize.instructions` and optionally
/// appended via `--append-system-prompt` when `[ui]` / `--ui` is active.
///
/// Deliberately focuses on tool routing (not a mandatory review checklist) so GUI debugging,
/// screenshot verification, browser interaction, and computer-use tasks automatically use the
/// sandbox's `virtual-desktop` MCP instead of failing on unavailable host/built-in connectors.
pub const VIRTUAL_DESKTOP_ROUTING_INSTRUCTIONS: &str = "\
An isolated virtual X11 desktop (Xvfb on $DISPLAY) is active inside this sandbox and controlled via the `virtual-desktop` MCP server (`mcp__virtual-desktop__*`: `launch_browser`, `screenshot`, `mouse_action`, `keyboard_action`, `list_windows`, `focus_window`, `wait`). \
Whenever a task involves GUI debugging, visual UI inspection, taking screenshots, browser interaction, or computer-use, use the `virtual-desktop` MCP tools directly instead of unavailable built-in desktop/chrome connectors or external xdotool/scrot scripts. \
For web apps, prefer `launch_browser` (which sets sandbox-safe Chromium flags automatically); for native or Electron/Tauri GUI apps, launch them against the active `$DISPLAY` (adding `--no-sandbox --disable-dev-shm-usage` for Electron/Chromium) and inspect or drive them with `virtual-desktop`.";

/// Entrypoint for `sandbox-claude __computer-use-mcp`.
pub fn run_computer_use_mcp(default_draw_cursor: bool) -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        linux_impl::run_stdio_loop(default_draw_cursor)?;
        Ok(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = default_draw_cursor;
        anyhow::bail!("__computer-use-mcp is only supported on Linux");
    }
}

/// Returns the JSON-RPC MCP tool definitions exposed by `computer-use`.
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "screenshot",
            "description": "Capture the sandbox virtual desktop screen (or a specific window/region) as a PNG image for visual UI verification. Returns the image inline along with screen dimensions and current pointer coordinates.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "window_id": {
                        "type": "string",
                        "description": "Optional X11 window ID (hex like '0x200001' or decimal) from list_windows to capture just that window."
                    },
                    "region": {
                        "type": "object",
                        "description": "Optional sub-rectangle of the screen to capture.",
                        "properties": {
                            "x": { "type": "integer", "minimum": 0 },
                            "y": { "type": "integer", "minimum": 0 },
                            "width": { "type": "integer", "minimum": 1 },
                            "height": { "type": "integer", "minimum": 1 }
                        },
                        "required": ["x", "y", "width", "height"]
                    },
                    "draw_cursor": {
                        "type": "boolean",
                        "description": "Overlay a red/white crosshair at the current pointer position."
                    },
                    "save_path": {
                        "type": "string",
                        "description": "Optional path inside the sandbox to also save a copy of the PNG."
                    }
                }
            }
        },
        {
            "name": "mouse_action",
            "description": "Perform a mouse action on the sandbox virtual desktop using exact screen pixel coordinates (0,0 is top-left). Automatically returns a fresh screenshot after the action unless screenshot_after=false.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "move",
                            "click",
                            "double_click",
                            "triple_click",
                            "right_click",
                            "middle_click",
                            "mouse_down",
                            "mouse_up",
                            "drag",
                            "scroll"
                        ],
                        "description": "Mouse operation to execute."
                    },
                    "x": { "type": "integer", "description": "Target X pixel coordinate." },
                    "y": { "type": "integer", "description": "Target Y pixel coordinate." },
                    "to_x": { "type": "integer", "description": "Destination X coordinate (required for drag)." },
                    "to_y": { "type": "integer", "description": "Destination Y coordinate (required for drag)." },
                    "direction": {
                        "type": "string",
                        "enum": ["up", "down", "left", "right"],
                        "description": "Scroll direction (used when action='scroll', default 'down')."
                    },
                    "amount": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Number of scroll ticks (used when action='scroll', default 3)."
                    },
                    "delay_ms": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5000,
                        "description": "Milliseconds to wait after the action before capturing the screenshot (default 150)."
                    },
                    "screenshot_after": {
                        "type": "boolean",
                        "description": "Return a fresh screenshot after performing the action (default true)."
                    }
                },
                "required": ["action", "x", "y"]
            }
        },
        {
            "name": "keyboard_action",
            "description": "Type text or press key combinations on the sandbox virtual desktop. ASCII text is typed directly via XTest; non-ASCII/Unicode/Chinese or multi-line text is pasted via the sandbox X11 CLIPBOARD + Ctrl+V.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["type", "key"],
                        "description": "'type' enters a string; 'key' presses a key or combo like 'Return', 'Escape', 'Tab', 'ctrl+l', 'ctrl+shift+t', 'alt+F4'."
                    },
                    "text": {
                        "type": "string",
                        "description": "Text to type (required when action='type')."
                    },
                    "key": {
                        "type": "string",
                        "description": "Key or modifier combo to press (required when action='key')."
                    },
                    "delay_ms": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 5000,
                        "description": "Milliseconds to wait before capturing screenshot (default 150)."
                    },
                    "screenshot_after": {
                        "type": "boolean",
                        "description": "Return a fresh screenshot after performing the action (default true)."
                    }
                },
                "required": ["action"]
            }
        },
        {
            "name": "list_windows",
            "description": "List visible top-level windows on the sandbox virtual desktop with their window IDs, titles, WM_CLASS, and screen geometry.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "focus_window",
            "description": "Activate and raise a window on the sandbox virtual desktop by window_id or case-insensitive title substring.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "window_id": {
                        "type": "string",
                        "description": "Exact X11 window ID from list_windows (e.g. '0x200001')."
                    },
                    "title_contains": {
                        "type": "string",
                        "description": "Case-insensitive substring of the target window title."
                    },
                    "screenshot_after": {
                        "type": "boolean",
                        "description": "Return a fresh screenshot after focusing (default true)."
                    }
                }
            }
        },
        {
            "name": "wait",
            "description": "Wait for UI animations, page loads, or renders to settle, then optionally return a fresh screenshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ms": {
                        "type": "integer",
                        "minimum": 50,
                        "maximum": 10000,
                        "description": "Milliseconds to sleep (default 500)."
                    },
                    "screenshot_after": {
                        "type": "boolean",
                        "description": "Return a fresh screenshot after waiting (default true)."
                    }
                }
            }
        },
        {
            "name": "launch_browser",
            "description": "Launch Chromium/Chrome inside the sandbox virtual desktop with safe in-sandbox flags (--no-sandbox, --disable-dev-shm-usage, SwiftShader WebGL) opened to a URL, then return a screenshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL to open (e.g. 'http://127.0.0.1:3000')."
                    },
                    "cdp_port": {
                        "type": "integer",
                        "minimum": 1024,
                        "maximum": 65535,
                        "description": "Optional Chrome DevTools Protocol remote debugging port on 127.0.0.1 (e.g. 9222) so Playwright/CDP scripts can attach to the same browser."
                    },
                    "wait_ms": {
                        "type": "integer",
                        "minimum": 200,
                        "maximum": 10000,
                        "description": "Milliseconds to wait for the browser window to render before taking the initial screenshot (default 1500)."
                    }
                },
                "required": ["url"]
            }
        }
    ])
}

/// Parses a key combination specification such as `"ctrl+shift+t"`, `"Return"`, or `"alt+F4"`
/// into `(modifier_keysyms, main_keysym)`.
pub fn parse_key_combo(spec: &str) -> Result<(Vec<u32>, u32)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        anyhow::bail!("key specification cannot be empty");
    }

    // Handle literal "+" key cleanly.
    if trimmed == "+" {
        return Ok((Vec::new(), 0x002B));
    }

    let parts: Vec<&str> = trimmed
        .split('+')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        anyhow::bail!("invalid key specification `{spec}`");
    }

    let mut modifiers = Vec::new();
    for &part in &parts[..parts.len() - 1] {
        let m = match part.to_ascii_lowercase().as_str() {
            "ctrl" | "control" | "control_l" => 0xFFE3,
            "control_r" => 0xFFE4,
            "shift" | "shift_l" => 0xFFE1,
            "shift_r" => 0xFFE2,
            "alt" | "alt_l" | "option" => 0xFFE9,
            "alt_r" => 0xFFEA,
            "super" | "super_l" | "meta" | "cmd" | "win" => 0xFFEB,
            "super_r" => 0xFFEC,
            other => anyhow::bail!("unknown modifier `{other}` in key combo `{spec}`"),
        };
        modifiers.push(m);
    }

    let main_part = parts[parts.len() - 1];
    let main_sym = name_to_keysym(main_part)
        .ok_or_else(|| anyhow::anyhow!("unknown key `{main_part}` in key combo `{spec}`"))?;
    Ok((modifiers, main_sym))
}

/// Maps common X11 key names and single ASCII characters to X11 KeySyms.
pub fn name_to_keysym(name: &str) -> Option<u32> {
    if name.chars().count() == 1 {
        let ch = name.chars().next()?;
        if (0x20..=0x7E).contains(&(ch as u32)) {
            return Some(ch as u32);
        }
    }
    match name.to_ascii_lowercase().as_str() {
        "return" | "enter" => Some(0xFF0D),
        "kp_enter" => Some(0xFF8D),
        "tab" => Some(0xFF09),
        "iso_left_tab" => Some(0xFE20),
        "backspace" | "bs" => Some(0xFF08),
        "escape" | "esc" => Some(0xFF1B),
        "delete" | "del" => Some(0xFFFF),
        "insert" | "ins" => Some(0xFF63),
        "home" => Some(0xFF50),
        "end" => Some(0xFF57),
        "page_up" | "pageup" | "prior" => Some(0xFF55),
        "page_down" | "pagedown" | "next" => Some(0xFF56),
        "left" | "arrowleft" => Some(0xFF51),
        "up" | "arrowup" => Some(0xFF52),
        "right" | "arrowright" => Some(0xFF53),
        "down" | "arrowdown" => Some(0xFF54),
        "space" => Some(0x0020),
        "plus" => Some(0x002B),
        "minus" => Some(0x002D),
        "equal" => Some(0x003D),
        "slash" => Some(0x002F),
        "backslash" => Some(0x005C),
        "comma" => Some(0x002C),
        "period" => Some(0x002E),
        "semicolon" => Some(0x003B),
        "apostrophe" => Some(0x0027),
        "grave" => Some(0x0060),
        "bracketleft" => Some(0x005B),
        "bracketright" => Some(0x005D),
        "f1" => Some(0xFFBE),
        "f2" => Some(0xFFBF),
        "f3" => Some(0xFFC0),
        "f4" => Some(0xFFC1),
        "f5" => Some(0xFFC2),
        "f6" => Some(0xFFC3),
        "f7" => Some(0xFFC4),
        "f8" => Some(0xFFC5),
        "f9" => Some(0xFFC6),
        "f10" => Some(0xFFC7),
        "f11" => Some(0xFFC8),
        "f12" => Some(0xFFC9),
        "ctrl" | "control" | "control_l" => Some(0xFFE3),
        "control_r" => Some(0xFFE4),
        "shift" | "shift_l" => Some(0xFFE1),
        "shift_r" => Some(0xFFE2),
        "alt" | "alt_l" => Some(0xFFE9),
        "alt_r" => Some(0xFFEA),
        "super" | "super_l" | "meta" => Some(0xFFEB),
        "super_r" => Some(0xFFEC),
        "caps_lock" | "capslock" => Some(0xFFE5),
        "print" => Some(0xFF61),
        "pause" => Some(0xFF13),
        _ => None,
    }
}

/// Parses a window ID formatted as `"0x200001"` or decimal `"2097153"`.
pub fn parse_window_id(s: &str) -> Result<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map_err(|e| anyhow::anyhow!("invalid hex window_id `{s}`: {e}"))
    } else {
        t.parse::<u32>()
            .map_err(|e| anyhow::anyhow!("invalid decimal window_id `{s}`: {e}"))
    }
}

/// Overlays a crisp high-contrast crosshair cursor marker onto an RGB24 buffer at `(cx, cy)`.
pub fn draw_cursor_overlay(rgb: &mut [u8], width: usize, height: usize, cx: i32, cy: i32) {
    if width == 0 || height == 0 {
        return;
    }
    let set_px = |buf: &mut [u8], x: i32, y: i32, r: u8, g: u8, b: u8| {
        if x >= 0 && y >= 0 && (x as usize) < width && (y as usize) < height {
            let idx = ((y as usize) * width + (x as usize)) * 3;
            if idx + 2 < buf.len() {
                buf[idx] = r;
                buf[idx + 1] = g;
                buf[idx + 2] = b;
            }
        }
    };

    // White halo for contrast on dark backgrounds
    for d in -9..=9 {
        set_px(rgb, cx + d, cy - 1, 255, 255, 255);
        set_px(rgb, cx + d, cy + 1, 255, 255, 255);
        set_px(rgb, cx - 1, cy + d, 255, 255, 255);
        set_px(rgb, cx + 1, cy + d, 255, 255, 255);
    }
    // Bright red crosshair center lines
    for d in -8..=8 {
        set_px(rgb, cx + d, cy, 235, 45, 45);
        set_px(rgb, cx, cy + d, 235, 45, 45);
    }
    // Center dot
    set_px(rgb, cx, cy, 255, 255, 255);
}

/// Handles protocol-level MCP JSON-RPC requests (`initialize`, `ping`, `tools/list`, and
/// dispatches `tools/call` to the caller-provided executor).
pub fn handle_mcp_request<F>(req: &Value, mut call_tool: F) -> Option<Value>
where
    F: FnMut(&str, &Value) -> Result<Value>,
{
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    // Notifications carry no `id` and expect no JSON-RPC response.
    let id = id?;

    match method {
        "initialize" => {
            let requested = req
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(MCP_DEFAULT_PROTOCOL_VERSION);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": requested,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "virtual-desktop",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": VIRTUAL_DESKTOP_ROUTING_INSTRUCTIONS
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": tool_definitions()
            }
        })),
        "tools/call" => {
            let name = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = req
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(name, &args) {
                Ok(result) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result
                })),
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": true,
                        "content": [{
                            "type": "text",
                            "text": format!("{:#}", err)
                        }]
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {}", method)
            }
        })),
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use anyhow::Context;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use x11rb::connection::Connection;
    use x11rb::protocol::Event;
    use x11rb::protocol::xproto::{
        AtomEnum, ClientMessageEvent, ConfigureWindowAux, ConnectionExt as _, CreateWindowAux,
        EventMask, ImageFormat, InputFocus, MapState, PropMode, SelectionNotifyEvent, StackMode,
        Window, WindowClass,
    };
    use x11rb::protocol::xtest::ConnectionExt as _;
    use x11rb::rust_connection::RustConnection;

    struct X11Session {
        conn: RustConnection,
        root: Window,
        screen_width: u16,
        screen_height: u16,
        display_name: String,
        /// Maps KeySym -> (KeyCode, needs_shift).
        keymap: HashMap<u32, (u8, bool)>,
        shift_keycode: u8,
        ctrl_keycode: u8,
        clipboard_state: Option<Arc<Mutex<String>>>,
    }

    impl X11Session {
        fn connect() -> Result<Self> {
            let display_name = std::env::var("DISPLAY").unwrap_or_default();
            if display_name.is_empty() {
                anyhow::bail!(
                    "DISPLAY is not set inside the sandbox. Launch with `sc --ui` or enable `[ui] enabled = true` in config.toml."
                );
            }
            let (conn, screen_num) = x11rb::connect(None).with_context(|| {
                format!(
                    "failed to connect to virtual X11 display `{}` (XAUTHORITY={:?})",
                    display_name,
                    std::env::var("XAUTHORITY").ok()
                )
            })?;
            let screen = &conn.setup().roots[screen_num];
            let root = screen.root;
            let screen_width = screen.width_in_pixels;
            let screen_height = screen.height_in_pixels;

            let keymap = load_keymap(&conn)?;
            let shift_keycode = keymap
                .get(&0xFFE1)
                .or_else(|| keymap.get(&0xFFE2))
                .map(|(kc, _)| *kc)
                .unwrap_or(50);
            let ctrl_keycode = keymap
                .get(&0xFFE3)
                .or_else(|| keymap.get(&0xFFE4))
                .map(|(kc, _)| *kc)
                .unwrap_or(37);

            Ok(Self {
                conn,
                root,
                screen_width,
                screen_height,
                display_name,
                keymap,
                shift_keycode,
                ctrl_keycode,
                clipboard_state: None,
            })
        }

        fn capture_png(
            &self,
            window_id: Option<Window>,
            region: Option<(i16, i16, u16, u16)>,
            draw_cursor: bool,
        ) -> Result<(Vec<u8>, u16, u16, i16, i16)> {
            let drawable = window_id.unwrap_or(self.root);
            let geom = self
                .conn
                .get_geometry(drawable)
                .context("X11 get_geometry request failed")?
                .reply()
                .context("X11 get_geometry reply failed")?;

            let (x, y, w, h) = match region {
                Some((rx, ry, rw, rh)) => {
                    let rx = rx.max(0).min(geom.width.saturating_sub(1) as i16);
                    let ry = ry.max(0).min(geom.height.saturating_sub(1) as i16);
                    let max_w = geom.width.saturating_sub(rx as u16).max(1);
                    let max_h = geom.height.saturating_sub(ry as u16).max(1);
                    (rx, ry, rw.min(max_w), rh.min(max_h))
                }
                None => (0, 0, geom.width, geom.height),
            };

            let img = self
                .conn
                .get_image(ImageFormat::Z_PIXMAP, drawable, x, y, w, h, u32::MAX)
                .context("X11 get_image request failed")?
                .reply()
                .context("X11 get_image reply failed")?;

            let ptr = self
                .conn
                .query_pointer(self.root)
                .ok()
                .and_then(|c| c.reply().ok());
            let (cur_x, cur_y) = ptr.map(|p| (p.root_x, p.root_y)).unwrap_or((0, 0));

            let width = w as usize;
            let height = h as usize;
            let mut rgb = bgra_zpixmap_to_rgb(&img.data, width, height);

            if draw_cursor && window_id.is_none() {
                let rel_x = (cur_x as i32) - (x as i32);
                let rel_y = (cur_y as i32) - (y as i32);
                if rel_x >= 0 && rel_y >= 0 && (rel_x as usize) < width && (rel_y as usize) < height
                {
                    draw_cursor_overlay(&mut rgb, width, height, rel_x, rel_y);
                }
            }

            let png_bytes = encode_rgb_png(&rgb, w as u32, h as u32)?;
            Ok((png_bytes, w, h, cur_x, cur_y))
        }

        fn warp_mouse(&self, x: i16, y: i16) -> Result<()> {
            self.conn
                .xtest_fake_input(6, 0, 0, self.root, x, y, 0)
                .context("xtest motion failed")?;
            self.conn.flush()?;
            Ok(())
        }

        fn mouse_button(&self, button: u8, press: bool) -> Result<()> {
            let ev_type = if press { 4 } else { 5 };
            self.conn
                .xtest_fake_input(ev_type, button, 0, self.root, 0, 0, 0)
                .context("xtest button failed")?;
            self.conn.flush()?;
            Ok(())
        }

        fn click_button(&self, button: u8) -> Result<()> {
            self.mouse_button(button, true)?;
            std::thread::sleep(Duration::from_millis(20));
            self.mouse_button(button, false)?;
            Ok(())
        }

        fn key_event(&self, keycode: u8, press: bool) -> Result<()> {
            let ev_type = if press { 2 } else { 3 };
            self.conn
                .xtest_fake_input(ev_type, keycode, 0, self.root, 0, 0, 0)
                .context("xtest key failed")?;
            self.conn.flush()?;
            Ok(())
        }

        fn press_keysym(&self, keysym: u32) -> Result<()> {
            let (kc, needs_shift) = self.keymap.get(&keysym).copied().ok_or_else(|| {
                anyhow::anyhow!(
                    "keysym 0x{:X} is not mapped on the current X11 keyboard layout",
                    keysym
                )
            })?;
            if needs_shift {
                self.key_event(self.shift_keycode, true)?;
            }
            self.key_event(kc, true)?;
            std::thread::sleep(Duration::from_millis(12));
            self.key_event(kc, false)?;
            if needs_shift {
                self.key_event(self.shift_keycode, false)?;
            }
            Ok(())
        }

        fn press_combo(&self, spec: &str) -> Result<()> {
            let (modifiers, main_sym) = parse_key_combo(spec)?;
            let mut mod_codes = Vec::with_capacity(modifiers.len());
            for m in modifiers {
                let (kc, _) = self
                    .keymap
                    .get(&m)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("modifier keysym 0x{:X} not mapped", m))?;
                mod_codes.push(kc);
            }
            let (main_kc, needs_shift) = self
                .keymap
                .get(&main_sym)
                .copied()
                .ok_or_else(|| anyhow::anyhow!("key `{spec}` (0x{:X}) not mapped", main_sym))?;

            for &kc in &mod_codes {
                self.key_event(kc, true)?;
            }
            let extra_shift = needs_shift && !mod_codes.contains(&self.shift_keycode);
            if extra_shift {
                self.key_event(self.shift_keycode, true)?;
            }
            self.key_event(main_kc, true)?;
            std::thread::sleep(Duration::from_millis(15));
            self.key_event(main_kc, false)?;
            if extra_shift {
                self.key_event(self.shift_keycode, false)?;
            }
            for &kc in mod_codes.iter().rev() {
                self.key_event(kc, false)?;
            }
            Ok(())
        }

        fn type_text(&mut self, text: &str) -> Result<()> {
            let is_plain_ascii = text
                .bytes()
                .all(|b| (0x20..=0x7E).contains(&b));
            if is_plain_ascii {
                for b in text.bytes() {
                    self.press_keysym(b as u32)?;
                    std::thread::sleep(Duration::from_millis(8));
                }
                return Ok(());
            }

            // Non-ASCII (e.g. Chinese / emoji) or multi-line text: host an in-process X11
            // CLIPBOARD owner and trigger Ctrl+V.
            self.set_clipboard_text(text)?;
            std::thread::sleep(Duration::from_millis(40));
            let v_kc = self
                .keymap
                .get(&(b'v' as u32))
                .map(|(kc, _)| *kc)
                .ok_or_else(|| anyhow::anyhow!("key 'v' not found in X11 keymap"))?;
            self.key_event(self.ctrl_keycode, true)?;
            self.key_event(v_kc, true)?;
            std::thread::sleep(Duration::from_millis(20));
            self.key_event(v_kc, false)?;
            self.key_event(self.ctrl_keycode, false)?;
            // Give the target application time to complete the SelectionRequest round-trip.
            std::thread::sleep(Duration::from_millis(80));
            Ok(())
        }

        fn set_clipboard_text(&mut self, text: &str) -> Result<()> {
            if let Some(shared) = &self.clipboard_state {
                if let Ok(mut guard) = shared.lock() {
                    *guard = text.to_string();
                }
            }
            // Start (or refresh ownership via) a lightweight X11 clipboard owner thread.
            let shared = self
                .clipboard_state
                .get_or_insert_with(|| Arc::new(Mutex::new(text.to_string())))
                .clone();
            if let Ok(mut guard) = shared.lock() {
                *guard = text.to_string();
            }

            // Spawn a dedicated short-lived claim if no thread owns CLIPBOARD yet, or spawn a
            // fresh owner that takes CLIPBOARD ownership immediately.
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<()>>();
            std::thread::spawn(move || {
                let res = run_clipboard_owner_thread(shared, ready_tx);
                let _ = res;
            });
            ready_rx
                .recv_timeout(Duration::from_secs(2))
                .context("timed out initializing X11 clipboard owner")??;
            Ok(())
        }

        fn list_windows(&self) -> Result<Vec<Value>> {
            let net_client_list = intern_atom(&self.conn, b"_NET_CLIENT_LIST")?;
            let net_active_window = intern_atom(&self.conn, b"_NET_ACTIVE_WINDOW")?;
            let net_wm_name = intern_atom(&self.conn, b"_NET_WM_NAME")?;
            let utf8_string = intern_atom(&self.conn, b"UTF8_STRING")?;

            let active_win = self
                .conn
                .get_property(false, self.root, net_active_window, AtomEnum::WINDOW, 0, 1)
                .ok()
                .and_then(|c| c.reply().ok())
                .and_then(|r| r.value32().and_then(|mut it| it.next()));

            let mut win_ids: Vec<Window> = self
                .conn
                .get_property(false, self.root, net_client_list, AtomEnum::WINDOW, 0, 256)
                .ok()
                .and_then(|c| c.reply().ok())
                .and_then(|r| r.value32().map(|it| it.collect()))
                .unwrap_or_default();

            if win_ids.is_empty() {
                if let Some(tree) = self.conn.query_tree(self.root).ok().and_then(|c| c.reply().ok()) {
                    for w in tree.children {
                        if let Some(attr) = self
                            .conn
                            .get_window_attributes(w)
                            .ok()
                            .and_then(|c| c.reply().ok())
                        {
                            if attr.map_state == MapState::VIEWABLE {
                                win_ids.push(w);
                            }
                        }
                    }
                }
            }

            let mut results = Vec::new();
            for w in win_ids {
                let title = read_window_title(&self.conn, w, net_wm_name, utf8_string);
                let wm_class = read_window_class(&self.conn, w);
                let Some(geom) = self.conn.get_geometry(w).ok().and_then(|c| c.reply().ok()) else {
                    continue;
                };
                let (abs_x, abs_y) = self
                    .conn
                    .translate_coordinates(w, self.root, 0, 0)
                    .ok()
                    .and_then(|c| c.reply().ok())
                    .map(|r| (r.dst_x, r.dst_y))
                    .unwrap_or((geom.x, geom.y));

                results.push(json!({
                    "window_id": format!("0x{:x}", w),
                    "title": title,
                    "class": wm_class,
                    "x": abs_x,
                    "y": abs_y,
                    "width": geom.width,
                    "height": geom.height,
                    "active": active_win == Some(w),
                }));
            }
            Ok(results)
        }

        fn focus_window(&self, win: Window) -> Result<()> {
            let net_active = intern_atom(&self.conn, b"_NET_ACTIVE_WINDOW")?;
            let msg = ClientMessageEvent::new(
                32,
                win,
                net_active,
                [1u32, x11rb::CURRENT_TIME, 0, 0, 0],
            );
            let _ = self.conn.send_event(
                false,
                self.root,
                EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY,
                msg,
            );
            let _ = self
                .conn
                .configure_window(win, &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE));
            let _ = self
                .conn
                .set_input_focus(InputFocus::PARENT, win, x11rb::CURRENT_TIME);
            self.conn.flush()?;
            Ok(())
        }
    }

    fn intern_atom(conn: &RustConnection, name: &[u8]) -> Result<u32> {
        Ok(conn.intern_atom(false, name)?.reply()?.atom)
    }

    fn read_window_title(
        conn: &RustConnection,
        win: Window,
        net_wm_name: u32,
        utf8_string: u32,
    ) -> String {
        if let Some(reply) = conn
            .get_property(false, win, net_wm_name, utf8_string, 0, 256)
            .ok()
            .and_then(|c| c.reply().ok())
        {
            if !reply.value.is_empty() {
                return String::from_utf8_lossy(&reply.value).to_string();
            }
        }
        if let Some(reply) = conn
            .get_property(false, win, AtomEnum::WM_NAME, AtomEnum::STRING, 0, 256)
            .ok()
            .and_then(|c| c.reply().ok())
        {
            if !reply.value.is_empty() {
                return String::from_utf8_lossy(&reply.value).to_string();
            }
        }
        String::new()
    }

    fn read_window_class(conn: &RustConnection, win: Window) -> String {
        if let Some(reply) = conn
            .get_property(false, win, AtomEnum::WM_CLASS, AtomEnum::STRING, 0, 128)
            .ok()
            .and_then(|c| c.reply().ok())
        {
            let parts: Vec<String> = reply
                .value
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect();
            return parts.join(".");
        }
        String::new()
    }

    fn load_keymap(conn: &RustConnection) -> Result<HashMap<u32, (u8, bool)>> {
        let min_kc = conn.setup().min_keycode;
        let max_kc = conn.setup().max_keycode;
        let count = max_kc.saturating_sub(min_kc).saturating_add(1);
        let reply = conn
            .get_keyboard_mapping(min_kc, count)
            .context("X11 get_keyboard_mapping failed")?
            .reply()
            .context("X11 get_keyboard_mapping reply failed")?;

        let per_key = reply.keysyms_per_keycode as usize;
        let mut map: HashMap<u32, (u8, bool)> = HashMap::new();
        if per_key == 0 {
            return Ok(map);
        }

        for i in 0..(count as usize) {
            let kc = min_kc.saturating_add(i as u8);
            let base = i * per_key;
            if base >= reply.keysyms.len() {
                break;
            }
            let unshifted = reply.keysyms[base];
            if unshifted != 0 {
                map.entry(unshifted).or_insert((kc, false));
            }
            if per_key >= 2 && base + 1 < reply.keysyms.len() {
                let shifted = reply.keysyms[base + 1];
                if shifted != 0 {
                    map.entry(shifted).or_insert((kc, true));
                }
            }
        }
        Ok(map)
    }

    fn run_clipboard_owner_thread(
        text: Arc<Mutex<String>>,
        ready_tx: std::sync::mpsc::Sender<Result<()>>,
    ) -> Result<()> {
        let (conn, screen_num) = match x11rb::connect(None) {
            Ok(v) => v,
            Err(e) => {
                let _ = ready_tx.send(Err(anyhow::anyhow!("clipboard X11 connect failed: {e}")));
                return Ok(());
            }
        };
        let screen = &conn.setup().roots[screen_num];
        let win = conn.generate_id()?;
        conn.create_window(
            x11rb::COPY_DEPTH_FROM_PARENT,
            win,
            screen.root,
            0,
            0,
            1,
            1,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
        )?;

        let clipboard = intern_atom(&conn, b"CLIPBOARD")?;
        let targets = intern_atom(&conn, b"TARGETS")?;
        let utf8_string = intern_atom(&conn, b"UTF8_STRING")?;
        let text_plain_utf8 = intern_atom(&conn, b"text/plain;charset=utf-8")?;
        let string_atom: u32 = AtomEnum::STRING.into();

        conn.set_selection_owner(win, clipboard, x11rb::CURRENT_TIME)?;
        conn.flush()?;
        let _ = ready_tx.send(Ok(()));

        // Serve SelectionRequest events until another owner replaces us or the connection closes.
        loop {
            match conn.wait_for_event() {
                Ok(Event::SelectionRequest(req)) => {
                    let prop = if req.property == 0 {
                        req.target
                    } else {
                        req.property
                    };
                    let mut reply_prop = 0u32;
                    if req.target == targets {
                        let offered: [u32; 4] = [targets, utf8_string, text_plain_utf8, string_atom];
                        let mut bytes = Vec::with_capacity(16);
                        for a in offered {
                            bytes.extend_from_slice(&a.to_ne_bytes());
                        }
                        if conn
                            .change_property(
                                PropMode::REPLACE,
                                req.requestor,
                                prop,
                                AtomEnum::ATOM,
                                32,
                                offered.len() as u32,
                                &bytes,
                            )
                            .is_ok()
                        {
                            reply_prop = prop;
                        }
                    } else if req.target == utf8_string
                        || req.target == text_plain_utf8
                        || req.target == string_atom
                    {
                        let payload = text
                            .lock()
                            .map(|g| g.as_bytes().to_vec())
                            .unwrap_or_default();
                        if conn
                            .change_property(
                                PropMode::REPLACE,
                                req.requestor,
                                prop,
                                req.target,
                                8,
                                payload.len() as u32,
                                &payload,
                            )
                            .is_ok()
                        {
                            reply_prop = prop;
                        }
                    }

                    let notify = SelectionNotifyEvent {
                        response_type: x11rb::protocol::xproto::SELECTION_NOTIFY_EVENT,
                        sequence: 0,
                        time: req.time,
                        requestor: req.requestor,
                        selection: req.selection,
                        target: req.target,
                        property: reply_prop,
                    };
                    let _ = conn.send_event(false, req.requestor, EventMask::NO_EVENT, notify);
                    let _ = conn.flush();
                }
                Ok(Event::SelectionClear(_)) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        Ok(())
    }

    pub fn bgra_zpixmap_to_rgb(data: &[u8], width: usize, height: usize) -> Vec<u8> {
        let pixels = width.saturating_mul(height);
        let mut rgb = Vec::with_capacity(pixels * 3);
        for chunk in data.chunks_exact(4).take(pixels) {
            // Xvfb 24-bit ZPixmap on little-endian stores B, G, R, pad.
            rgb.push(chunk[2]);
            rgb.push(chunk[1]);
            rgb.push(chunk[0]);
        }
        // Zero-pad if server returned fewer bytes than expected.
        rgb.resize(pixels * 3, 0);
        rgb
    }

    pub fn encode_rgb_png(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, width, height);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            encoder.set_compression(png::Compression::Fast);
            let mut writer = encoder.write_header().context("PNG header write failed")?;
            writer
                .write_image_data(rgb)
                .context("PNG image data write failed")?;
        }
        Ok(out)
    }

    struct McpRuntime {
        default_draw_cursor: bool,
        x11: Option<X11Session>,
    }

    impl McpRuntime {
        fn ensure_x11(&mut self) -> Result<&mut X11Session> {
            if self.x11.is_none() {
                self.x11 = Some(X11Session::connect()?);
            }
            Ok(self.x11.as_mut().unwrap())
        }

        fn build_screenshot_result(
            &mut self,
            window_id: Option<Window>,
            region: Option<(i16, i16, u16, u16)>,
            draw_cursor: bool,
            save_path: Option<&str>,
            note: Option<&str>,
        ) -> Result<Value> {
            let x11 = self.ensure_x11()?;
            let (png_bytes, w, h, cx, cy) = x11.capture_png(window_id, region, draw_cursor)?;
            let display_name = x11.display_name.clone();

            if let Some(p) = save_path {
                let path = PathBuf::from(p);
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                std::fs::write(&path, &png_bytes)
                    .with_context(|| format!("failed to write screenshot to {}", path.display()))?;
            }

            let b64 = crate::upstream::base64_encode(&png_bytes);
            let mut summary = format!(
                "display={} size={}x{} cursor=({},{})",
                display_name, w, h, cx, cy
            );
            if let Some(p) = save_path {
                summary.push_str(&format!(" saved={}", p));
            }
            if let Some(n) = note {
                summary = format!("{}\n{}", n, summary);
            }

            Ok(json!({
                "content": [
                    {
                        "type": "image",
                        "data": b64,
                        "mimeType": "image/png"
                    },
                    {
                        "type": "text",
                        "text": summary
                    }
                ]
            }))
        }

        fn call_tool(&mut self, name: &str, args: &Value) -> Result<Value> {
            match name {
                "screenshot" => {
                    let window_id = args
                        .get("window_id")
                        .and_then(Value::as_str)
                        .map(parse_window_id)
                        .transpose()?;
                    let region = args.get("region").and_then(|r| {
                        Some((
                            r.get("x")?.as_i64()? as i16,
                            r.get("y")?.as_i64()? as i16,
                            r.get("width")?.as_u64()? as u16,
                            r.get("height")?.as_u64()? as u16,
                        ))
                    });
                    let draw_cursor = args
                        .get("draw_cursor")
                        .and_then(Value::as_bool)
                        .unwrap_or(self.default_draw_cursor);
                    let save_path = args.get("save_path").and_then(Value::as_str);
                    self.build_screenshot_result(window_id, region, draw_cursor, save_path, None)
                }
                "mouse_action" => {
                    let action = args
                        .get("action")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow::anyhow!("missing required parameter `action`"))?;
                    let x = args
                        .get("x")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| anyhow::anyhow!("missing required parameter `x`"))?
                        as i16;
                    let y = args
                        .get("y")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| anyhow::anyhow!("missing required parameter `y`"))?
                        as i16;
                    let delay_ms = args
                        .get("delay_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(150)
                        .min(5000);
                    let screenshot_after = args
                        .get("screenshot_after")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);

                    {
                        let x11 = self.ensure_x11()?;
                        x11.warp_mouse(x, y)?;
                        match action {
                            "move" => {}
                            "click" => x11.click_button(1)?,
                            "double_click" => {
                                x11.click_button(1)?;
                                std::thread::sleep(Duration::from_millis(45));
                                x11.click_button(1)?;
                            }
                            "triple_click" => {
                                for i in 0..3 {
                                    x11.click_button(1)?;
                                    if i < 2 {
                                        std::thread::sleep(Duration::from_millis(40));
                                    }
                                }
                            }
                            "right_click" => x11.click_button(3)?,
                            "middle_click" => x11.click_button(2)?,
                            "mouse_down" => x11.mouse_button(1, true)?,
                            "mouse_up" => x11.mouse_button(1, false)?,
                            "drag" => {
                                let to_x = args
                                    .get("to_x")
                                    .and_then(Value::as_i64)
                                    .ok_or_else(|| anyhow::anyhow!("drag requires `to_x`"))?
                                    as i16;
                                let to_y = args
                                    .get("to_y")
                                    .and_then(Value::as_i64)
                                    .ok_or_else(|| anyhow::anyhow!("drag requires `to_y`"))?
                                    as i16;
                                x11.mouse_button(1, true)?;
                                let steps = 10i32;
                                for step in 1..=steps {
                                    let nx = x as i32 + ((to_x as i32 - x as i32) * step) / steps;
                                    let ny = y as i32 + ((to_y as i32 - y as i32) * step) / steps;
                                    x11.warp_mouse(nx as i16, ny as i16)?;
                                    std::thread::sleep(Duration::from_millis(12));
                                }
                                x11.mouse_button(1, false)?;
                            }
                            "scroll" => {
                                let dir = args
                                    .get("direction")
                                    .and_then(Value::as_str)
                                    .unwrap_or("down");
                                let amount = args
                                    .get("amount")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(3)
                                    .clamp(1, 50);
                                let btn = match dir {
                                    "up" => 4,
                                    "down" => 5,
                                    "left" => 6,
                                    "right" => 7,
                                    other => anyhow::bail!("invalid scroll direction `{other}`"),
                                };
                                for _ in 0..amount {
                                    x11.click_button(btn)?;
                                    std::thread::sleep(Duration::from_millis(15));
                                }
                            }
                            other => anyhow::bail!("unknown mouse_action `{other}`"),
                        }
                    }

                    if delay_ms > 0 {
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                    let note = format!("mouse_action={} at ({},{})", action, x, y);
                    if screenshot_after {
                        let draw = self.default_draw_cursor;
                        self.build_screenshot_result(None, None, draw, None, Some(&note))
                    } else {
                        Ok(json!({ "content": [{ "type": "text", "text": note }] }))
                    }
                }
                "keyboard_action" => {
                    let action = args
                        .get("action")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow::anyhow!("missing required parameter `action`"))?;
                    let delay_ms = args
                        .get("delay_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(150)
                        .min(5000);
                    let screenshot_after = args
                        .get("screenshot_after")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);

                    let note = match action {
                        "type" => {
                            let text = args
                                .get("text")
                                .and_then(Value::as_str)
                                .ok_or_else(|| anyhow::anyhow!("keyboard_action='type' requires `text`"))?;
                            let x11 = self.ensure_x11()?;
                            x11.type_text(text)?;
                            format!("typed {} chars", text.chars().count())
                        }
                        "key" => {
                            let key = args
                                .get("key")
                                .and_then(Value::as_str)
                                .ok_or_else(|| anyhow::anyhow!("keyboard_action='key' requires `key`"))?;
                            let x11 = self.ensure_x11()?;
                            x11.press_combo(key)?;
                            format!("pressed key `{}`", key)
                        }
                        other => anyhow::bail!("unknown keyboard_action `{other}`"),
                    };

                    if delay_ms > 0 {
                        std::thread::sleep(Duration::from_millis(delay_ms));
                    }
                    if screenshot_after {
                        let draw = self.default_draw_cursor;
                        self.build_screenshot_result(None, None, draw, None, Some(&note))
                    } else {
                        Ok(json!({ "content": [{ "type": "text", "text": note }] }))
                    }
                }
                "list_windows" => {
                    let x11 = self.ensure_x11()?;
                    let windows = x11.list_windows()?;
                    Ok(json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&windows)?
                        }]
                    }))
                }
                "focus_window" => {
                    let screenshot_after = args
                        .get("screenshot_after")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let target_win = if let Some(wid_str) =
                        args.get("window_id").and_then(Value::as_str)
                    {
                        parse_window_id(wid_str)?
                    } else if let Some(needle) =
                        args.get("title_contains").and_then(Value::as_str)
                    {
                        let needle_lower = needle.to_ascii_lowercase();
                        let x11 = self.ensure_x11()?;
                        let wins = x11.list_windows()?;
                        let found = wins.iter().find(|w| {
                            w.get("title")
                                .and_then(Value::as_str)
                                .map(|t| t.to_ascii_lowercase().contains(&needle_lower))
                                .unwrap_or(false)
                        });
                        let wid_str = found
                            .and_then(|w| w.get("window_id").and_then(Value::as_str))
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "no window found with title containing `{}`",
                                    needle
                                )
                            })?;
                        parse_window_id(wid_str)?
                    } else {
                        anyhow::bail!("focus_window requires `window_id` or `title_contains`");
                    };

                    {
                        let x11 = self.ensure_x11()?;
                        x11.focus_window(target_win)?;
                    }
                    std::thread::sleep(Duration::from_millis(120));
                    let note = format!("focused window 0x{:x}", target_win);
                    if screenshot_after {
                        let draw = self.default_draw_cursor;
                        self.build_screenshot_result(None, None, draw, None, Some(&note))
                    } else {
                        Ok(json!({ "content": [{ "type": "text", "text": note }] }))
                    }
                }
                "wait" => {
                    let ms = args
                        .get("ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(500)
                        .clamp(50, 10_000);
                    let screenshot_after = args
                        .get("screenshot_after")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    std::thread::sleep(Duration::from_millis(ms));
                    let note = format!("waited {}ms", ms);
                    if screenshot_after {
                        let draw = self.default_draw_cursor;
                        self.build_screenshot_result(None, None, draw, None, Some(&note))
                    } else {
                        Ok(json!({ "content": [{ "type": "text", "text": note }] }))
                    }
                }
                "launch_browser" => {
                    let url = args
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow::anyhow!("launch_browser requires `url`"))?;
                    let cdp_port = args.get("cdp_port").and_then(Value::as_u64);
                    let wait_ms = args
                        .get("wait_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(1500)
                        .clamp(200, 10_000);

                    let browser_bin = ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable"]
                        .iter()
                        .find_map(|name| crate::claude_bin::which_in_path(name))
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "no Chromium/Chrome binary found in PATH inside sandbox (tried chromium, chromium-browser, google-chrome). Install one on the host (e.g. `sudo pacman -S chromium`)."
                            )
                        })?;

                    let (w, h) = {
                        let x11 = self.ensure_x11()?;
                        (x11.screen_width, x11.screen_height)
                    };

                    let user_data_dir = format!("/tmp/sc-chromium-{}", std::process::id());
                    let mut cmd = std::process::Command::new(&browser_bin);
                    cmd.arg("--no-sandbox")
                        .arg("--disable-dev-shm-usage")
                        .arg("--use-gl=angle")
                        .arg("--use-angle=swiftshader")
                        .arg("--no-first-run")
                        .arg("--no-default-browser-check")
                        .arg("--disable-background-networking")
                        .arg("--disable-sync")
                        .arg(format!("--user-data-dir={}", user_data_dir))
                        .arg("--window-position=0,0")
                        .arg(format!("--window-size={},{}", w, h));
                    if let Some(port) = cdp_port {
                        cmd.arg(format!("--remote-debugging-port={}", port));
                    }
                    cmd.arg(url)
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null());

                    let child = cmd.spawn().with_context(|| {
                        format!("failed to spawn browser {}", browser_bin.display())
                    })?;
                    let pid = child.id();
                    std::thread::sleep(Duration::from_millis(wait_ms));
                    let mut note = format!(
                        "launched {} (pid {}) -> {}",
                        browser_bin.display(),
                        pid,
                        url
                    );
                    if let Some(port) = cdp_port {
                        note.push_str(&format!(" (CDP 127.0.0.1:{})", port));
                    }
                    let draw = self.default_draw_cursor;
                    self.build_screenshot_result(None, None, draw, None, Some(&note))
                }
                other => anyhow::bail!("unknown tool `{other}`"),
            }
        }
    }

    pub fn run_stdio_loop(default_draw_cursor: bool) -> Result<()> {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut out = stdout.lock();
        let mut runtime = McpRuntime {
            default_draw_cursor,
            x11: None,
        };

        for line_res in stdin.lock().lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => break,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Parse error: {}", e) }
                    });
                    writeln!(out, "{}", err_resp)?;
                    out.flush()?;
                    continue;
                }
            };

            if let Some(resp) = handle_mcp_request(&req, |name, args| runtime.call_tool(name, args))
            {
                writeln!(out, "{}", resp)?;
                out.flush()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_key_combos() {
        let (mods, key) = parse_key_combo("ctrl+shift+t").unwrap();
        assert_eq!(mods, vec![0xFFE3, 0xFFE1]);
        assert_eq!(key, b't' as u32);

        let (mods, key) = parse_key_combo("Return").unwrap();
        assert!(mods.is_empty());
        assert_eq!(key, 0xFF0D);

        let (mods, key) = parse_key_combo("alt+F4").unwrap();
        assert_eq!(mods, vec![0xFFE9]);
        assert_eq!(key, 0xFFC1);

        let (mods, key) = parse_key_combo("+").unwrap();
        assert!(mods.is_empty());
        assert_eq!(key, 0x002B);

        assert!(parse_key_combo("bogusmod+a").is_err());
    }

    #[test]
    fn parse_window_ids() {
        assert_eq!(parse_window_id("0x200001").unwrap(), 0x200001);
        assert_eq!(parse_window_id("2097153").unwrap(), 2097153);
        assert!(parse_window_id("not-a-number").is_err());
    }

    #[test]
    fn cursor_overlay_paints_center_and_arms() {
        let mut rgb = vec![0u8; 32 * 32 * 3];
        draw_cursor_overlay(&mut rgb, 32, 32, 16, 16);
        let center = (16 * 32 + 16) * 3;
        assert_eq!(&rgb[center..center + 3], &[255, 255, 255]);
        let arm = (16 * 32 + 20) * 3;
        assert_eq!(&rgb[arm..arm + 3], &[235, 45, 45]);
    }

    #[test]
    fn mcp_protocol_initialize_and_list_tools() {
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        });
        let resp = handle_mcp_request(&init_req, |_, _| unreachable!()).unwrap();
        assert_eq!(resp["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(resp["result"]["serverInfo"]["name"], "virtual-desktop");
        assert!(
            resp["result"]["instructions"]
                .as_str()
                .unwrap_or("")
                .contains("virtual-desktop")
        );

        // Notification returns None
        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        assert!(handle_mcp_request(&notif, |_, _| unreachable!()).is_none());

        // tools/list returns all 7 tools
        let list_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
        let list_resp = handle_mcp_request(&list_req, |_, _| unreachable!()).unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 7);
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"screenshot"));
        assert!(names.contains(&"mouse_action"));
        assert!(names.contains(&"keyboard_action"));
        assert!(names.contains(&"launch_browser"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bgra_conversion_and_png_encoding() {
        // 2x2 image: pixel (0,0) BGRX=(10, 20, 30, 255) -> RGB=(30, 20, 10)
        let bgra = [
            10, 20, 30, 255, 40, 50, 60, 255, 70, 80, 90, 255, 100, 110, 120, 255,
        ];
        let rgb = linux_impl::bgra_zpixmap_to_rgb(&bgra, 2, 2);
        assert_eq!(&rgb[0..3], &[30, 20, 10]);
        assert_eq!(&rgb[9..12], &[120, 110, 100]);

        let png = linux_impl::encode_rgb_png(&rgb, 2, 2).unwrap();
        // Standard PNG signature
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
    }
}
