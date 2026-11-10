//! Operator log lines. SPEC-011.
//!
//! Each line can carry a UTC timestamp, a severity, the process id, and the
//! thread id. Colors are used on a terminal. Syslog receives the same text
//! without color codes.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::finding::Severity;

/// Where lines are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sink {
    /// Standard error.
    Stderr,
    /// Standard output.
    Stdout,
    /// The local syslog socket, with stderr if that socket is missing.
    Syslog,
}

/// When to color a terminal line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    /// Color when the sink is a terminal.
    Auto,
    /// Always emit ANSI colors.
    Always,
    /// Never emit ANSI colors.
    Never,
}

/// Resolved log settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Primary sink.
    pub sink: Sink,
    /// Copy lines to syslog as well.
    pub also_syslog: bool,
    /// Minimum severity that is emitted.
    pub min: Severity,
    /// Color policy.
    pub color: ColorMode,
    /// Include a timestamp.
    pub timestamps: bool,
    /// Include pid and tid.
    pub show_ids: bool,
}

impl Settings {
    /// Settings from a loaded config.
    pub fn from_config(config: &Config) -> Self {
        let sink = match config.log_sink.as_str() {
            "stdout" => Sink::Stdout,
            "syslog" => Sink::Syslog,
            _ => Sink::Stderr,
        };
        let color = match config.log_color.as_str() {
            "always" => ColorMode::Always,
            "never" => ColorMode::Never,
            _ => ColorMode::Auto,
        };
        Self {
            sink,
            also_syslog: config.log_syslog,
            min: config.log_min_severity,
            color,
            timestamps: config.log_timestamps,
            show_ids: config.log_show_ids,
        }
    }
}

/// Architecture and OS the running binary was built for.
pub fn runtime_target() -> String {
    format!("arch={} os={}", std::env::consts::ARCH, std::env::consts::OS)
}

/// Emit one line when `severity` is at least the configured floor.
pub fn record(settings: &Settings, severity: Severity, message: &str) {
    if severity < settings.min {
        return;
    }
    let line = format_line(settings, severity, message);
    match settings.sink {
        Sink::Stderr => write_stderr(&colorize(settings, severity, &line, std::io::stderr().is_terminal())),
        Sink::Stdout => write_stdout(&colorize(settings, severity, &line, std::io::stdout().is_terminal())),
        Sink::Syslog => {
            if !write_syslog(severity, &line) {
                write_stderr(&line);
            }
        }
    }
    if settings.also_syslog && settings.sink != Sink::Syslog {
        let _ = write_syslog(severity, &line);
    }
}

/// Format a line without writing it. Tests use this.
pub fn format_line(settings: &Settings, severity: Severity, message: &str) -> String {
    let mut parts = Vec::new();
    if settings.timestamps {
        parts.push(timestamp());
    }
    parts.push(severity.as_str().to_uppercase());
    if settings.show_ids {
        parts.push(format!("pid={}", std::process::id()));
        parts.push(format!("tid={}", thread_id()));
    }
    parts.push(message.to_string());
    parts.join(" ")
}

fn colorize(settings: &Settings, severity: Severity, line: &str, is_tty: bool) -> String {
    let use_color = match settings.color {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => is_tty,
    };
    if !use_color {
        return line.to_string();
    }
    let code = match severity {
        Severity::Info => "34",
        Severity::Low => "36",
        Severity::Medium => "0",
        Severity::High => "33",
        Severity::Critical => "31",
    };
    format!("\u{1b}[{code}m{line}\u{1b}[0m")
}

fn timestamp() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let seconds = millis / 1000;
    let ms = millis % 1000;
    let s = seconds % 60;
    let m = (seconds / 60) % 60;
    let h = (seconds / 3600) % 24;
    format!("{h:02}:{m:02}:{s:02}.{ms:03}Z")
}

fn thread_id() -> u64 {
    thread_local! {
        static LOCAL: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    LOCAL.with(|slot| {
        if slot.get() == 0 {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            slot.set(NEXT.fetch_add(1, Ordering::Relaxed));
        }
        slot.get()
    })
}

fn write_stderr(line: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{line}");
}

fn write_stdout(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn write_syslog(severity: Severity, line: &str) -> bool {
    let pri = 8 + syslog_severity(severity);
    let packet = format!("<{pri}>ebpf-oobd: {line}");
    let socket = match std::os::unix::net::UnixDatagram::unbound() {
        Ok(socket) => socket,
        Err(_) => return false,
    };
    for path in ["/dev/log", "/var/run/syslog"] {
        if socket.send_to(packet.as_bytes(), path).is_ok() {
            return true;
        }
    }
    false
}

fn syslog_severity(severity: Severity) -> u8 {
    match severity {
        Severity::Info => 7,
        Severity::Low => 6,
        Severity::Medium => 5,
        Severity::High => 4,
        Severity::Critical => 2,
    }
}
