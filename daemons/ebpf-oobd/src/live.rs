//! Resident daemon. Stays up until SIGINT or SIGTERM.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ebpf_oob_core::analyst;
use ebpf_oob_core::config::{Config, Peer};
use ebpf_oob_core::event::{Event, EventKind, Namespaces, RuntimeClass};
use ebpf_oob_core::finding::Severity;
use ebpf_oob_core::log::{self, Settings};
use ebpf_oob_core::mail::{self, Note};
use ebpf_oob_core::pattern::Matcher;
use ebpf_oob_core::policy::{decide, GateInput};
use ebpf_oob_core::{corpus, i18n, peer};
use ebpf_oob_linux::Probe;
use socket2::{Domain, Socket, Type};

use crate::control;

struct Gate {
    matcher: Matcher,
    next_id: u64,
    counts: HashMap<i32, u32>,
    window: Instant,
    stopped: HashSet<i32>,
    events: u64,
}

pub fn run(
    config_path: &Path,
    state: &Path,
    arm_probe: bool,
    arm_control: bool,
    err: &mut dyn Write,
) -> u8 {
    let config = match Config::load_path(config_path) {
        Ok(config) => config,
        Err(error) => {
            let _ = writeln!(err, "{} {error}", i18n::translate(None, "error.config"));
            return 3;
        }
    };
    let settings = Settings::from_config(&config);
    log::record(
        &settings,
        Severity::Info,
        &format!("runtime {}", log::runtime_target()),
    );
    if let Err(error) = fs::create_dir_all(state) {
        let _ = writeln!(err, "{} {error}", i18n::translate(None, "error.internal"));
        return 6;
    }
    let probe = if config.probe_enabled && arm_probe && config.probe_backend == "linux-ebpf" {
        match Probe::attach() {
            Ok(probe) => {
                log::record(
                    &settings,
                    Severity::Info,
                    &format!("probe armed via {}", probe.channel_name()),
                );
                Some(probe)
            }
            Err(error) => {
                log::record(&settings, Severity::High, &format!("probe failed: {error}"));
                return 4;
            }
        }
    } else {
        if config.probe_enabled && !arm_probe {
            log::record(&settings, Severity::Info, "probe is enabled and not armed");
        }
        None
    };
    if config.mode.allows_deny() {
        log::record(
            &settings,
            Severity::Info,
            "pre-commit deny is not installed; signals remain post-hoc",
        );
    }
    let identity = if config.peers.is_empty() {
        None
    } else {
        match peer::load(&state.join("identity.key")) {
            Ok(key) => Some(key),
            Err(error) => {
                log::record(&settings, Severity::High, &format!("identity: {error}"));
                return 3;
            }
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop));
    let events = Arc::new(AtomicU64::new(0));
    let stopped = Arc::new(Mutex::new(HashSet::new()));
    if let Some(identity) = identity.clone() {
        let listen = config.exchange_listen.clone();
        let pins = pins_of(&config.peers);
        let stop_peer = Arc::clone(&stop);
        let settings_peer = settings.clone();
        thread::spawn(move || peer_listen(&listen, pins, identity, &stop_peer, &settings_peer));
    }
    let control_armed = arm_control && config.mode.allows_suspend();
    if let Err(code) = spawn_control(&config, state, probe.is_some(), control_armed, &events, &stopped, &stop)
    {
        return code;
    }
    let mut gate = match gate_from(&config) {
        Ok(gate) => gate,
        Err(error) => {
            log::record(&settings, Severity::High, &error);
            return 6;
        }
    };
    let mut probe = probe;
    let mut last_announce = Instant::now() - Duration::from_secs(60);
    while !stop.load(Ordering::Relaxed) {
        if let Some(probe) = probe.as_mut() {
            match probe.poll() {
                Ok(samples) => {
                    for sample in samples {
                        apply_sample(
                            &config,
                            &settings,
                            &mut gate,
                            sample,
                            arm_control,
                            &stopped,
                        );
                    }
                }
                Err(error) => log::record(&settings, Severity::High, &format!("probe poll: {error}")),
            }
        }
        events.store(gate.events, Ordering::Relaxed);
        if last_announce.elapsed() >= Duration::from_secs(20) {
            if let Some(identity) = &identity {
                announce(&config, identity, gate.events, &settings);
            }
            last_announce = Instant::now();
        }
        thread::sleep(Duration::from_millis(150));
    }
    log::record(&settings, Severity::Info, "shutting down");
    0
}

fn gate_from(config: &Config) -> Result<Gate, String> {
    let image = corpus::compile(&config.patterns);
    let patterns = corpus::parse(&image).map_err(|error| error.to_string())?;
    Ok(Gate {
        matcher: Matcher::new(patterns),
        next_id: 1,
        counts: HashMap::new(),
        window: Instant::now(),
        stopped: HashSet::new(),
        events: 0,
    })
}

fn apply_sample(
    config: &Config,
    settings: &Settings,
    gate: &mut Gate,
    sample: ebpf_oob_linux::Sample,
    arm_control: bool,
    stopped: &Arc<Mutex<HashSet<i32>>>,
) {
    let pid = sample.pid as i32;
    let kind = match EventKind::from_u32(sample.kind) {
        Some(kind) => kind,
        None => return,
    };
    let exe = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    let id = gate.next_id;
    gate.next_id = gate.next_id.saturating_add(1);
    let event = Event {
        id,
        ts_ns: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0),
        kind,
        pid,
        tid: pid,
        ppid: 0,
        uid: 0,
        gid: 0,
        cgroup_id: 0,
        comm: sample.comm,
        exe,
        runtime: RuntimeClass::Unknown,
        namespaces: Namespaces::default(),
        security: Vec::new(),
    };
    let event = match event.checked() {
        Ok(event) => event,
        Err(_) => return,
    };
    gate.events = gate.events.saturating_add(1);
    if gate.window.elapsed() >= Duration::from_secs(60) {
        gate.counts.clear();
        gate.window = Instant::now();
    }
    for finding in gate.matcher.push(&event) {
        let count = gate.counts.entry(pid).or_insert(0);
        let rate_limited = *count >= config.actions_per_pid_per_minute;
        let protected = protected(config, pid, event.exe.as_deref(), &event.comm);
        let decision = decide(&GateInput {
            mode: config.mode,
            recommend: finding.recommend,
            confidence: finding.confidence,
            source: finding.source,
            target_protected: protected,
            target_whitelisted: false,
            rate_limited,
            kill_min_confidence: config.kill_min_confidence,
            suspend_min_confidence: config.suspend_min_confidence,
        });
        log::record(
            settings,
            finding.severity,
            &format!(
                "finding {} pid={pid} decision={}",
                finding.detector,
                decision.as_str()
            ),
        );
        if arm_control && !protected {
            let acted = match decision {
                ebpf_oob_core::action::ControlDecision::Suspend if config.mode.allows_suspend() => {
                    ebpf_oob_linux::stop(pid).is_ok()
                }
                ebpf_oob_core::action::ControlDecision::Kill if config.mode.allows_kill() => {
                    ebpf_oob_linux::kill(pid).is_ok()
                }
                _ => false,
            };
            if acted {
                *count = count.saturating_add(1);
                gate.stopped.insert(pid);
                if let Ok(mut set) = stopped.lock() {
                    set.insert(pid);
                }
            }
        }
        if config.assessment_enabled {
            ask_later(config, settings, &finding, kind, pid, &event.comm);
        }
        if config.email_enabled && finding.severity >= config.alert_min_severity {
            let note = Note {
                from: config.email_from.clone(),
                to: config.email_to.clone(),
                detector: finding.detector.clone(),
                decision: decision.as_str().to_string(),
                pid,
                comm: event.comm.clone(),
            };
            let host = config.email_host.clone();
            let port = config.email_port;
            let transport = config.email_transport.clone();
            let credential = config.email_credential_path.clone();
            let settings = settings.clone();
            thread::spawn(move || {
                if let Err(error) = mail::send(&host, port, &transport, &credential, &note) {
                    log::record(&settings, Severity::High, &format!("email: {error}"));
                }
            });
        }
    }
}

fn ask_later(
    config: &Config,
    settings: &Settings,
    finding: &ebpf_oob_core::finding::Finding,
    kind: EventKind,
    pid: i32,
    comm: &str,
) {
    let request = analyst::Request {
        adapter: config.assessment_adapter.clone(),
        endpoint: config.assessment_endpoint.clone(),
        model: config.assessment_model.clone(),
        timeout: Duration::from_millis(config.assessment_timeout_ms),
        api_key: None,
        detector: finding.detector.clone(),
        evidence: format!("{} pid={pid} comm={comm}", kind.as_str()),
        event_ids: finding.event_ids.clone(),
    };
    let settings = settings.clone();
    thread::spawn(move || match analyst::ask(&request) {
        Ok(reply) => log::record(&settings, Severity::Medium, &format!("analyst {}", reply.summary)),
        Err(error) => log::record(&settings, Severity::High, &format!("analyst: {error}")),
    });
}

fn protected(config: &Config, pid: i32, exe: Option<&str>, comm: &str) -> bool {
    if pid <= 1 || pid as u32 == std::process::id() {
        return true;
    }
    if config.protect_pids.contains(&pid) {
        return true;
    }
    if matches!(comm, "sshd" | "systemd" | "kthreadd" | "ollama" | "elogind") {
        return true;
    }
    exe.is_some_and(|exe| {
        config
            .protect_exe_prefixes
            .iter()
            .chain(config.whitelist_prefixes.iter())
            .any(|prefix| exe.starts_with(prefix.as_str()))
    })
}

fn pins_of(peers: &[Peer]) -> HashSet<[u8; 32]> {
    let mut pins = HashSet::new();
    for peer in peers {
        if let Ok(bytes) = hex_32(&peer.pinned_pub) {
            pins.insert(bytes);
        }
    }
    pins
}

fn hex_32(text: &str) -> Result<[u8; 32], ()> {
    if text.len() != 64 {
        return Err(());
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| ())?;
    }
    Ok(out)
}

fn announce(config: &Config, identity: &peer::SigningKey, events: u64, settings: &Settings) {
    let pins = pins_of(&config.peers);
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_else(|_| "unknown".into());
    let payload = format!("{{\"host\":\"{}\",\"events\":{}}}", host.trim(), events);
    for peer in &config.peers {
        match ebpf_oob_core::peer::dial(&peer.addr, &pins, identity, &payload) {
            Ok(reply) => log::record(settings, Severity::Info, &format!("peer {} {reply}", peer.id)),
            Err(error) => log::record(settings, Severity::Low, &format!("peer {}: {error}", peer.id)),
        }
    }
}

fn peer_listen(
    listen: &str,
    pins: HashSet<[u8; 32]>,
    identity: peer::SigningKey,
    stop: &AtomicBool,
    settings: &Settings,
) {
    let listener = match TcpListener::bind(listen) {
        Ok(listener) => listener,
        Err(error) => {
            log::record(settings, Severity::High, &format!("peer listen: {error}"));
            return;
        }
    };
    listener.set_nonblocking(true).ok();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => match peer::answer(stream, &pins, &identity) {
                Ok(payload) => log::record(settings, Severity::Info, &format!("peer in {payload}")),
                Err(error) => log::record(settings, Severity::Low, &format!("peer in: {error}")),
            },
            Err(error) if error.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(200)),
            Err(error) => {
                log::record(settings, Severity::High, &format!("peer accept: {error}"));
                break;
            }
        }
    }
}

fn spawn_control(
    config: &Config,
    state: &Path,
    probe_armed: bool,
    control_armed: bool,
    events: &Arc<AtomicU64>,
    stopped: &Arc<Mutex<HashSet<i32>>>,
    stop: &Arc<AtomicBool>,
) -> Result<(), u8> {
    let socket_path = control::socket_path(config, state)?;
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).map_err(|_| 5u8)?;
    }
    if socket_path.exists() {
        fs::remove_file(&socket_path).map_err(|_| 5u8)?;
    }
    let listener = Socket::new(Domain::UNIX, Type::SEQPACKET, None).map_err(|_| 5u8)?;
    listener
        .bind(&socket2::SockAddr::unix(&socket_path).map_err(|_| 5u8)?)
        .map_err(|_| 5u8)?;
    listener.listen(16).map_err(|_| 5u8)?;
    listener.set_nonblocking(true).map_err(|_| 5u8)?;
    let config = config.clone();
    let events = Arc::clone(events);
    let stopped = Arc::clone(stopped);
    let stop = Arc::clone(&stop);
    let path = socket_path.clone();
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    client.set_read_timeout(Some(Duration::from_secs(30))).ok();
                    let count = events.load(Ordering::Relaxed) as usize;
                    let mut resume = |pid: i32| {
                        let mut set = match stopped.lock() {
                            Ok(set) => set,
                            Err(_) => return false,
                        };
                        if !set.contains(&pid) {
                            return false;
                        }
                        if ebpf_oob_linux::resume(pid).is_ok() {
                            set.remove(&pid);
                            true
                        } else {
                            false
                        }
                    };
                    let _ = control::session(
                        &mut client,
                        &config,
                        &[],
                        count,
                        probe_armed,
                        control_armed,
                        &mut resume,
                    );
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(200)),
                Err(_) => break,
            }
        }
        let _ = fs::remove_file(path);
    });
    Ok(())
}
