//! Daemon entry. Replay, encrypted lookup, metrics, and one control session.
//! It does not load BPF and it does not signal processes.

mod control;
mod job;
mod live;

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use ebpf_oob_core::i18n;

fn main() -> ExitCode {
    ExitCode::from(run(env::args().skip(1), &mut io::stdout(), &mut io::stderr()))
}

struct Opts {
    version: bool,
    help: bool,
    config: Option<PathBuf>,
    replay: Option<PathBuf>,
    oneshot: bool,
    serve_once: bool,
    serve: bool,
    keygen: bool,
    arm_control: bool,
    state_dir: Option<PathBuf>,
    notify_out: Option<PathBuf>,
    i18n: Option<PathBuf>,
    arm_probe: bool,
}

fn run(args: impl IntoIterator<Item = String>, out: &mut dyn Write, err: &mut dyn Write) -> u8 {
    let opts = match parse(args) {
        Ok(opts) => opts,
        Err(message) => {
            let _ = writeln!(err, "ebpf-oobd: {message}");
            return 2;
        }
    };
    if opts.version {
        let _ = writeln!(
            out,
            "ebpf-oobd {} schema {} filter-abi {}",
            env!("CARGO_PKG_VERSION"),
            ebpf_oob_core::CONFIG_SCHEMA,
            ebpf_oob_core::FILTER_ABI_V1
        );
        return 0;
    }
    if opts.help {
        let _ = writeln!(out, "{}", i18n::translate(opts.i18n.as_deref(), "help.daemon"));
        return 0;
    }
    if opts.keygen {
        let state = opts
            .state_dir
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("/var/lib/ebpf-oob"));
        return match ebpf_oob_core::peer::generate(&state.join("identity.key")) {
            Ok(hex) => {
                let _ = writeln!(out, "{hex}");
                0
            }
            Err(error) => {
                let _ = writeln!(err, "ebpf-oobd: {error}");
                3
            }
        };
    }
    if opts.serve {
        let config_path = match opts.config.clone() {
            Some(path) => path,
            None => {
                let _ = writeln!(err, "{}", i18n::translate(opts.i18n.as_deref(), "error.config"));
                return 3;
            }
        };
        let state = opts
            .state_dir
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("/var/lib/ebpf-oob"));
        return live::run(&config_path, &state, opts.arm_probe, opts.arm_control, err);
    }
    if !opts.oneshot && !opts.serve_once {
        let _ = writeln!(err, "{}", i18n::translate(opts.i18n.as_deref(), "error.usage"));
        return 2;
    }
    let config_path = match opts.config.clone() {
        Some(path) => path,
        None => {
            let _ = writeln!(err, "{}", i18n::translate(opts.i18n.as_deref(), "error.config"));
            return 3;
        }
    };
    let replay_path = match opts.replay.clone() {
        Some(path) => path,
        None => {
            let _ = writeln!(err, "{}", i18n::translate(opts.i18n.as_deref(), "error.usage"));
            return 2;
        }
    };
    match job::execute(&opts_to_job(&opts, config_path, replay_path), out, err) {
        Ok(()) => 0,
        Err(code) => code,
    }
}

fn opts_to_job(opts: &Opts, config: PathBuf, replay: PathBuf) -> job::Request {
    job::Request {
        config,
        replay,
        oneshot: opts.oneshot,
        serve_once: opts.serve_once,
        state_dir: opts.state_dir.clone(),
        notify_out: opts.notify_out.clone(),
        i18n: opts.i18n.clone(),
        arm_probe: opts.arm_probe,
    }
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Opts, String> {
    let mut opts = Opts {
        version: false,
        help: false,
        config: None,
        replay: None,
        oneshot: false,
        serve_once: false,
        serve: false,
        keygen: false,
        arm_control: false,
        state_dir: None,
        notify_out: None,
        i18n: None,
        arm_probe: false,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => opts.version = true,
            "--help" | "-h" => opts.help = true,
            "--oneshot" => opts.oneshot = true,
            "--serve-once" => opts.serve_once = true,
            "--serve" => opts.serve = true,
            "--keygen" => opts.keygen = true,
            "--arm-probe" => opts.arm_probe = true,
            "--arm-control" => opts.arm_control = true,
            "--config" => opts.config = Some(need(&mut args, "--config")?),
            "--replay" => opts.replay = Some(need(&mut args, "--replay")?),
            "--state-dir" => opts.state_dir = Some(need(&mut args, "--state-dir")?),
            "--notify-out" => opts.notify_out = Some(need(&mut args, "--notify-out")?),
            "--i18n" => opts.i18n = Some(need(&mut args, "--i18n")?),
            other => {
                let _ = other;
                return Err(i18n::translate(opts.i18n.as_deref(), "error.unknown_argument"));
            }
        }
    }
    Ok(opts)
}

fn need(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<PathBuf, String> {
    args.next()
        .map(PathBuf::from)
        .ok_or_else(|| format!("{flag} needs a value"))
}

#[cfg(test)]
mod tests {
    use super::run;

    #[test]
    fn version_and_help_succeed() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["--version".into()], &mut out, &mut err), 0);
        assert!(String::from_utf8(out).unwrap().contains("schema 1"));
        assert!(err.is_empty());
        let mut out = Vec::new();
        assert_eq!(run(["--help".into()], &mut out, &mut Vec::new()), 0);
    }

    #[test]
    fn missing_or_unknown_args_fail() {
        assert_eq!(run(std::iter::empty(), &mut Vec::new(), &mut Vec::new()), 2);
        assert_eq!(
            run(["--arm-probe".into()], &mut Vec::new(), &mut Vec::new()),
            2
        );
        assert_eq!(
            run(["--arm-control".into()], &mut Vec::new(), &mut Vec::new()),
            2
        );
    }
}
