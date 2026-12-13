//! Minimal replacement for env_logger: the log line format is the one the shell
//! wrappers grep for (`HH:MM:SS LEVEL target: msg`), and dropping env_logger
//! removes anstream/anstyle/termcolor/humantime from the image.

use log::{Level, LevelFilter, Metadata, Record};
use std::io::Write;

struct Stderr;

static LEVELS: [&str; 6] = ["OFF", "ERROR", "WARN", "INFO", "DEBUG", "TRACE"];

impl log::Log for Stderr {
    fn enabled(&self, _: &Metadata) -> bool {
        true
    }

    fn log(&self, r: &Record) {
        // Seconds since the epoch, formatted as UTC HH:MM:SS. The node has no
        // timezone data and every consumer of these lines is a human or grep.
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let tod = secs % 86400;
        let mut out = std::io::stderr().lock();
        let _ = writeln!(
            out,
            "{:02}:{:02}:{:02} {} {}: {}",
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60,
            LEVELS[r.level() as usize],
            r.target(),
            r.args()
        );
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

/// Installs the logger. `AIMESH_LOG` (error/warn/info/debug/trace) overrides the
/// default level, mirroring the RUST_LOG knob the old init had.
pub fn init() {
    let want = std::env::var("AIMESH_LOG").unwrap_or_default();
    let lvl = match want.to_ascii_lowercase().as_str() {
        "error" => LevelFilter::Error,
        "warn" => LevelFilter::Warn,
        "debug" => LevelFilter::Debug,
        "trace" => LevelFilter::Trace,
        _ => LevelFilter::Info,
    };
    let _ = Level::Info;
    let _ = log::set_logger(&Stderr);
    log::set_max_level(lvl);
}
