// SPDX-License-Identifier: GPL-2.0-only
//! A small logger to standard error, "time LEVEL message", which the client
//! shows as the engine's log.
use log::{Level, LevelFilter, Metadata, Record};
use std::io::Write;

struct Stderr;

impl log::Log for Stderr {
    fn enabled(&self, _: &Metadata) -> bool {
        true
    }
    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let secs = crate::time::now_secs();
        let level = match record.level() {
            Level::Error => "ERROR",
            Level::Warn => "WARNING",
            Level::Info => "INFO",
            Level::Debug | Level::Trace => "DEBUG",
        };
        let day = secs % 86_400.0;
        let line = format!(
            "{:02}:{:02}:{:06.3} {} {}\n",
            (day / 3600.0) as u32,
            ((day % 3600.0) / 60.0) as u32,
            day % 60.0,
            level,
            record.args()
        );
        let _ = std::io::stderr().lock().write_all(line.as_bytes());
    }
    fn flush(&self) {}
}

pub fn init(trace: bool) {
    let _ = log::set_logger(&Stderr);
    log::set_max_level(if trace { LevelFilter::Debug } else { LevelFilter::Info });
}
