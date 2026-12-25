//! Other systems: only recordings.

use readable_later::Watch;
use std::sync::{Arc, Mutex};

const NOT_HERE: &str = "This system can only judge recordings so far. Record with\n\n  sudo tcpdump -i en0 -U -w - | readable-later -";

pub fn allowed() -> bool {
    true
}

pub fn ask(_: &[String]) -> Result<(), String> {
    Err(NOT_HERE.into())
}

pub fn start(_: Arc<Mutex<Watch>>, _: Option<String>) -> Result<String, String> {
    Err(NOT_HERE.into())
}

pub fn open(_: &str) {}
