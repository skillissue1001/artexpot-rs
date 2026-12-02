//! Structured JSONL trace recorder compatible with `everystate conform`.

use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub struct TraceRecorder {
    file: Mutex<File>,
}

impl TraceRecorder {
    pub fn create(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        Ok(Self {
            file: Mutex::new(file),
        })
    }

    pub fn record_init(&self, state: Value) {
        self.record(None, state);
    }
    pub fn record_action(&self, action: &str, state: Value) {
        self.record(Some(action), state);
    }

    fn record(&self, action: Option<&str>, state: Value) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let entry = match action {
            Some(a) => json!({ "ts": ts, "action": a, "state": state }),
            None => json!({ "ts": ts, "state": state }),
        };
        if let Ok(mut guard) = self.file.lock()
            && let Ok(line) = serde_json::to_string(&entry)
        {
            let _ = writeln!(guard, "{line}");
            let _ = guard.flush();
        }
    }
}
