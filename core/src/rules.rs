//! Per-app text rules. SPEC-019.
//!
//! Each immediate subdirectory is one app id. JSON files inside are pattern
//! objects. They apply only when the event executable has that path component.

use std::fs;
use std::path::Path;

use crate::config::{parse_pattern, ConfigError};
use crate::pattern::Pattern;

/// Load every pattern file under `directory`. A missing directory is empty.
pub fn load_dir(directory: &Path) -> Result<Vec<Pattern>, ConfigError> {
    if !directory.exists() {
        return Ok(Vec::new());
    }
    let mut patterns = Vec::new();
    let entries = fs::read_dir(directory)
        .map_err(|error| ConfigError { message: format!("rules dir: {error}") })?;
    for entry in entries {
        let entry = entry.map_err(|error| ConfigError { message: format!("rules dir: {error}") })?;
        let app_path = entry.path();
        if !app_path.is_dir() {
            continue;
        }
        let app = entry.file_name().to_string_lossy().to_string();
        if !crate::id::is_stable_id(&app) {
            return Err(ConfigError { message: format!("rules app id {app} is not stable") });
        }
        let files = fs::read_dir(&app_path)
            .map_err(|error| ConfigError { message: format!("rules app: {error}") })?;
        for file in files {
            let file = file.map_err(|error| ConfigError { message: format!("rules file: {error}") })?;
            let path = file.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path)
                .map_err(|error| ConfigError { message: format!("rules read: {error}") })?;
            let value: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|error| ConfigError { message: format!("rules json: {error}") })?;
            patterns.push(parse_pattern(&value, Some(app.clone()))?);
        }
    }
    Ok(patterns)
}
