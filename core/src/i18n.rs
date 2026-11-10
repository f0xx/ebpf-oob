//! JSON message catalogs. English is compiled in. Other languages are files
//! named `i18n/<tag>.json`, supplied by contributors.
//!
//! Lookup order for the language tag is `LC_ALL`, then `LC_MESSAGES`, then
//! `LANG`. `C` and `POSIX` fall through to English.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

const ENGLISH: &str = include_str!("../../i18n/en.json");

/// Language tag selected from the process environment.
pub fn language_from_env() -> String {
    for name in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        let Ok(value) = std::env::var(name) else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() || value == "C" || value == "POSIX" {
            continue;
        }
        return value.split('.').next().unwrap_or("en").to_string();
    }
    "en".to_string()
}

/// Translate `key`. Missing keys and missing catalogs fall back to English,
/// then to the key itself.
pub fn translate(catalog_dir: Option<&Path>, key: &str) -> String {
    let english = catalog(ENGLISH);
    let tag = language_from_env();
    if let Some(dir) = catalog_dir {
        for candidate in candidates(&tag) {
            let path = dir.join(format!("{candidate}.json"));
            if let Ok(bytes) = std::fs::read(&path) {
                if let Ok(text) = String::from_utf8(bytes) {
                    if let Some(value) = catalog(&text).get(key) {
                        return value.clone();
                    }
                }
            }
        }
    }
    english.get(key).cloned().unwrap_or_else(|| key.to_string())
}

fn candidates(tag: &str) -> Vec<String> {
    let mut out = vec![tag.to_string()];
    if let Some((lang, _)) = tag.split_once('_') {
        if lang != tag {
            out.push(lang.to_string());
        }
    }
    if tag != "en" {
        out.push("en".to_string());
    }
    out
}

fn catalog(text: &str) -> HashMap<String, String> {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return HashMap::new();
    };
    let Some(object) = value.as_object() else {
        return HashMap::new();
    };
    object
        .iter()
        .filter_map(|(key, value)| value.as_str().map(|text| (key.clone(), text.to_string())))
        .collect()
}
