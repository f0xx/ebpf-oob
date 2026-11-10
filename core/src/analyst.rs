//! HTTP analyst adapters. The pattern matcher still decides first.
//!
//! A reply is a model finding. The gate clamps its confidence. A timeout or a
//! bad body leaves the rule decision as it was.

use std::time::Duration;

use crate::action::ActionKind;
use crate::assessment::AssessmentClass;
use crate::finding::{Finding, FindingSource, Severity};

const SYSTEM: &str = "You classify one observed syscall sequence for an operator. Reply with one JSON object and no other text. Keys: class (suspicious, malware, destabilizing, remote_root, suspicious_shell, resource_abuse, other), summary (one short paragraph, no exploit steps), recommend (none, suspend, kill, or deny), confidence (0.0 to 0.99). Do not invent commands, payloads, or reproduction steps.";

/// What the daemon asks the analyst.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    /// `ollama`, `openai`, or `https`.
    pub adapter: String,
    /// Server base URL.
    pub endpoint: String,
    /// Model name.
    pub model: String,
    /// Budget for the dial.
    pub timeout: Duration,
    /// Bearer token, when the server requires one.
    pub api_key: Option<String>,
    /// Pattern id that caused the question.
    pub detector: String,
    /// Compact evidence the model is allowed to see.
    pub evidence: String,
    /// Event ids cited by the finding.
    pub event_ids: Vec<u64>,
}

/// Parsed model reply.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    /// Assessment class.
    pub class: AssessmentClass,
    /// Operator summary.
    pub summary: String,
    /// Recommendation. The gate still applies.
    pub recommend: ActionKind,
    /// Confidence before the model cap.
    pub confidence: f32,
}

/// Dial the configured server and parse one reply.
pub fn ask(request: &Request) -> Result<Reply, String> {
    let url = chat_url(&request.adapter, &request.endpoint)?;
    let body = request_body(&request.adapter, &request.model, &request.evidence);
    let agent = ureq::AgentBuilder::new().timeout(request.timeout).build();
    let mut call = agent.post(&url).set("Content-Type", "application/json");
    if let Some(key) = &request.api_key {
        if !key.is_empty() {
            call = call.set("Authorization", &format!("Bearer {key}"));
        }
    }
    let response = call
        .send_string(&body)
        .map_err(|error| format!("analyst dial: {error}"))?;
    let text = response
        .into_string()
        .map_err(|error| format!("analyst body: {error}"))?;
    parse_http_body(&text)
}

/// Turn a reply into a model finding. It does not signal.
pub fn finding_from_reply(detector: &str, reply: &Reply, event_ids: Vec<u64>) -> Result<Finding, crate::finding::FindingError> {
    let severity = if reply.class.full_report() {
        Severity::High
    } else {
        Severity::Medium
    };
    Finding::new(
        detector,
        reply.class.reason_code(),
        severity,
        reply.confidence,
        FindingSource::Model,
        reply.recommend,
        event_ids,
    )
}

fn chat_url(adapter: &str, endpoint: &str) -> Result<String, String> {
    let base = endpoint.trim_end_matches('/');
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        return Err("assessment.endpoint must start with http:// or https://".into());
    }
    if adapter == "ollama" {
        if base.ends_with("/api/chat") {
            return Ok(base.to_string());
        }
        return Ok(format!("{base}/api/chat"));
    }
    if base.contains("/v1/chat/completions") {
        return Ok(base.to_string());
    }
    Ok(format!("{base}/v1/chat/completions"))
}

fn request_body(adapter: &str, model: &str, evidence: &str) -> String {
    let user = format!("Observed sequence:\n{evidence}");
    if adapter == "ollama" {
        serde_json::json!({
            "model": model,
            "stream": false,
            "format": "json",
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user}
            ]
        })
        .to_string()
    } else {
        serde_json::json!({
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": user}
            ],
            "response_format": {"type": "json_object"}
        })
        .to_string()
    }
}

/// Accept an Ollama body, an OpenAI body, or a bare assessment object.
pub fn parse_http_body(text: &str) -> Result<Reply, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|error| format!("analyst json: {error}"))?;
    let content = value
        .pointer("/message/content")
        .and_then(|item| item.as_str())
        .or_else(|| value.pointer("/choices/0/message/content").and_then(|item| item.as_str()));
    if let Some(content) = content {
        let cleaned = strip_fence(content);
        let inner: serde_json::Value = serde_json::from_str(cleaned).map_err(|error| format!("analyst content: {error}"))?;
        return parse_assessment(&inner);
    }
    parse_assessment(&value)
}

fn parse_assessment(value: &serde_json::Value) -> Result<Reply, String> {
    let class = value
        .get("class")
        .and_then(|item| item.as_str())
        .and_then(AssessmentClass::parse)
        .ok_or_else(|| "analyst class is missing or unknown".to_string())?;
    let summary = value
        .get("summary")
        .and_then(|item| item.as_str())
        .filter(|text| !text.is_empty())
        .ok_or_else(|| "analyst summary is missing".to_string())?
        .to_string();
    let recommend = value
        .get("recommend")
        .and_then(|item| item.as_str())
        .and_then(ActionKind::parse)
        .unwrap_or(ActionKind::None);
    let confidence = value
        .get("confidence")
        .and_then(|item| item.as_f64())
        .ok_or_else(|| "analyst confidence is missing".to_string())? as f32;
    if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
        return Err("analyst confidence is outside 0.0..=1.0".into());
    }
    Ok(Reply {
        class,
        summary,
        recommend,
        confidence,
    })
}

fn strip_fence(text: &str) -> &str {
    let trimmed = text.trim();
    let Some(rest) = trimmed.strip_prefix("```") else {
        return trimmed;
    };
    let rest = rest.trim_start_matches("json").trim_start();
    rest.trim_end_matches("```").trim()
}
