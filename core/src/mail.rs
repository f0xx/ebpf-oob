//! SMTP anomaly mail. SPEC-020.
//!
//! A failed send is an error string. The caller logs it and leaves the control
//! decision alone. The message never includes a token or a database key.

use std::fs;
use std::time::Duration;

use lettre::message::{Mailbox, Message};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{Address, SmtpTransport, Transport};

/// One anomaly message.
pub struct Note {
    /// `From` mailbox.
    pub from: String,
    /// `To` mailboxes.
    pub to: Vec<String>,
    /// Detector id.
    pub detector: String,
    /// Decision spelling.
    pub decision: String,
    /// Target pid.
    pub pid: i32,
    /// Target comm.
    pub comm: String,
}

/// Send one note. `transport` is `starttls` or `tls`.
pub fn send(
    host: &str,
    port: u16,
    transport: &str,
    credential_path: &str,
    note: &Note,
) -> Result<(), String> {
    let (user, password) = credential(credential_path)?;
    let from: Mailbox = note
        .from
        .parse()
        .map_err(|_| "email.from is not a mailbox".to_string())?;
    let mut message = Message::builder()
        .from(from)
        .subject(format!("ebpf-oob {}", note.detector));
    for recipient in &note.to {
        let mailbox: Mailbox = recipient
            .parse()
            .map_err(|_| format!("email recipient {recipient} is not a mailbox"))?;
        message = message.to(mailbox);
    }
    let body = format!(
        "detector={}\ndecision={}\npid={}\ncomm={}\n",
        note.detector, note.decision, note.pid, note.comm
    );
    let message = message.body(body).map_err(|error| error.to_string())?;
    let address = host
        .parse::<Address>()
        .map_err(|_| "email.host is not a domain".to_string())?;
    let tls = TlsParameters::new(address.domain().to_string()).map_err(|error| error.to_string())?;
    let mut mailer = SmtpTransport::builder_dangerous(host).port(port).timeout(Some(Duration::from_secs(10)));
    mailer = match transport {
        "starttls" => mailer.tls(Tls::Required(tls)),
        "tls" => mailer.tls(Tls::Wrapper(tls)),
        _ => return Err("email transport must be starttls or tls".into()),
    };
    let mailer = mailer.credentials(Credentials::new(user, password)).build();
    mailer.send(&message).map(|_| ()).map_err(|error| error.to_string())
}

fn credential(path: &str) -> Result<(String, String), String> {
    let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
    let mut lines = text.lines();
    let user = lines.next().unwrap_or("").trim().to_string();
    let password = lines.next().unwrap_or("").trim().to_string();
    if user.is_empty() || password.is_empty() {
        return Err("credential file needs a username line and a password line".into());
    }
    Ok((user, password))
}
