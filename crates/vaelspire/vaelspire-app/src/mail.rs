//! Per-tenant configurable transactional mail providers (`SMTP`, `Resend`, `Postmark`,
//! `SendGrid`, `Mailgun`, `Webhook`, and `Console`) and test email delivery.

use std::time::Duration;

use laravel::axum::http::StatusCode;
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use lettre::message::{Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport as _, Message, Tokio1Executor};
use neotales_dbapi::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use url::Url;
use vaelx_auth_core::privacy::{PiiLogMode, format_email_for_log};
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;
use zeroize::Zeroizing;

use crate::config::VaelspireBootstrapConfig;
use crate::ext_store::{decode_id_cell, exec, fetch_all, i64_param, id_param, text_param};
use crate::http_util::{created_json, fail, no_content, ok_json, parse_json_body, require_admin};
use crate::org::{decrypt_tenant_secret, encrypt_tenant_secret};
use crate::proxy::validate_outbound_url;
use crate::state::VaelspireState;

/// Supported transactional mail provider backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailProviderKind {
    /// Standard SMTP / SMTPS / STARTTLS relay via `lettre`.
    Smtp,
    /// Resend HTTPS API (`POST /emails`).
    Resend,
    /// Postmark HTTPS API (`POST /email`).
    Postmark,
    /// Twilio `SendGrid` v3 HTTPS API (`POST /v3/mail/send`).
    #[serde(rename = "sendgrid", alias = "send_grid")]
    SendGrid,
    /// Mailgun HTTP API (`POST /v3/{domain}/messages`).
    Mailgun,
    /// Generic HTTPS webhook delivery sink.
    Webhook,
    /// Local structured log output for air-gapped or dev testing.
    Console,
}

impl MailProviderKind {
    /// Canonical lowercase storage identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Resend => "resend",
            Self::Postmark => "postmark",
            Self::SendGrid => "sendgrid",
            Self::Mailgun => "mailgun",
            Self::Webhook => "webhook",
            Self::Console => "console",
        }
    }

    /// Parses a provider kind string case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "smtp" => Some(Self::Smtp),
            "resend" => Some(Self::Resend),
            "postmark" => Some(Self::Postmark),
            "sendgrid" | "send_grid" => Some(Self::SendGrid),
            "mailgun" => Some(Self::Mailgun),
            "webhook" => Some(Self::Webhook),
            "console" => Some(Self::Console),
            _ => None,
        }
    }

    const fn requires_secret(self) -> bool {
        matches!(
            self,
            Self::Resend | Self::Postmark | Self::SendGrid | Self::Mailgun
        )
    }
}

/// Sanitized mail provider record returned by admin APIs (secrets omitted).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailProviderView {
    /// `UUIDv7` identifier.
    pub id: String,
    /// Human-friendly provider label.
    pub name: String,
    /// Provider driver kind (`smtp`, `resend`, `postmark`, `sendgrid`, `mailgun`, `webhook`, `console`).
    pub kind: MailProviderKind,
    /// Sender email address (`From:`).
    pub from_email: String,
    /// Optional sender display name.
    pub from_name: String,
    /// Optional `Reply-To:` address.
    pub reply_to: String,
    /// Driver-specific non-secret configuration object.
    pub config: Value,
    /// Whether an encrypted API key or SMTP password is stored.
    pub has_secret: bool,
    /// Whether this provider is selected by default for outgoing emails in this tenant.
    pub is_default: bool,
    /// Whether this provider is enabled.
    pub enabled: bool,
    /// Outcome of the most recent test send (`""`, `"ok"`, or `"error"`).
    pub last_test_status: String,
    /// RFC 3339 timestamp of the last test send, if any.
    pub last_test_at: Option<String>,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// RFC 3339 update timestamp.
    pub updated_at: String,
}

/// Transactional email payload sent through a configured [`MailProviderKind`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailMessage {
    /// Recipient email address.
    pub to: String,
    /// Email subject line.
    pub subject: String,
    /// Plain-text email body.
    pub text_body: String,
    /// Optional HTML body alternative.
    pub html_body: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateMailProviderRequest {
    name: String,
    kind: MailProviderKind,
    from_email: String,
    #[serde(default)]
    from_name: String,
    #[serde(default)]
    reply_to: String,
    #[serde(default)]
    config: Value,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    is_default: bool,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
struct UpdateMailProviderRequest {
    name: Option<String>,
    from_email: Option<String>,
    from_name: Option<String>,
    reply_to: Option<String>,
    config: Option<Value>,
    secret: Option<String>,
    is_default: Option<bool>,
    enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct TestMailRequest {
    to: String,
    subject: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
struct StoredMailProvider {
    view: MailProviderView,
    secret_enc: String,
}

fn now_rfc3339() -> String {
    Timestamp::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

fn validate_email_addr(field: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(format!("{field} must be between 1 and 255 characters"));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("{field} contains invalid characters"));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(format!("{field} must be a valid email address"));
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') || domain.contains('@') {
        return Err(format!("{field} must be a valid email address"));
    }
    Ok(trimmed.to_owned())
}

fn validate_clean_label(field: &str, raw: &str, max_len: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() > max_len {
        return Err(format!("{field} exceeds {max_len} characters"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{field} contains disallowed control characters"));
    }
    Ok(trimmed.to_owned())
}

fn trim_optional_url(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

fn validate_smtp_config(obj: &mut serde_json::Map<String, Value>) -> Result<(), String> {
    let host = obj
        .get("host")
        .and_then(Value::as_str)
        .map_or_default(|s| s.trim().to_owned());
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("SMTP config requires a valid host".to_owned());
    }
    let port = obj.get("port").and_then(Value::as_u64).unwrap_or(587);
    if !(1..=65535).contains(&port) {
        return Err("SMTP port must be between 1 and 65535".to_owned());
    }
    let tls_mode = obj
        .get("tls_mode")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "starttls".to_owned());
    if !matches!(tls_mode.as_str(), "starttls" | "tls" | "none") {
        return Err("SMTP tls_mode must be starttls, tls, or none".to_owned());
    }
    let username = obj
        .get("username")
        .and_then(Value::as_str)
        .map_or_default(|s| s.trim().to_owned());
    if username.chars().any(char::is_control) {
        return Err("SMTP username contains invalid control characters".to_owned());
    }
    obj.insert("host".to_owned(), Value::String(host));
    obj.insert("port".to_owned(), Value::from(port));
    obj.insert("tls_mode".to_owned(), Value::String(tls_mode));
    obj.insert("username".to_owned(), Value::String(username));
    Ok(())
}

async fn validate_optional_api_base(
    obj: &mut serde_json::Map<String, Value>,
    cfg: &VaelspireBootstrapConfig,
) -> Result<(), String> {
    if let Some(base) = trim_optional_url(obj.get("api_base_url").and_then(Value::as_str)) {
        let parsed = validate_outbound_url(base, cfg, cfg.outpost_allow_private)
            .await
            .map_err(|e| format!("invalid api_base_url: {e}"))?;
        obj.insert(
            "api_base_url".to_owned(),
            Value::String(parsed.to_string().trim_end_matches('/').to_owned()),
        );
    }
    Ok(())
}

async fn validate_mail_config(
    kind: MailProviderKind,
    raw_cfg: Value,
    has_secret: bool,
    cfg: &VaelspireBootstrapConfig,
) -> Result<Value, String> {
    let mut obj = match raw_cfg {
        Value::Null => serde_json::Map::new(),
        Value::Object(m) => m,
        _ => return Err("config must be a JSON object".to_owned()),
    };

    if kind.requires_secret() && !has_secret {
        return Err(format!(
            "{} provider requires an API key or secret",
            kind.as_str()
        ));
    }

    match kind {
        MailProviderKind::Smtp => validate_smtp_config(&mut obj)?,
        MailProviderKind::Resend | MailProviderKind::Postmark | MailProviderKind::SendGrid => {
            validate_optional_api_base(&mut obj, cfg).await?;
        }
        MailProviderKind::Mailgun => {
            let domain = obj
                .get("domain")
                .and_then(Value::as_str)
                .map_or_default(|s| s.trim().to_owned());
            if domain.is_empty()
                || domain.contains('/')
                || domain.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err("Mailgun config requires a valid sending domain".to_owned());
            }
            let region = obj
                .get("region")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "us".to_owned());
            if !matches!(region.as_str(), "us" | "eu") {
                return Err("Mailgun region must be us or eu".to_owned());
            }
            validate_optional_api_base(&mut obj, cfg).await?;
            obj.insert("domain".to_owned(), Value::String(domain));
            obj.insert("region".to_owned(), Value::String(region));
        }
        MailProviderKind::Webhook => {
            let raw_url = obj.get("url").and_then(Value::as_str).map_or("", str::trim);
            if raw_url.is_empty() {
                return Err("Webhook mail config requires url".to_owned());
            }
            let parsed = validate_outbound_url(raw_url, cfg, cfg.outpost_allow_private)
                .await
                .map_err(|e| format!("invalid webhook url: {e}"))?;
            obj.insert("url".to_owned(), Value::String(parsed.to_string()));
        }
        MailProviderKind::Console => {}
    }

    Ok(Value::Object(obj))
}

fn decode_provider_row(row: &neotales_dbapi::Row) -> Result<StoredMailProvider, String> {
    let id = decode_id_cell(row, "id")
        .map_err(|_| "invalid provider id".to_owned())?
        .to_string();
    let kind_str: String = row.read("kind").unwrap_or_default();
    let kind = MailProviderKind::parse(&kind_str)
        .ok_or_else(|| format!("unknown mail provider kind '{kind_str}'"))?;
    let secret_enc: String = row.read("secret_enc").unwrap_or_default();
    let config: Value = row
        .read::<String>("config_json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    Ok(StoredMailProvider {
        view: MailProviderView {
            id,
            name: row.read("name").unwrap_or_default(),
            kind,
            from_email: row.read("from_email").unwrap_or_default(),
            from_name: row.read("from_name").unwrap_or_default(),
            reply_to: row.read("reply_to").unwrap_or_default(),
            config,
            has_secret: !secret_enc.is_empty(),
            is_default: row.read::<i64>("is_default").unwrap_or(0) != 0,
            enabled: row.read::<i64>("enabled").unwrap_or(1) != 0,
            last_test_status: row.read("last_test_status").unwrap_or_default(),
            last_test_at: row
                .read::<String>("last_test_at")
                .ok()
                .filter(|s| !s.is_empty()),
            created_at: row.read("created_at").unwrap_or_default(),
            updated_at: row.read("updated_at").unwrap_or_default(),
        },
        secret_enc,
    })
}

async fn load_provider_for_tenant(
    pool: &dyn Pool,
    tenant_id: Id,
    provider_id: Id,
) -> Result<Option<StoredMailProvider>, String> {
    let tid_p = id_param(tenant_id).map_err(|_| "invalid tenant id".to_owned())?;
    let pid_p = id_param(provider_id).map_err(|_| "invalid provider id".to_owned())?;
    let rows = fetch_all(
        pool,
        "SELECT id, name, kind, from_email, from_name, reply_to, config_json, secret_enc, \
                is_default, enabled, last_test_status, last_test_at, created_at, updated_at \
         FROM vs_mail_provider WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid_p, pid_p],
    )
    .await
    .map_err(|_| "failed to query mail provider".to_owned())?;
    rows.into_iter()
        .next()
        .map(|r| decode_provider_row(&r))
        .transpose()
}

fn resolve_base_url<'a>(config: &'a Value, default_url: &'a str) -> String {
    config
        .get("api_base_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_url)
        .trim_end_matches('/')
        .to_owned()
}

fn format_from_header(from_name: &str, from_email: &str) -> String {
    if from_name.trim().is_empty() {
        from_email.to_owned()
    } else {
        let escaped = from_name.trim().replace('"', "");
        format!("\"{escaped}\" <{from_email}>")
    }
}

async fn validate_dispatch_url(
    raw_url: &str,
    state: &VaelspireState,
    allow_loopback_override: bool,
) -> Result<Url, String> {
    validate_outbound_url(
        raw_url,
        &state.config,
        allow_loopback_override || state.config.outpost_allow_private,
    )
    .await
    .map_err(|e| format!("blocked outbound mail endpoint: {e}"))
}

async fn send_smtp(
    view: &MailProviderView,
    secret: &str,
    msg: &EmailMessage,
) -> Result<String, String> {
    let host = view
        .config
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing SMTP host".to_owned())?;
    let port = u16::try_from(
        view.config
            .get("port")
            .and_then(Value::as_u64)
            .unwrap_or(587),
    )
    .map_err(|_| "invalid SMTP port".to_owned())?;
    let tls_mode = view
        .config
        .get("tls_mode")
        .and_then(Value::as_str)
        .unwrap_or("starttls");
    let username = view
        .config
        .get("username")
        .and_then(Value::as_str)
        .map_or("", str::trim);

    let from_mb: Mailbox = format_from_header(&view.from_name, &view.from_email)
        .parse()
        .map_err(|_| "invalid sender email mailbox".to_owned())?;
    let to_mb: Mailbox = msg
        .to
        .parse()
        .map_err(|_| "invalid recipient email mailbox".to_owned())?;

    let mut builder = Message::builder()
        .from(from_mb)
        .to(to_mb)
        .subject(&msg.subject);
    if !view.reply_to.is_empty() {
        let reply_mb: Mailbox = view
            .reply_to
            .parse()
            .map_err(|_| "invalid reply_to mailbox".to_owned())?;
        builder = builder.reply_to(reply_mb);
    }

    let email = if let Some(html) = &msg.html_body {
        builder
            .multipart(MultiPart::alternative_plain_html(
                msg.text_body.clone(),
                html.clone(),
            ))
            .map_err(|_| "failed to build multipart email message".to_owned())?
    } else {
        builder
            .singlepart(SinglePart::plain(msg.text_body.clone()))
            .map_err(|_| "failed to build plain email message".to_owned())?
    };

    let mut transport_builder = match tls_mode {
        "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .map_err(|e| format!("SMTP TLS setup failed: {e}"))?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .map_err(|e| format!("SMTP STARTTLS setup failed: {e}"))?,
    }
    .port(port)
    .timeout(Some(Duration::from_secs(15)));

    if !username.is_empty() || !secret.is_empty() {
        transport_builder =
            transport_builder.credentials(Credentials::new(username.to_owned(), secret.to_owned()));
    }

    let mailer = transport_builder.build();
    mailer
        .send(email)
        .await
        .map_err(|e| format!("SMTP delivery failed: {e}"))?;
    Ok("SMTP message accepted by relay".to_owned())
}

async fn send_resend(
    client: &reqwest::Client,
    state: &VaelspireState,
    view: &MailProviderView,
    secret: &str,
    msg: &EmailMessage,
    allow_loopback: bool,
) -> Result<String, String> {
    let base = resolve_base_url(&view.config, "https://api.resend.com");
    let url = validate_dispatch_url(&format!("{base}/emails"), state, allow_loopback).await?;
    let mut body = json!({
        "from": format_from_header(&view.from_name, &view.from_email),
        "to": [msg.to],
        "subject": msg.subject,
        "text": msg.text_body,
    });
    if !view.reply_to.is_empty() {
        body["reply_to"] = Value::String(view.reply_to.clone());
    }
    if let Some(html) = &msg.html_body {
        body["html"] = Value::String(html.clone());
    }
    let resp = client
        .post(url)
        .bearer_auth(secret)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Resend request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Resend API returned HTTP {status}"));
    }
    Ok(format!("Resend accepted email (HTTP {status})"))
}

async fn send_postmark(
    client: &reqwest::Client,
    state: &VaelspireState,
    view: &MailProviderView,
    secret: &str,
    msg: &EmailMessage,
    allow_loopback: bool,
) -> Result<String, String> {
    let base = resolve_base_url(&view.config, "https://api.postmarkapp.com");
    let url = validate_dispatch_url(&format!("{base}/email"), state, allow_loopback).await?;
    let mut body = json!({
        "From": format_from_header(&view.from_name, &view.from_email),
        "To": msg.to,
        "Subject": msg.subject,
        "TextBody": msg.text_body,
    });
    if !view.reply_to.is_empty() {
        body["ReplyTo"] = Value::String(view.reply_to.clone());
    }
    if let Some(html) = &msg.html_body {
        body["HtmlBody"] = Value::String(html.clone());
    }
    let resp = client
        .post(url)
        .header("X-Postmark-Server-Token", secret)
        .header("Accept", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Postmark request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Postmark API returned HTTP {status}"));
    }
    Ok(format!("Postmark accepted email (HTTP {status})"))
}

async fn send_sendgrid(
    client: &reqwest::Client,
    state: &VaelspireState,
    view: &MailProviderView,
    secret: &str,
    msg: &EmailMessage,
    allow_loopback: bool,
) -> Result<String, String> {
    let base = resolve_base_url(&view.config, "https://api.sendgrid.com");
    let url = validate_dispatch_url(&format!("{base}/v3/mail/send"), state, allow_loopback).await?;
    let mut content = vec![json!({ "type": "text/plain", "value": msg.text_body })];
    if let Some(html) = &msg.html_body {
        content.push(json!({ "type": "text/html", "value": html }));
    }
    let mut from_obj = json!({ "email": view.from_email });
    if !view.from_name.is_empty() {
        from_obj["name"] = Value::String(view.from_name.clone());
    }
    let mut body = json!({
        "personalizations": [{ "to": [{ "email": msg.to }] }],
        "from": from_obj,
        "subject": msg.subject,
        "content": content,
    });
    if !view.reply_to.is_empty() {
        body["reply_to"] = json!({ "email": view.reply_to });
    }
    let resp = client
        .post(url)
        .bearer_auth(secret)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("SendGrid request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("SendGrid API returned HTTP {status}"));
    }
    Ok(format!("SendGrid accepted email (HTTP {status})"))
}

async fn send_mailgun(
    client: &reqwest::Client,
    state: &VaelspireState,
    view: &MailProviderView,
    secret: &str,
    msg: &EmailMessage,
    allow_loopback: bool,
) -> Result<String, String> {
    let domain = view
        .config
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("");
    let region = view
        .config
        .get("region")
        .and_then(Value::as_str)
        .unwrap_or("us");
    let default_base = if region == "eu" {
        "https://api.eu.mailgun.net"
    } else {
        "https://api.mailgun.net"
    };
    let base = resolve_base_url(&view.config, default_base);
    let url = validate_dispatch_url(
        &format!("{base}/v3/{domain}/messages"),
        state,
        allow_loopback,
    )
    .await?;
    let mut form: Vec<(&str, &str)> = vec![
        ("to", msg.to.as_str()),
        ("subject", msg.subject.as_str()),
        ("text", msg.text_body.as_str()),
    ];
    let from_hdr = format_from_header(&view.from_name, &view.from_email);
    form.push(("from", &from_hdr));
    if let Some(html) = msg.html_body.as_deref() {
        form.push(("html", html));
    }
    if !view.reply_to.is_empty() {
        form.push(("h:Reply-To", view.reply_to.as_str()));
    }
    let resp = client
        .post(url)
        .basic_auth("api", Some(secret))
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("Mailgun request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Mailgun API returned HTTP {status}"));
    }
    Ok(format!("Mailgun accepted email (HTTP {status})"))
}

async fn send_webhook(
    client: &reqwest::Client,
    state: &VaelspireState,
    view: &MailProviderView,
    secret: &str,
    msg: &EmailMessage,
    allow_loopback: bool,
) -> Result<String, String> {
    let raw_url = view
        .config
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing webhook url".to_owned())?;
    let url = validate_dispatch_url(raw_url, state, allow_loopback).await?;
    let payload = json!({
        "from_email": view.from_email,
        "from_name": view.from_name,
        "reply_to": view.reply_to,
        "to": msg.to,
        "subject": msg.subject,
        "text": msg.text_body,
        "html": msg.html_body,
    });
    let mut req = client.post(url).json(&payload);
    if !secret.is_empty() {
        req = req.bearer_auth(secret);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Webhook delivery failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Webhook returned HTTP {status}"));
    }
    Ok(format!("Webhook accepted email (HTTP {status})"))
}

async fn send_http_mail(
    state: &VaelspireState,
    provider: &StoredMailProvider,
    secret: &str,
    msg: &EmailMessage,
    allow_loopback: bool,
) -> Result<String, String> {
    let view = &provider.view;
    let client = if allow_loopback || state.config.outpost_allow_private {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| format!("HTTP client error: {e}"))?
    } else {
        state.outpost_client.clone()
    };

    match view.kind {
        MailProviderKind::Resend => {
            send_resend(&client, state, view, secret, msg, allow_loopback).await
        }
        MailProviderKind::Postmark => {
            send_postmark(&client, state, view, secret, msg, allow_loopback).await
        }
        MailProviderKind::SendGrid => {
            send_sendgrid(&client, state, view, secret, msg, allow_loopback).await
        }
        MailProviderKind::Mailgun => {
            send_mailgun(&client, state, view, secret, msg, allow_loopback).await
        }
        MailProviderKind::Webhook => {
            send_webhook(&client, state, view, secret, msg, allow_loopback).await
        }
        MailProviderKind::Smtp | MailProviderKind::Console => {
            Err("unexpected non-HTTP provider kind".to_owned())
        }
    }
}

async fn dispatch_stored_provider(
    state: &VaelspireState,
    provider: &StoredMailProvider,
    msg: &EmailMessage,
    allow_loopback: bool,
) -> Result<String, String> {
    let secret = Zeroizing::new(
        decrypt_tenant_secret(&state.config.digest_key, &provider.secret_enc)
            .map_err(|()| "failed to decrypt provider secret".to_owned())?,
    );
    match provider.view.kind {
        MailProviderKind::Console => {
            let redacted_to = format_email_for_log(&msg.to, PiiLogMode::Masked);
            tracing::info!(
                provider_id = %provider.view.id,
                provider_name = %provider.view.name,
                to = %redacted_to,
                subject = %msg.subject,
                "vaelspire console mail sink emitted message"
            );
            Ok("Logged message via console mail sink".to_owned())
        }
        MailProviderKind::Smtp => send_smtp(&provider.view, &secret, msg).await,
        _ => send_http_mail(state, provider, &secret, msg, allow_loopback).await,
    }
}

/// Sends `msg` using `provider_id` (or the tenant's enabled default provider when `None`).
///
/// # Errors
/// Returns a descriptive error string when no enabled provider exists or delivery fails.
pub async fn send_email(
    state: &VaelspireState,
    dbapi: &DbapiManager,
    tenant_id: Id,
    provider_id: Option<Id>,
    msg: &EmailMessage,
) -> Result<String, String> {
    send_email_with_options(state, dbapi, tenant_id, provider_id, msg, false).await
}

/// Sends `msg` with explicit loopback test allowance when exercising local mock HTTP endpoints.
///
/// # Errors
/// Returns a descriptive error string when validation, lookup, or delivery fails.
pub async fn send_email_with_options(
    state: &VaelspireState,
    dbapi: &DbapiManager,
    tenant_id: Id,
    provider_id: Option<Id>,
    msg: &EmailMessage,
    allow_loopback: bool,
) -> Result<String, String> {
    validate_email_addr("to", &msg.to)?;
    let pool = dbapi
        .default_pool()
        .map_err(|e| format!("database unavailable: {e}"))?;
    let provider = if let Some(pid) = provider_id {
        load_provider_for_tenant(&*pool, tenant_id, pid)
            .await?
            .ok_or_else(|| "mail provider not found".to_owned())?
    } else {
        let tid_p = id_param(tenant_id).map_err(|_| "invalid tenant id".to_owned())?;
        let rows = fetch_all(
            &*pool,
            "SELECT id, name, kind, from_email, from_name, reply_to, config_json, secret_enc, \
                    is_default, enabled, last_test_status, last_test_at, created_at, updated_at \
             FROM vs_mail_provider WHERE tenant_id = ? AND enabled = 1 \
             ORDER BY is_default DESC, created_at ASC LIMIT 1",
            &[tid_p],
        )
        .await
        .map_err(|_| "failed to look up default mail provider".to_owned())?;
        let row = rows
            .into_iter()
            .next()
            .ok_or_else(|| "no enabled mail provider configured for tenant".to_owned())?;
        decode_provider_row(&row)?
    };
    if !provider.view.enabled {
        return Err("mail provider is disabled".to_owned());
    }
    dispatch_stored_provider(state, &provider, msg, allow_loopback).await
}

/// `GET /admin/mail/providers`: Lists mail providers configured for the active tenant.
pub async fn admin_list_mail_providers(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return ok_json(json!({ "providers": [] }));
    };
    let Ok(tid_p) = id_param(scoped.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid tenant id");
    };
    let Ok(rows) = fetch_all(
        p,
        "SELECT id, name, kind, from_email, from_name, reply_to, config_json, secret_enc, \
                is_default, enabled, last_test_status, last_test_at, created_at, updated_at \
         FROM vs_mail_provider WHERE tenant_id = ? \
         ORDER BY is_default DESC, created_at ASC",
        &[tid_p],
    )
    .await
    else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to load mail providers",
        );
    };

    let providers: Vec<MailProviderView> = rows
        .iter()
        .filter_map(|r| decode_provider_row(r).ok().map(|s| s.view))
        .collect();
    ok_json(json!({ "providers": providers }))
}

fn validate_sender_fields(
    raw_name: &str,
    raw_from_email: &str,
    raw_from_name: &str,
    raw_reply_to: &str,
) -> Result<(String, String, String, String), String> {
    let name = validate_clean_label("name", raw_name, 128)?;
    if name.is_empty() {
        return Err("name is required".to_owned());
    }
    let from_email = validate_email_addr("from_email", raw_from_email)?;
    let from_name = validate_clean_label("from_name", raw_from_name, 128)?;
    let reply_to = if raw_reply_to.trim().is_empty() {
        String::new()
    } else {
        validate_email_addr("reply_to", raw_reply_to)?
    };
    Ok((name, from_email, from_name, reply_to))
}

/// `POST /admin/mail/providers`: Creates a new mail provider in the active tenant.
#[allow(clippy::too_many_lines)]
pub async fn admin_create_mail_provider(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let body: CreateMailProviderRequest = match parse_json_body(request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let (name, from_email, from_name, reply_to) = match validate_sender_fields(
        &body.name,
        &body.from_email,
        &body.from_name,
        &body.reply_to,
    ) {
        Ok(v) => v,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };

    let secret_plain = Zeroizing::new(body.secret.trim().to_owned());
    let has_secret = !secret_plain.is_empty();
    let config = match validate_mail_config(body.kind, body.config, has_secret, &state.config).await
    {
        Ok(c) => c,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };

    let Ok(secret_enc) = encrypt_tenant_secret(&state.config.digest_key, &secret_plain) else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "secret encryption failed",
        );
    };

    if body.is_default
        && let Ok(tid_p) = id_param(scoped.tenant_id())
    {
        let _ = exec(
            p,
            "UPDATE vs_mail_provider SET is_default = 0 WHERE tenant_id = ?",
            &[tid_p],
        )
        .await;
    }

    let id = Id::now_v7();
    let now_iso = now_rfc3339();
    let cfg_json = serde_json::to_string(&config).unwrap_or_else(|_| "{}".to_owned());
    let Ok(params) = [
        id_param(id),
        id_param(scoped.tenant_id()),
        text_param(&name),
        text_param(body.kind.as_str()),
        text_param(&from_email),
        text_param(&from_name),
        text_param(&reply_to),
        text_param(&cfg_json),
        text_param(&secret_enc),
        i64_param(i64::from(body.is_default)),
        i64_param(i64::from(body.enabled)),
        text_param(""),
        text_param(&now_iso),
        text_param(&now_iso),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>() else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "parameter encoding failed",
        );
    };

    if exec(
        p,
        "INSERT INTO vs_mail_provider \
         (id, tenant_id, name, kind, from_email, from_name, reply_to, config_json, secret_enc, \
          is_default, enabled, last_test_status, last_test_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to create mail provider",
        );
    }

    created_json(json!(MailProviderView {
        id: id.to_string(),
        name,
        kind: body.kind,
        from_email,
        from_name,
        reply_to,
        config,
        has_secret,
        is_default: body.is_default,
        enabled: body.enabled,
        last_test_status: String::new(),
        last_test_at: None,
        created_at: now_iso.clone(),
        updated_at: now_iso,
    }))
}

/// `PATCH /admin/mail/providers/{provider_id}`: Updates configuration, default status, or secret.
#[allow(clippy::too_many_lines)]
pub async fn admin_update_mail_provider(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Some(raw_id) = request.route("provider_id").map(ToOwned::to_owned) else {
        return fail(StatusCode::BAD_REQUEST, "missing provider_id");
    };
    let Ok(provider_id) = Id::parse_str(&raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid provider_id");
    };

    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };

    let existing = match load_provider_for_tenant(p, scoped.tenant_id(), provider_id).await {
        Ok(Some(v)) => v,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "mail provider not found"),
        Err(msg) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
    };

    let body: UpdateMailProviderRequest = match parse_json_body(request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let (name, from_email, from_name, reply_to) = match validate_sender_fields(
        body.name.as_deref().unwrap_or(&existing.view.name),
        body.from_email
            .as_deref()
            .unwrap_or(&existing.view.from_email),
        body.from_name
            .as_deref()
            .unwrap_or(&existing.view.from_name),
        body.reply_to.as_deref().unwrap_or(&existing.view.reply_to),
    ) {
        Ok(v) => v,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };

    let (secret_enc, has_secret) = match body.secret {
        Some(raw) => {
            let trimmed = Zeroizing::new(raw.trim().to_owned());
            if trimmed.is_empty() {
                (String::new(), false)
            } else {
                let Ok(enc) = encrypt_tenant_secret(&state.config.digest_key, &trimmed) else {
                    return fail(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "secret encryption failed",
                    );
                };
                (enc, true)
            }
        }
        None => (existing.secret_enc.clone(), existing.view.has_secret),
    };

    let config = match validate_mail_config(
        existing.view.kind,
        body.config.unwrap_or_else(|| existing.view.config.clone()),
        has_secret,
        &state.config,
    )
    .await
    {
        Ok(c) => c,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };

    let is_default = body.is_default.unwrap_or(existing.view.is_default);
    let enabled = body.enabled.unwrap_or(existing.view.enabled);

    if is_default && let Ok(tid_p) = id_param(scoped.tenant_id()) {
        let _ = exec(
            p,
            "UPDATE vs_mail_provider SET is_default = 0 WHERE tenant_id = ?",
            &[tid_p],
        )
        .await;
    }

    let now_iso = now_rfc3339();
    let cfg_json = serde_json::to_string(&config).unwrap_or_else(|_| "{}".to_owned());
    let Ok(params) = [
        text_param(&name),
        text_param(&from_email),
        text_param(&from_name),
        text_param(&reply_to),
        text_param(&cfg_json),
        text_param(&secret_enc),
        i64_param(i64::from(is_default)),
        i64_param(i64::from(enabled)),
        text_param(&now_iso),
        id_param(scoped.tenant_id()),
        id_param(provider_id),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>() else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "parameter encoding failed",
        );
    };

    if exec(
        p,
        "UPDATE vs_mail_provider \
         SET name = ?, from_email = ?, from_name = ?, reply_to = ?, config_json = ?, \
             secret_enc = ?, is_default = ?, enabled = ?, updated_at = ? \
         WHERE tenant_id = ? AND id = ?",
        &params,
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update mail provider",
        );
    }

    ok_json(json!(MailProviderView {
        id: existing.view.id,
        name,
        kind: existing.view.kind,
        from_email,
        from_name,
        reply_to,
        config,
        has_secret,
        is_default,
        enabled,
        last_test_status: existing.view.last_test_status,
        last_test_at: existing.view.last_test_at,
        created_at: existing.view.created_at,
        updated_at: now_iso,
    }))
}

/// `DELETE /admin/mail/providers/{provider_id}`: Deletes a configured mail provider.
pub async fn admin_delete_mail_provider(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Some(raw_id) = request.route("provider_id").map(ToOwned::to_owned) else {
        return fail(StatusCode::BAD_REQUEST, "missing provider_id");
    };
    let Ok(provider_id) = Id::parse_str(&raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid provider_id");
    };
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Ok(tid_p) = id_param(scoped.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid tenant id");
    };
    let Ok(pid_p) = id_param(provider_id) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid provider id");
    };
    match exec(
        p,
        "DELETE FROM vs_mail_provider WHERE tenant_id = ? AND id = ?",
        &[tid_p, pid_p],
    )
    .await
    {
        Ok(0) => fail(StatusCode::NOT_FOUND, "mail provider not found"),
        Ok(_) => no_content(),
        Err(_) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to delete mail provider",
        ),
    }
}

/// `POST /admin/mail/providers/{provider_id}/test`: Dispatches a verification email and records status.
pub async fn admin_test_mail_provider(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Some(raw_id) = request.route("provider_id").map(ToOwned::to_owned) else {
        return fail(StatusCode::BAD_REQUEST, "missing provider_id");
    };
    let Ok(provider_id) = Id::parse_str(&raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid provider_id");
    };
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let provider = match load_provider_for_tenant(p, scoped.tenant_id(), provider_id).await {
        Ok(Some(v)) => v,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "mail provider not found"),
        Err(msg) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
    };

    let body: TestMailRequest = match parse_json_body(request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let to = match validate_email_addr("to", &body.to) {
        Ok(v) => v,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    let subject = body
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .unwrap_or("Vaelspire Mail Provider Test")
        .to_owned();

    let msg = EmailMessage {
        to,
        subject,
        text_body: format!(
            "Test email dispatched by Vaelspire via provider '{}' ({}).",
            provider.view.name,
            provider.view.kind.as_str()
        ),
        html_body: None,
    };

    let now_iso = now_rfc3339();
    let outcome =
        dispatch_stored_provider(&state, &provider, &msg, state.config.outpost_allow_private).await;
    let (ok, test_status, detail) = match outcome {
        Ok(msg_ok) => (true, "ok", msg_ok),
        Err(msg_err) => (false, "error", msg_err),
    };

    if let (Ok(st_p), Ok(ts_p), Ok(tid_p), Ok(pid_p)) = (
        text_param(test_status),
        text_param(&now_iso),
        id_param(scoped.tenant_id()),
        id_param(provider_id),
    ) {
        let _ = exec(
            p,
            "UPDATE vs_mail_provider SET last_test_status = ?, last_test_at = ?, updated_at = ? \
             WHERE tenant_id = ? AND id = ?",
            &[st_p, ts_p.clone(), ts_p, tid_p, pid_p],
        )
        .await;
    }

    let status_code = if ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_GATEWAY
    };
    Response::from_http(
        (
            status_code,
            laravel::axum::Json(json!({
                "ok": ok,
                "provider_id": provider.view.id,
                "kind": provider.view.kind.as_str(),
                "status": test_status,
                "message": detail,
                "tested_at": now_iso,
            })),
        )
            .into_response(),
    )
}
