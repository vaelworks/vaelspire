//! User profiles, multi-email/phone/address contact books, 256×256 avatars & app icons,
//! Gravatar support, configurable tenant profile policies, account lifecycle states,
//! inactivity auto-disablement, and uppercase-normalized SHA-256 forensic identity hashing.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use laravel::axum::http::StatusCode;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::{Dialect, Pool, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vaelx_auth_core::{AuthStore as _, Id, Session, Timestamp};
use vaelx_laravel_auth::{VaelAuth, VaelUserModel};
use vaelx_laravel_dbapi::DbapiManager;

use crate::bots::suspend_bots_owned_by;
use crate::config::join_route_path;
use crate::ext_store::{
    decode_id_cell, exec, exec_upsert, fetch_all, fetch_one, i64_param, id_param, opt_text_param,
    text_param,
};
use crate::http_util::{
    created_json, fail, no_content, ok_json, parse_json_body, query_params,
    read_body_bytes_with_limit, require_admin, require_user, resolve_request_auth,
};
use crate::mail::{self, EmailMessage};
use crate::media::{
    MAX_ICON_UPLOAD_BYTES, decode_upload_payload, gravatar_url_for_email,
    normalize_icon_to_256_png, png_response,
};
use crate::portal::dialect_time_param;
use crate::state::VaelspireState;

/// Allowed account lifecycle statuses tracked on `vs_user_profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountLifecycleStatus {
    /// Active account allowed to sign in.
    #[default]
    Active,
    /// Temporarily or indefinitely locked (failed auth / manual lock).
    Locked,
    /// Permanently or administratively banned.
    Banned,
    /// Disabled by admin or inactivity sweep.
    Disabled,
    /// Soft-deleted and recoverable via admin restore.
    SoftDeleted,
    /// Hard-erased via GDPR Right to Be Forgotten (forensic hashes retained).
    Forgotten,
}

impl AccountLifecycleStatus {
    /// Canonical storage identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Locked => "locked",
            Self::Banned => "banned",
            Self::Disabled => "disabled",
            Self::SoftDeleted => "soft_deleted",
            Self::Forgotten => "forgotten",
        }
    }

    /// Parses a lifecycle status case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "locked" => Some(Self::Locked),
            "banned" => Some(Self::Banned),
            "disabled" => Some(Self::Disabled),
            "soft_deleted" | "soft-deleted" => Some(Self::SoftDeleted),
            "forgotten" | "erased" => Some(Self::Forgotten),
            _ => None,
        }
    }

    /// Maps into `auth_user.status` (`active` vs `disabled`).
    #[must_use]
    pub const fn to_auth_user_status(self) -> &'static str {
        match self {
            Self::Active => "active",
            _ => "disabled",
        }
    }
}

/// Supported user avatar sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvatarMode {
    /// No custom avatar.
    #[default]
    None,
    /// Uploaded image resized by Rust to `256×256` PNG.
    Uploaded,
    /// Gravatar URL derived from the primary email's SHA-256 digest.
    Gravatar,
}

impl AvatarMode {
    /// Canonical storage string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Uploaded => "uploaded",
            Self::Gravatar => "gravatar",
        }
    }

    /// Parses an avatar mode case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Some(Self::None),
            "uploaded" | "upload" => Some(Self::Uploaded),
            "gravatar" => Some(Self::Gravatar),
            _ => None,
        }
    }
}

/// Identity identifier types hashed after UPPERCASE normalization for GDPR forensics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForensicIdentityKind {
    /// Email address (trimmed & converted to UPPERCASE prior to SHA-256).
    Email,
    /// E.164 phone number (`+{country}{subscriber}`).
    Phone,
    /// User pseudonym / handle (trimmed & converted to UPPERCASE prior to SHA-256).
    Pseudonym,
}

impl ForensicIdentityKind {
    /// Canonical lowercase storage key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Pseudonym => "pseudonym",
        }
    }

    /// Parses a forensic identity kind.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "email" => Some(Self::Email),
            "phone" => Some(Self::Phone),
            "pseudonym" | "username" => Some(Self::Pseudonym),
            _ => None,
        }
    }
}

/// Per-tenant profile requirement, login alias, avatar, inactivity, and deletion policy.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantProfilePolicy {
    /// Require first and last name when updating profiles.
    pub require_name: bool,
    /// Require date of birth (`YYYY-MM-DD`).
    pub require_dob: bool,
    /// Require at least one E.164 phone number on account updates.
    pub require_phone: bool,
    /// Require at least one postal address on account updates.
    pub require_address: bool,
    /// Require ISO-3166-1 alpha-2 country code.
    pub require_country: bool,
    /// Require pseudonym / username.
    pub require_pseudonym: bool,
    /// Allow signing in with pseudonym at `/sign-in`.
    pub allow_pseudonym_login: bool,
    /// Allow Gravatar avatar selection for users.
    pub allow_gravatar: bool,
    /// Auto-disable active accounts after this many inactive days (`0` disables sweep).
    pub inactivity_disable_days: i64,
    /// Default admin delete mode (`"soft"` or `"hard"`).
    pub default_delete_mode: String,
    /// Last policy update timestamp (RFC 3339).
    pub updated_at: String,
}

impl Default for TenantProfilePolicy {
    fn default() -> Self {
        Self {
            require_name: false,
            require_dob: false,
            require_phone: false,
            require_address: false,
            require_country: false,
            require_pseudonym: false,
            allow_pseudonym_login: true,
            allow_gravatar: true,
            inactivity_disable_days: 0,
            default_delete_mode: "soft".to_owned(),
            updated_at: String::new(),
        }
    }
}

/// Optional social media / link entry on a user profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialLink {
    /// Platform name (e.g. `github`, `x`, `website`).
    pub platform: String,
    /// Handle or `https://` profile URL.
    pub value: String,
}

/// Multi-email entry associated with a user account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserEmailEntry {
    /// Email record ID (`UUIDv7`).
    pub id: String,
    /// Email address.
    pub email: String,
    /// Whether this address is currently synced as `auth_user.email`.
    pub is_primary: bool,
    /// Verification timestamp (`Some(...)` once confirmed).
    pub verified_at: Option<String>,
    /// Creation timestamp.
    pub created_at: String,
}

/// Normalized E.164 phone number record associated with a user account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPhoneEntry {
    /// Phone record ID (`UUIDv7`).
    pub id: String,
    /// Canonical ITU-T E.164 phone number (`+<country><subscriber>`).
    pub phone_e164: String,
    /// Short label (`mobile`, `work`, `home`, etc.).
    pub label: String,
    /// Whether this is the default phone number.
    pub is_primary: bool,
    /// Verification timestamp, if any.
    pub verified_at: Option<String>,
    /// Creation timestamp.
    pub created_at: String,
}

/// Postal address entry with configurable tags (`billing`, `shipping`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAddressEntry {
    /// Address record ID (`UUIDv7`).
    pub id: String,
    /// Friendly label (`Home`, `HQ`, etc.).
    pub label: String,
    /// Categorization tags (`["billing", "shipping"]`).
    pub tags: Vec<String>,
    /// Recipient full name.
    pub recipient_name: String,
    /// Street address line 1.
    pub line1: String,
    /// Apartment / suite line 2.
    pub line2: String,
    /// City / locality.
    pub city: String,
    /// State / province / region.
    pub region: String,
    /// Postal / ZIP code.
    pub postal_code: String,
    /// ISO-3166-1 alpha-2 uppercase country code.
    pub country: String,
    /// Default address flag.
    pub is_default: bool,
    /// Creation timestamp.
    pub created_at: String,
}

/// Public/self representation of `vs_user_profile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfileView {
    /// Account ID.
    pub user_id: String,
    /// Tenant ID.
    pub tenant_id: String,
    /// First name.
    pub first_name: String,
    /// Optional middle name.
    pub middle_name: String,
    /// Last name.
    pub last_name: String,
    /// Computed display name.
    pub display_name: String,
    /// Optional pseudonym / handle.
    pub pseudonym: Option<String>,
    /// Optional `YYYY-MM-DD` date of birth.
    pub date_of_birth: Option<String>,
    /// Optional ISO-2 country code.
    pub country: Option<String>,
    /// Active avatar source mode (`none`, `uploaded`, `gravatar`).
    pub avatar_mode: AvatarMode,
    /// Effective avatar URL (`<api_prefix>/users/{id}/avatar` or Gravatar URL).
    pub avatar_url: Option<String>,
    /// Computed Gravatar URL (when allowed by policy).
    pub gravatar_url: Option<String>,
    /// Whether an uploaded 256×256 PNG exists for this user.
    pub has_uploaded_avatar: bool,
    /// Optional social media handles/URLs.
    pub social_links: Vec<SocialLink>,
    /// Account lifecycle state.
    pub lifecycle_status: String,
    /// Administrative status reason, if any.
    pub status_reason: String,
    /// Optional lock expiration timestamp.
    pub locked_until: Option<String>,
    /// Deletion timestamp (`soft_deleted` or `forgotten`).
    pub deleted_at: Option<String>,
    /// Deletion mode (`soft` or `hard`).
    pub deletion_mode: Option<String>,
    /// Last recorded login or portal activity timestamp.
    pub last_activity_at: Option<String>,
    /// Last profile update timestamp.
    pub updated_at: String,
}

/// Forensic hash search hit returned by `POST /admin/forensics/lookup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicMatch {
    /// Forensic record ID.
    pub id: String,
    /// Erased/deleted user ID (`UUIDv7`).
    pub user_id: String,
    /// Identity category (`email`, `phone`, `pseudonym`).
    pub identity_kind: String,
    /// SHA-256 hex digest of the UPPERCASE canonical value.
    pub identity_hash: String,
    /// Associated deletion mode (`soft` or `hard`).
    pub deletion_mode: String,
    /// Recorded reason (`gdpr_erasure`, `admin_soft_delete`, etc.).
    pub reason: String,
    /// Recording timestamp.
    pub recorded_at: String,
}

/// Validates and normalizes an international phone number into strict E.164 (`+{digits}`).
///
/// Enforces a leading `+` country calling code (first digit `1..=9`) followed by 7–15 total digits
/// while stripping spaces, hyphens, dots, and parentheses.
///
/// # Errors
/// Returns a validation error message when `+` country prefix, digits, or E.164 length fail.
pub fn normalize_e164_phone(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix('+') else {
        return Err(
            "phone number must include leading country code starting with '+' (e.g. +1...)",
        );
    };
    let mut digits = String::with_capacity(16);
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if !matches!(ch, ' ' | '-' | '(' | ')' | '.') {
            return Err("phone number contains invalid characters");
        }
    }
    if !(7..=15).contains(&digits.len()) {
        return Err("E.164 phone number must contain 7 to 15 digits after '+'");
    }
    if digits.starts_with('0') {
        return Err("country calling code after '+' cannot start with 0");
    }
    Ok(format!("+{digits}"))
}

/// Validates a pseudonym (username handle without `@`), returning `(display, lowercase)`.
///
/// # Errors
/// Returns a static message if the pseudonym violates length or character rules.
pub fn validate_pseudonym(raw: &str) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim();
    if !(3..=64).contains(&trimmed.len()) {
        return Err("pseudonym must be 3 to 64 characters");
    }
    if trimmed.contains('@') {
        return Err("pseudonym must not contain '@'");
    }
    let bytes = trimmed.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err("pseudonym must start and end with an ASCII letter or digit");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("pseudonym may only contain letters, digits, '.', '_', or '-'");
    }
    Ok((trimmed.to_owned(), trimmed.to_ascii_lowercase()))
}

/// Validates a `YYYY-MM-DD` date of birth within `1900..=2100`.
///
/// # Errors
/// Returns a validation error when format or calendar day is invalid.
pub fn validate_dob(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Err("date of birth must be YYYY-MM-DD");
    }
    let year: u16 = parts[0].parse().map_err(|_| "invalid birth year")?;
    let month: u8 = parts[1].parse().map_err(|_| "invalid birth month")?;
    let day: u8 = parts[2].parse().map_err(|_| "invalid birth day")?;
    if !(1900..=2100).contains(&year) || !(1..=12).contains(&month) {
        return Err("date of birth out of supported range");
    }
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=max_day).contains(&day) {
        return Err("invalid calendar day for month");
    }
    Ok(trimmed.to_owned())
}

/// Validates a 2-letter uppercase ISO-3166-1 alpha-2 country code.
///
/// # Errors
/// Returns a validation error when not exactly two ASCII letters.
pub fn validate_country_iso2(raw: &str) -> Result<String, &'static str> {
    let up = raw.trim().to_ascii_uppercase();
    if up.len() != 2 || !up.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("country must be a 2-letter ISO code (e.g. US, GB, DE)");
    }
    Ok(up)
}

/// Validates and deduplicates address tags (e.g. `billing`, `shipping`).
///
/// # Errors
/// Returns a validation error when more than 5 tags or malformed tags are supplied.
pub fn validate_address_tags(tags: &[String]) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in tags {
        let clean = raw.trim().to_ascii_lowercase();
        if clean.is_empty() {
            continue;
        }
        if clean.len() > 24
            || !clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("address tags may only contain letters, digits, '-' or '_' (max 24 chars)");
        }
        if seen.insert(clean.clone()) {
            out.push(clean);
        }
    }
    if out.len() > 5 {
        return Err("at most 5 tags may be assigned per address");
    }
    Ok(out)
}

/// Validates optional social links/handles (max 12, blocking dangerous URI schemes).
///
/// # Errors
/// Returns a static error when a platform or handle/URL fails sanity checks.
pub fn validate_social_links(links: &[SocialLink]) -> Result<Vec<SocialLink>, &'static str> {
    if links.len() > 12 {
        return Err("at most 12 social links allowed");
    }
    let mut out = Vec::with_capacity(links.len());
    for item in links {
        let platform = item.platform.trim();
        let value = item.value.trim();
        if platform.is_empty() && value.is_empty() {
            continue;
        }
        if platform.is_empty() || platform.len() > 40 {
            return Err("social platform name must be 1 to 40 characters");
        }
        if value.is_empty() || value.len() > 256 {
            return Err("social handle or URL must be 1 to 256 characters");
        }
        let lower = value.to_ascii_lowercase();
        if lower.starts_with("javascript:")
            || lower.starts_with("data:")
            || lower.starts_with("vbscript:")
        {
            return Err("unsafe social link scheme");
        }
        out.push(SocialLink {
            platform: platform.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(out)
}

/// Canonicalizes `raw` to ALL UPPERCASE (`phone` also normalized to E.164 first) and computes
/// lowercase 64-character hex `SHA-256` for privacy-preserving post-erasure forensic lookups.
///
/// # Errors
/// Returns a validation error if `raw` is invalid for the given `kind`.
pub fn forensic_identity_hash(
    kind: ForensicIdentityKind,
    raw: &str,
) -> Result<String, &'static str> {
    let canonical_upper = match kind {
        ForensicIdentityKind::Email => {
            let trimmed = raw.trim();
            if !trimmed.contains('@') || trimmed.len() > 320 {
                return Err("valid email required for email forensic hash");
            }
            trimmed.to_uppercase()
        }
        ForensicIdentityKind::Phone => normalize_e164_phone(raw)?.to_uppercase(),
        ForensicIdentityKind::Pseudonym => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 64 {
                return Err("non-empty pseudonym required for forensic hash");
            }
            trimmed.to_uppercase()
        }
    };
    Ok(hex::encode(Sha256::digest(canonical_upper.as_bytes())))
}

fn validate_email_syntax(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err("invalid email address");
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || trimmed.contains(char::is_whitespace)
        || trimmed.len() > 320
    {
        return Err("invalid email address");
    }
    Ok(trimmed.to_owned())
}

fn now_ts_str(now: Timestamp) -> String {
    now.to_string()
}

fn parse_any_timestamp(raw: &str) -> Option<OffsetDateTime> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = OffsetDateTime::parse(trimmed, &Rfc3339) {
        return Some(dt);
    }
    if let Ok(micros) = trimmed.parse::<i128>() {
        return OffsetDateTime::from_unix_timestamp_nanos(micros * 1_000).ok();
    }
    None
}

fn bool_cell(row: &Row, col: &str) -> bool {
    row.read::<i64>(col).is_ok_and(|v| v != 0)
}

fn read_opt_text(row: &Row, col: &str) -> Option<String> {
    row.read::<Option<String>>(col)
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
}

/// Loads [`TenantProfilePolicy`] for `tenant_id`, returning defaults when unconfigured.
pub async fn load_profile_policy(pool: &dyn Pool, tenant_id: Id) -> TenantProfilePolicy {
    let Ok(tid_p) = id_param(tenant_id) else {
        return TenantProfilePolicy::default();
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT require_name, require_dob, require_phone, require_address, require_country, \
                require_pseudonym, allow_pseudonym_login, allow_gravatar, inactivity_disable_days, \
                default_delete_mode, updated_at \
         FROM vs_tenant_profile_policy WHERE tenant_id = ?",
        &[tid_p],
    )
    .await
    else {
        return TenantProfilePolicy::default();
    };
    TenantProfilePolicy {
        require_name: bool_cell(&row, "require_name"),
        require_dob: bool_cell(&row, "require_dob"),
        require_phone: bool_cell(&row, "require_phone"),
        require_address: bool_cell(&row, "require_address"),
        require_country: bool_cell(&row, "require_country"),
        require_pseudonym: bool_cell(&row, "require_pseudonym"),
        allow_pseudonym_login: row.read::<i64>("allow_pseudonym_login") != Ok(0),
        allow_gravatar: row.read::<i64>("allow_gravatar") != Ok(0),
        inactivity_disable_days: row
            .read::<i64>("inactivity_disable_days")
            .unwrap_or(0)
            .max(0),
        default_delete_mode: row
            .read::<String>("default_delete_mode")
            .ok()
            .filter(|s| s == "soft" || s == "hard")
            .unwrap_or_else(|| "soft".to_owned()),
        updated_at: row.read::<String>("updated_at").unwrap_or_default(),
    }
}

/// Upserts [`TenantProfilePolicy`] for `tenant_id`.
///
/// # Errors
/// Returns an error string on validation or database failure.
pub async fn save_profile_policy(
    pool: &dyn Pool,
    tenant_id: Id,
    policy: &TenantProfilePolicy,
) -> Result<TenantProfilePolicy, String> {
    let mode = policy.default_delete_mode.trim().to_ascii_lowercase();
    if mode != "soft" && mode != "hard" {
        return Err("default_delete_mode must be 'soft' or 'hard'".to_owned());
    }
    let days = policy.inactivity_disable_days.clamp(0, 36_500);
    let now_str = now_ts_str(Timestamp::now_utc());
    let params = [
        id_param(tenant_id).map_err(|_| "invalid tenant id".to_owned())?,
        i64_param(i64::from(policy.require_name)).map_err(|_| "param error".to_owned())?,
        i64_param(i64::from(policy.require_dob)).map_err(|_| "param error".to_owned())?,
        i64_param(i64::from(policy.require_phone)).map_err(|_| "param error".to_owned())?,
        i64_param(i64::from(policy.require_address)).map_err(|_| "param error".to_owned())?,
        i64_param(i64::from(policy.require_country)).map_err(|_| "param error".to_owned())?,
        i64_param(i64::from(policy.require_pseudonym)).map_err(|_| "param error".to_owned())?,
        i64_param(i64::from(policy.allow_pseudonym_login)).map_err(|_| "param error".to_owned())?,
        i64_param(i64::from(policy.allow_gravatar)).map_err(|_| "param error".to_owned())?,
        i64_param(days).map_err(|_| "param error".to_owned())?,
        text_param(&mode).map_err(|_| "param error".to_owned())?,
        text_param(&now_str).map_err(|_| "param error".to_owned())?,
    ];
    exec_upsert(
        pool,
        "vs_tenant_profile_policy",
        &[
            "tenant_id",
            "require_name",
            "require_dob",
            "require_phone",
            "require_address",
            "require_country",
            "require_pseudonym",
            "allow_pseudonym_login",
            "allow_gravatar",
            "inactivity_disable_days",
            "default_delete_mode",
            "updated_at",
        ],
        &["tenant_id"],
        &[
            "require_name",
            "require_dob",
            "require_phone",
            "require_address",
            "require_country",
            "require_pseudonym",
            "allow_pseudonym_login",
            "allow_gravatar",
            "inactivity_disable_days",
            "default_delete_mode",
            "updated_at",
        ],
        &params,
    )
    .await
    .map_err(|e| format!("failed to persist profile policy: {e}"))?;
    let mut saved = policy.clone();
    saved.inactivity_disable_days = days;
    saved.default_delete_mode = mode;
    saved.updated_at = now_str;
    Ok(saved)
}

#[derive(Debug, Clone)]
pub(crate) struct UserProfileRow {
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub pseudonym: Option<String>,
    pub date_of_birth: Option<String>,
    pub country: Option<String>,
    pub avatar_mode: AvatarMode,
    pub avatar_png_b64: Option<String>,
    pub avatar_sha256: Option<String>,
    pub social_links: Vec<SocialLink>,
    pub lifecycle_status: String,
    pub status_reason: String,
    pub locked_until: Option<String>,
    pub deleted_at: Option<String>,
    pub deletion_mode: Option<String>,
    pub last_activity_at: Option<String>,
    pub updated_at: String,
}

impl Default for UserProfileRow {
    fn default() -> Self {
        Self {
            first_name: String::new(),
            middle_name: String::new(),
            last_name: String::new(),
            pseudonym: None,
            date_of_birth: None,
            country: None,
            avatar_mode: AvatarMode::None,
            avatar_png_b64: None,
            avatar_sha256: None,
            social_links: Vec::new(),
            lifecycle_status: AccountLifecycleStatus::Active.as_str().to_owned(),
            status_reason: String::new(),
            locked_until: None,
            deleted_at: None,
            deletion_mode: None,
            last_activity_at: None,
            updated_at: String::new(),
        }
    }
}

pub(crate) async fn load_user_profile_row(pool: &dyn Pool, user_id: Id) -> Option<UserProfileRow> {
    let uid_p = id_param(user_id).ok()?;
    let row = fetch_one(
        pool,
        "SELECT first_name, middle_name, last_name, pseudonym, date_of_birth, country, \
                avatar_mode, avatar_png_b64, avatar_sha256, social_links_json, \
                lifecycle_status, status_reason, locked_until, deleted_at, deletion_mode, \
                last_activity_at, updated_at \
         FROM vs_user_profile WHERE user_id = ?",
        &[uid_p],
    )
    .await
    .ok()?;

    let social_json = row
        .read::<String>("social_links_json")
        .unwrap_or_else(|_| "[]".to_owned());
    let social_links: Vec<SocialLink> = serde_json::from_str(&social_json).unwrap_or_default();
    let avatar_mode = AvatarMode::parse(
        &row.read::<String>("avatar_mode")
            .unwrap_or_else(|_| "none".to_owned()),
    )
    .unwrap_or(AvatarMode::None);

    Some(UserProfileRow {
        first_name: row.read::<String>("first_name").unwrap_or_default(),
        middle_name: row.read::<String>("middle_name").unwrap_or_default(),
        last_name: row.read::<String>("last_name").unwrap_or_default(),
        pseudonym: read_opt_text(&row, "pseudonym"),
        date_of_birth: read_opt_text(&row, "date_of_birth"),
        country: read_opt_text(&row, "country"),
        avatar_mode,
        avatar_png_b64: read_opt_text(&row, "avatar_png_b64"),
        avatar_sha256: read_opt_text(&row, "avatar_sha256"),
        social_links,
        lifecycle_status: row
            .read::<String>("lifecycle_status")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "active".to_owned()),
        status_reason: row.read::<String>("status_reason").unwrap_or_default(),
        locked_until: read_opt_text(&row, "locked_until"),
        deleted_at: read_opt_text(&row, "deleted_at"),
        deletion_mode: read_opt_text(&row, "deletion_mode"),
        last_activity_at: read_opt_text(&row, "last_activity_at"),
        updated_at: row.read::<String>("updated_at").unwrap_or_default(),
    })
}

async fn ensure_profile_row_exists(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    now_str: &str,
) -> Result<(), String> {
    let params = [
        id_param(user_id).map_err(|_| "param error".to_owned())?,
        id_param(tenant_id).map_err(|_| "param error".to_owned())?,
        text_param("active").map_err(|_| "param error".to_owned())?,
        text_param(now_str).map_err(|_| "param error".to_owned())?,
    ];
    let sql = match pool.dialect() {
        Some(Dialect::Mssql) => {
            "IF NOT EXISTS (SELECT 1 FROM dbo.vs_user_profile WHERE user_id = @p1) \
             INSERT INTO dbo.vs_user_profile (user_id, tenant_id, lifecycle_status, updated_at) VALUES (@p1, @p2, @p3, @p4)"
        }
        Some(Dialect::Postgres) => {
            "INSERT INTO vs_user_profile (user_id, tenant_id, lifecycle_status, updated_at) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (user_id) DO NOTHING"
        }
        Some(Dialect::MySql | Dialect::MariaDb) => {
            "INSERT IGNORE INTO vs_user_profile (user_id, tenant_id, lifecycle_status, updated_at) \
             VALUES (?, ?, ?, ?)"
        }
        _ => {
            "INSERT OR IGNORE INTO vs_user_profile (user_id, tenant_id, lifecycle_status, updated_at) \
             VALUES (?, ?, ?, ?)"
        }
    };
    exec(pool, sql, &params)
        .await
        .map_err(|e| format!("failed to ensure user profile row: {e}"))?;
    Ok(())
}

/// Ensures `user.email` is mirrored as the primary entry inside `vs_user_email`.
pub async fn ensure_primary_email_synced(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    primary_email: &str,
    verified_at: Option<&str>,
) {
    let clean = primary_email.trim();
    if clean.is_empty() || clean.ends_with(".erased.invalid") {
        return;
    }
    let norm = clean.to_ascii_lowercase();
    let now_str = now_ts_str(Timestamp::now_utc());
    let Ok(tid_p) = id_param(tenant_id) else {
        return;
    };
    let Ok(uid_p) = id_param(user_id) else {
        return;
    };
    let Ok(norm_p) = text_param(&norm) else {
        return;
    };
    let existing = fetch_one(
        pool,
        "SELECT id, user_id, verified_at FROM vs_user_email WHERE tenant_id = ? AND email_normalized = ?",
        &[tid_p.clone(), norm_p.clone()],
    )
    .await
    .ok();

    let Ok(email_p) = text_param(clean) else {
        return;
    };
    let Ok(now_p) = text_param(&now_str) else {
        return;
    };
    if let Some(row) = existing {
        let Ok(record_id) = decode_id_cell(&row, "id") else {
            return;
        };
        let Ok(owner_uid) = decode_id_cell(&row, "user_id") else {
            return;
        };
        if owner_uid != user_id {
            return;
        }
        let _ = exec(
            pool,
            "UPDATE vs_user_email SET is_primary = 0, updated_at = ? WHERE tenant_id = ? AND user_id = ?",
            &[now_p.clone(), tid_p.clone(), uid_p.clone()],
        )
        .await;
        let v_at = read_opt_text(&row, "verified_at")
            .or_else(|| verified_at.filter(|s| !s.is_empty()).map(ToOwned::to_owned));
        let Ok(rid_p) = id_param(record_id) else {
            return;
        };
        let Ok(v_p) = opt_text_param(v_at.as_deref()) else {
            return;
        };
        let _ = exec(
            pool,
            "UPDATE vs_user_email SET email = ?, is_primary = 1, verified_at = ?, updated_at = ? WHERE id = ?",
            &[email_p, v_p, now_p, rid_p],
        )
        .await;
    } else {
        let _ = exec(
            pool,
            "UPDATE vs_user_email SET is_primary = 0, updated_at = ? WHERE tenant_id = ? AND user_id = ?",
            &[now_p.clone(), tid_p.clone(), uid_p.clone()],
        )
        .await;
        let Ok(new_id_p) = id_param(Id::now_v7()) else {
            return;
        };
        let Ok(v_p) = opt_text_param(verified_at.filter(|s| !s.is_empty())) else {
            return;
        };
        let Ok(one_p) = i64_param(1) else {
            return;
        };
        let _ = exec(
            pool,
            "INSERT INTO vs_user_email \
             (id, user_id, tenant_id, email, email_normalized, is_primary, verified_at, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                new_id_p,
                uid_p,
                tid_p,
                email_p,
                norm_p,
                one_p,
                v_p,
                now_p.clone(),
                now_p,
            ],
        )
        .await;
    }
}

/// Lists all emails stored in `vs_user_email` for `user_id`.
pub async fn load_user_emails(pool: &dyn Pool, tenant_id: Id, user_id: Id) -> Vec<UserEmailEntry> {
    let (Ok(tid_p), Ok(uid_p)) = (id_param(tenant_id), id_param(user_id)) else {
        return Vec::new();
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT id, email, is_primary, verified_at, created_at \
         FROM vs_user_email WHERE tenant_id = ? AND user_id = ? \
         ORDER BY is_primary DESC, created_at ASC",
        &[tid_p, uid_p],
    )
    .await
    else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?;
            Some(UserEmailEntry {
                id: id.to_string(),
                email: r.read::<String>("email").unwrap_or_default(),
                is_primary: bool_cell(r, "is_primary"),
                verified_at: read_opt_text(r, "verified_at"),
                created_at: r.read::<String>("created_at").unwrap_or_default(),
            })
        })
        .collect()
}

/// Lists all E.164 phone numbers for `user_id`.
pub async fn load_user_phones(pool: &dyn Pool, tenant_id: Id, user_id: Id) -> Vec<UserPhoneEntry> {
    let (Ok(tid_p), Ok(uid_p)) = (id_param(tenant_id), id_param(user_id)) else {
        return Vec::new();
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT id, phone_e164, label, is_primary, verified_at, created_at \
         FROM vs_user_phone WHERE tenant_id = ? AND user_id = ? \
         ORDER BY is_primary DESC, created_at ASC",
        &[tid_p, uid_p],
    )
    .await
    else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?;
            Some(UserPhoneEntry {
                id: id.to_string(),
                phone_e164: r.read::<String>("phone_e164").unwrap_or_default(),
                label: r
                    .read::<String>("label")
                    .unwrap_or_else(|_| "mobile".to_owned()),
                is_primary: bool_cell(r, "is_primary"),
                verified_at: read_opt_text(r, "verified_at"),
                created_at: r.read::<String>("created_at").unwrap_or_default(),
            })
        })
        .collect()
}

/// Lists all tagged addresses for `user_id`.
pub async fn load_user_addresses(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
) -> Vec<UserAddressEntry> {
    let (Ok(tid_p), Ok(uid_p)) = (id_param(tenant_id), id_param(user_id)) else {
        return Vec::new();
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT id, label, tags_json, recipient_name, line1, line2, city, region, postal_code, country, is_default, created_at \
         FROM vs_user_address WHERE tenant_id = ? AND user_id = ? \
         ORDER BY is_default DESC, created_at ASC",
        &[tid_p, uid_p],
    )
    .await
    else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?;
            let tags_json = r
                .read::<String>("tags_json")
                .unwrap_or_else(|_| "[]".to_owned());
            let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
            Some(UserAddressEntry {
                id: id.to_string(),
                label: r.read::<String>("label").unwrap_or_default(),
                tags,
                recipient_name: r.read::<String>("recipient_name").unwrap_or_default(),
                line1: r.read::<String>("line1").unwrap_or_default(),
                line2: r.read::<String>("line2").unwrap_or_default(),
                city: r.read::<String>("city").unwrap_or_default(),
                region: r.read::<String>("region").unwrap_or_default(),
                postal_code: r.read::<String>("postal_code").unwrap_or_default(),
                country: r.read::<String>("country").unwrap_or_default(),
                is_default: bool_cell(r, "is_default"),
                created_at: r.read::<String>("created_at").unwrap_or_default(),
            })
        })
        .collect()
}

/// Computes the effective user avatar URL based on avatar mode, SHA-256 digest, and tenant policy.
#[must_use]
pub(crate) fn compute_avatar_url(
    api_prefix: &str,
    user_id: Id,
    email: &str,
    avatar_mode: AvatarMode,
    avatar_sha256: Option<&str>,
    allow_gravatar: bool,
) -> Option<String> {
    match avatar_mode {
        AvatarMode::Uploaded if avatar_sha256.is_some() => {
            let path = join_route_path(api_prefix, &format!("/users/{user_id}/avatar"));
            let v = avatar_sha256.unwrap_or_default();
            let short = &v[..v.len().min(12)];
            Some(format!("{path}?v={short}"))
        }
        AvatarMode::Gravatar if allow_gravatar => Some(gravatar_url_for_email(email, 256)),
        _ => None,
    }
}

/// Builds a map `app_id -> sha256_hex` of uploaded `256×256` app icons for `tenant_id`.
pub(crate) async fn list_app_icon_hashes(
    pool: &dyn Pool,
    tenant_id: Id,
) -> BTreeMap<String, String> {
    let Ok(tid_p) = id_param(tenant_id) else {
        return BTreeMap::new();
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT app_id, icon_sha256 FROM vs_app_icon WHERE tenant_id = ?",
        &[tid_p],
    )
    .await
    else {
        return BTreeMap::new();
    };
    rows.iter()
        .filter_map(|r| {
            Some((
                r.read::<String>("app_id").ok()?,
                r.read::<String>("icon_sha256").ok()?,
            ))
        })
        .collect()
}

/// Builds a relative cache-busted app icon URL for `app_id`.
#[must_use]
pub(crate) fn build_app_icon_url(api_prefix: &str, app_id: &str, sha256: &str) -> String {
    let path = join_route_path(api_prefix, &format!("/apps/{app_id}/icon"));
    let short = &sha256[..sha256.len().min(12)];
    format!("{path}?v={short}")
}

/// Builds the combined profile, emails, phones, addresses, and policy payload for `user_id`.
pub(crate) async fn build_account_profile_value(
    state: &VaelspireState,
    pool: &dyn Pool,
    model: &VaelUserModel,
) -> Value {
    let policy = load_profile_policy(pool, model.tenant_id).await;
    ensure_primary_email_synced(
        pool,
        model.tenant_id,
        model.id,
        &model.email,
        model.email_verified_at.as_deref(),
    )
    .await;
    let row = load_user_profile_row(pool, model.id)
        .await
        .unwrap_or_default();
    let emails = load_user_emails(pool, model.tenant_id, model.id).await;
    let phones = load_user_phones(pool, model.tenant_id, model.id).await;
    let addresses = load_user_addresses(pool, model.tenant_id, model.id).await;

    let api_prefix = &state.config.routes.api_prefix;
    let gravatar_url = policy
        .allow_gravatar
        .then(|| gravatar_url_for_email(&model.email, 256));
    let avatar_url = compute_avatar_url(
        api_prefix,
        model.id,
        &model.email,
        row.avatar_mode,
        row.avatar_sha256.as_deref(),
        policy.allow_gravatar,
    );
    let computed_display = format_full_name(&row.first_name, &row.middle_name, &row.last_name)
        .or_else(|| model.display_name.clone())
        .or_else(|| row.pseudonym.clone())
        .unwrap_or_else(|| model.email.clone());

    let profile = UserProfileView {
        user_id: model.id.to_string(),
        tenant_id: model.tenant_id.to_string(),
        first_name: row.first_name,
        middle_name: row.middle_name,
        last_name: row.last_name,
        display_name: computed_display,
        pseudonym: row.pseudonym,
        date_of_birth: row.date_of_birth,
        country: row.country,
        avatar_mode: row.avatar_mode,
        avatar_url,
        gravatar_url,
        has_uploaded_avatar: row.avatar_png_b64.is_some(),
        social_links: row.social_links,
        lifecycle_status: effective_lifecycle_status(
            &model.status,
            &row.lifecycle_status,
            model.deleted_at.as_deref(),
        ),
        status_reason: row.status_reason,
        locked_until: row.locked_until,
        deleted_at: row.deleted_at,
        deletion_mode: row.deletion_mode,
        last_activity_at: row.last_activity_at.or_else(|| model.last_login_at.clone()),
        updated_at: row.updated_at,
    };

    json!({
        "policy": policy,
        "profile": profile,
        "primary_email": model.email,
        "emails": emails,
        "phones": phones,
        "addresses": addresses,
    })
}

pub(crate) fn effective_lifecycle_status(
    auth_status: &str,
    profile_lifecycle: &str,
    deleted_at: Option<&str>,
) -> String {
    if !profile_lifecycle.trim().is_empty() && profile_lifecycle != "active" {
        return profile_lifecycle.to_owned();
    }
    if deleted_at.is_some_and(|s| !s.is_empty()) {
        return AccountLifecycleStatus::Forgotten.as_str().to_owned();
    }
    if auth_status.eq_ignore_ascii_case("disabled") {
        return AccountLifecycleStatus::Disabled.as_str().to_owned();
    }
    AccountLifecycleStatus::Active.as_str().to_owned()
}

fn format_full_name(first: &str, middle: &str, last: &str) -> Option<String> {
    let parts: Vec<&str> = [first.trim(), middle.trim(), last.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// Checks whether a user is allowed to sign in according to `auth_user` + `vs_user_profile` lifecycle.
///
/// Automatically clears expired timed locks (`locked_until <= now`).
///
/// # Errors
/// Returns `(423 Locked, reason)` for locked accounts or `(403 Forbidden, reason)` for banned,
/// disabled, soft-deleted, or forgotten accounts.
pub async fn check_login_allowed(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    now: Timestamp,
) -> Result<(), (StatusCode, &'static str)> {
    let Ok(Some(user)) = VaelUserModel::find_by_id(pool, user_id).await else {
        return Ok(());
    };
    if user.tenant_id != tenant_id {
        return Err((StatusCode::FORBIDDEN, "account belongs to another tenant"));
    }
    if user.deleted_at.is_some() {
        return Err((StatusCode::FORBIDDEN, "account has been erased"));
    }

    if let Some(prof) = load_user_profile_row(pool, user_id).await {
        match AccountLifecycleStatus::parse(&prof.lifecycle_status) {
            Some(AccountLifecycleStatus::Active) | None => {}
            Some(AccountLifecycleStatus::Locked) => {
                if let Some(ref until_raw) = prof.locked_until
                    && let Some(until_dt) = parse_any_timestamp(until_raw)
                    && now >= until_dt
                {
                    let _ = reactivate_user_records(pool, tenant_id, user_id, now).await;
                    return Ok(());
                }
                return Err((StatusCode::LOCKED, "account is locked"));
            }
            Some(AccountLifecycleStatus::Banned) => {
                return Err((StatusCode::FORBIDDEN, "account is banned"));
            }
            Some(AccountLifecycleStatus::Disabled) => {
                return Err((StatusCode::FORBIDDEN, "account is disabled"));
            }
            Some(AccountLifecycleStatus::SoftDeleted) => {
                return Err((StatusCode::FORBIDDEN, "account has been deleted"));
            }
            Some(AccountLifecycleStatus::Forgotten) => {
                return Err((StatusCode::FORBIDDEN, "account has been erased"));
            }
        }
    }

    if !user.status.eq_ignore_ascii_case("active") {
        return Err((StatusCode::FORBIDDEN, "account is disabled"));
    }
    Ok(())
}

/// Updates `vs_user_profile.last_activity_at` (throttled to at most once every 15 minutes unless unset).
pub async fn touch_user_activity(pool: &dyn Pool, tenant_id: Id, user_id: Id, now: Timestamp) {
    let now_dt = now;
    if let Some(prof) = load_user_profile_row(pool, user_id).await
        && let Some(ref last) = prof.last_activity_at
        && let Some(last_dt) = parse_any_timestamp(last)
        && (now_dt - last_dt).whole_seconds() < 900
    {
        return;
    }
    let now_str = now_ts_str(now);
    if ensure_profile_row_exists(pool, tenant_id, user_id, &now_str)
        .await
        .is_err()
    {
        return;
    }
    if let (Ok(now_p), Ok(uid_p)) = (text_param(&now_str), id_param(user_id)) {
        let _ = exec(
            pool,
            "UPDATE vs_user_profile SET last_activity_at = ?, updated_at = ? WHERE user_id = ?",
            &[now_p.clone(), now_p, uid_p],
        )
        .await;
    }
}

/// Resolves an email (primary or verified secondary) or pseudonym into `(user_id, primary_email)`
/// within `tenant_id`.
///
/// # Errors
/// Returns `(403 Forbidden, ...)` if pseudonym login is requested when disabled by tenant policy.
pub async fn resolve_login_identifier(
    pool: &dyn Pool,
    tenant_id: Id,
    identifier: &str,
) -> Result<Option<(Id, String)>, (StatusCode, &'static str)> {
    let trimmed = identifier.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    if trimmed.contains('@') {
        if let Ok(Some(user)) = VaelUserModel::find_by_email(pool, tenant_id, trimmed).await {
            return Ok(Some((user.id, user.email)));
        }
        let norm = trimmed.to_ascii_lowercase();
        let (Ok(tid_p), Ok(email_p)) = (id_param(tenant_id), text_param(&norm)) else {
            return Ok(None);
        };
        let row = fetch_one(
            pool,
            "SELECT user_id, verified_at FROM vs_user_email WHERE tenant_id = ? AND email_normalized = ?",
            &[tid_p, email_p],
        )
        .await
        .ok();
        if let Some(r) = row
            && read_opt_text(&r, "verified_at").is_some()
            && let Ok(uid) = decode_id_cell(&r, "user_id")
            && let Ok(Some(user)) = VaelUserModel::find_by_id(pool, uid).await
        {
            return Ok(Some((user.id, user.email)));
        }
        return Ok(None);
    }

    let policy = load_profile_policy(pool, tenant_id).await;
    if !policy.allow_pseudonym_login {
        return Err((
            StatusCode::FORBIDDEN,
            "pseudonym login is disabled by organization policy",
        ));
    }
    let pseudo_norm = trimmed.to_ascii_lowercase();
    let (Ok(tid_p), Ok(p_param)) = (id_param(tenant_id), text_param(&pseudo_norm)) else {
        return Ok(None);
    };
    let row = fetch_one(
        pool,
        "SELECT user_id FROM vs_user_profile WHERE tenant_id = ? AND pseudonym_normalized = ?",
        &[tid_p, p_param],
    )
    .await
    .ok();
    if let Some(r) = row
        && let Ok(uid) = decode_id_cell(&r, "user_id")
        && let Ok(Some(user)) = VaelUserModel::find_by_id(pool, uid).await
    {
        return Ok(Some((user.id, user.email)));
    }
    Ok(None)
}

/// Applies optional/required pseudonym and profile initialization right after `/sign-up`.
///
/// # Errors
/// Returns an error string when pseudonym fails validation or conflicts in the tenant.
pub async fn apply_signup_profile_fields(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    email: &str,
    pseudonym: Option<&str>,
    now: Timestamp,
) -> Result<(), String> {
    let now_str = now_ts_str(now);
    ensure_profile_row_exists(pool, tenant_id, user_id, &now_str).await?;
    ensure_primary_email_synced(pool, tenant_id, user_id, email, None).await;
    touch_user_activity(pool, tenant_id, user_id, now).await;

    if let Some(raw_pseudo) = pseudonym.map(str::trim).filter(|s| !s.is_empty()) {
        let (display, norm) = validate_pseudonym(raw_pseudo).map_err(ToOwned::to_owned)?;
        ensure_pseudonym_available(pool, tenant_id, user_id, &norm).await?;
        let (Ok(dp), Ok(np), Ok(now_p), Ok(uid_p)) = (
            text_param(&display),
            text_param(&norm),
            text_param(&now_str),
            id_param(user_id),
        ) else {
            return Err("parameter error".to_owned());
        };
        exec(
            pool,
            "UPDATE vs_user_profile SET pseudonym = ?, pseudonym_normalized = ?, updated_at = ? WHERE user_id = ?",
            &[dp.clone(), np, now_p, uid_p],
        )
        .await
        .map_err(|e| format!("failed to store signup pseudonym: {e}"))?;
        if let (Ok(u_p), Ok(t_p), Ok(uid_p2)) = (
            text_param(&display),
            dialect_time_param(pool, now),
            id_param(user_id),
        ) {
            let _ = exec(
                pool,
                "UPDATE auth_user SET username = ?, updated_at = ?, row_version = row_version + 1 WHERE id = ?",
                &[u_p, t_p, uid_p2],
            )
            .await;
        }
    }
    Ok(())
}

async fn ensure_pseudonym_available(
    pool: &dyn Pool,
    tenant_id: Id,
    self_user_id: Id,
    pseudo_norm: &str,
) -> Result<(), String> {
    let tid_p = id_param(tenant_id).map_err(|_| "param error".to_owned())?;
    let p_param = text_param(pseudo_norm).map_err(|_| "param error".to_owned())?;
    let self_p = id_param(self_user_id).map_err(|_| "param error".to_owned())?;
    if fetch_one(
        pool,
        "SELECT user_id FROM vs_user_profile WHERE tenant_id = ? AND pseudonym_normalized = ? AND user_id != ?",
        &[tid_p, p_param, self_p],
    )
    .await
    .is_ok()
    {
        return Err("pseudonym is already taken in this organization".to_owned());
    }
    Ok(())
}

/// Captures and stores uppercase-normalized SHA-256 forensic hashes of all known emails,
/// E.164 phones, and pseudonyms/usernames belonging to `user_id`.
///
/// # Errors
/// Returns an error string on database write failures.
pub async fn record_forensic_hashes_for_user(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    deletion_mode: &str,
    reason: &str,
    now: Timestamp,
) -> Result<u64, String> {
    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();

    if let Ok(Some(user)) = VaelUserModel::find_by_id(pool, user_id).await {
        if !user.email.ends_with(".erased.invalid")
            && let Ok(h) = forensic_identity_hash(ForensicIdentityKind::Email, &user.email)
        {
            pairs.insert((ForensicIdentityKind::Email.as_str().to_owned(), h));
        }
        if let Some(ref uname) = user.username
            && let Ok(h) = forensic_identity_hash(ForensicIdentityKind::Pseudonym, uname)
        {
            pairs.insert((ForensicIdentityKind::Pseudonym.as_str().to_owned(), h));
        }
    }

    for em in load_user_emails(pool, tenant_id, user_id).await {
        if !em.email.ends_with(".erased.invalid")
            && let Ok(h) = forensic_identity_hash(ForensicIdentityKind::Email, &em.email)
        {
            pairs.insert((ForensicIdentityKind::Email.as_str().to_owned(), h));
        }
    }

    for ph in load_user_phones(pool, tenant_id, user_id).await {
        if let Ok(h) = forensic_identity_hash(ForensicIdentityKind::Phone, &ph.phone_e164) {
            pairs.insert((ForensicIdentityKind::Phone.as_str().to_owned(), h));
        }
    }

    if let Some(prof) = load_user_profile_row(pool, user_id).await
        && let Some(ref ps) = prof.pseudonym
        && let Ok(h) = forensic_identity_hash(ForensicIdentityKind::Pseudonym, ps)
    {
        pairs.insert((ForensicIdentityKind::Pseudonym.as_str().to_owned(), h));
    }

    let tid_p = id_param(tenant_id).map_err(|_| "param error".to_owned())?;
    let uid_p = id_param(user_id).map_err(|_| "param error".to_owned())?;
    let mode_p = text_param(deletion_mode).map_err(|_| "param error".to_owned())?;
    let reason_p = text_param(reason).map_err(|_| "param error".to_owned())?;
    let now_str = now_ts_str(now);
    let now_p = text_param(&now_str).map_err(|_| "param error".to_owned())?;

    let mut inserted = 0_u64;
    for (kind, hash) in pairs {
        let kind_p = text_param(&kind).map_err(|_| "param error".to_owned())?;
        let hash_p = text_param(&hash).map_err(|_| "param error".to_owned())?;
        let exists = fetch_one(
            pool,
            "SELECT id FROM vs_forensic_identity_hash WHERE tenant_id = ? AND user_id = ? AND identity_kind = ? AND identity_hash = ?",
            &[tid_p.clone(), uid_p.clone(), kind_p.clone(), hash_p.clone()],
        )
        .await
        .is_ok();
        if exists {
            exec(
                pool,
                "UPDATE vs_forensic_identity_hash \
                 SET deletion_mode = ?, reason = ?, recorded_at = ? \
                 WHERE tenant_id = ? AND user_id = ? AND identity_kind = ? AND identity_hash = ?",
                &[
                    mode_p.clone(),
                    reason_p.clone(),
                    now_p.clone(),
                    tid_p.clone(),
                    uid_p.clone(),
                    kind_p,
                    hash_p,
                ],
            )
            .await
            .map_err(|e| format!("failed to update forensic hash: {e}"))?;
            continue;
        }
        let rec_id = id_param(Id::now_v7()).map_err(|_| "param error".to_owned())?;
        exec(
            pool,
            "INSERT INTO vs_forensic_identity_hash \
             (id, tenant_id, user_id, identity_kind, identity_hash, deletion_mode, reason, recorded_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                rec_id,
                tid_p.clone(),
                uid_p.clone(),
                kind_p,
                hash_p,
                mode_p.clone(),
                reason_p.clone(),
                now_p.clone(),
            ],
        )
        .await
        .map_err(|e| format!("failed to insert forensic hash: {e}"))?;
        inserted += 1;
    }
    Ok(inserted)
}

/// Scrubs secondary contact tables & profile PII during GDPR Right to Be Forgotten hard erasure.
///
/// # Errors
/// Returns an error string on database write failure.
pub async fn scrub_user_pii_on_hard_delete(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    reason: &str,
    now: Timestamp,
) -> Result<(), String> {
    let tid_p = id_param(tenant_id).map_err(|_| "param error".to_owned())?;
    let uid_p = id_param(user_id).map_err(|_| "param error".to_owned())?;
    for table in ["vs_user_email", "vs_user_phone", "vs_user_address"] {
        let sql = format!("DELETE FROM {table} WHERE tenant_id = ? AND user_id = ?");
        exec(pool, &sql, &[tid_p.clone(), uid_p.clone()])
            .await
            .map_err(|e| format!("failed to scrub {table}: {e}"))?;
    }

    let now_str = now_ts_str(now);
    ensure_profile_row_exists(pool, tenant_id, user_id, &now_str).await?;
    let empty_p = text_param("").map_err(|_| "param error".to_owned())?;
    let null_p = opt_text_param(None).map_err(|_| "param error".to_owned())?;
    let json_empty_p = text_param("[]").map_err(|_| "param error".to_owned())?;
    let none_mode_p = text_param("none").map_err(|_| "param error".to_owned())?;
    let forgotten_p = text_param("forgotten").map_err(|_| "param error".to_owned())?;
    let reason_p = text_param(reason).map_err(|_| "param error".to_owned())?;
    let now_p = text_param(&now_str).map_err(|_| "param error".to_owned())?;
    let hard_p = text_param("hard").map_err(|_| "param error".to_owned())?;

    exec(
        pool,
        "UPDATE vs_user_profile SET \
         first_name = ?, middle_name = ?, last_name = ?, \
         pseudonym = ?, pseudonym_normalized = ?, date_of_birth = ?, country = ?, \
         avatar_mode = ?, avatar_png_b64 = ?, avatar_sha256 = ?, social_links_json = ?, \
         lifecycle_status = ?, status_reason = ?, locked_until = ?, \
         deleted_at = ?, deletion_mode = ?, last_activity_at = ?, updated_at = ? \
         WHERE user_id = ?",
        &[
            empty_p.clone(),
            empty_p.clone(),
            empty_p,
            null_p.clone(),
            null_p.clone(),
            null_p.clone(),
            null_p.clone(),
            none_mode_p,
            null_p.clone(),
            null_p.clone(),
            json_empty_p,
            forgotten_p,
            reason_p,
            null_p.clone(),
            now_p.clone(),
            hard_p,
            null_p,
            now_p,
            uid_p.clone(),
        ],
    )
    .await
    .map_err(|e| format!("failed to scrub vs_user_profile: {e}"))?;

    if let (Ok(null_text), Ok(ts_p)) = (opt_text_param(None), dialect_time_param(pool, now)) {
        let _ = exec(
            pool,
            "UPDATE auth_user SET username = ?, display_name = ?, updated_at = ?, row_version = row_version + 1 WHERE id = ?",
            &[null_text.clone(), null_text, ts_p, uid_p],
        )
        .await;
    }

    Ok(())
}

/// Applies lifecycle status transition (`active`, `locked`, `banned`, `disabled`, `soft_deleted`),
/// synchronizes `auth_user.status`, and revokes active sessions + bots on non-active transitions.
///
/// # Errors
/// Returns an error string on database failures.
#[allow(clippy::too_many_arguments)]
pub async fn set_account_lifecycle(
    pool: &dyn Pool,
    auth: Option<&VaelAuth>,
    tenant_id: Id,
    user_id: Id,
    status: AccountLifecycleStatus,
    reason: &str,
    locked_until: Option<&str>,
    now: Timestamp,
) -> Result<bool, String> {
    let Some(user) = VaelUserModel::find_by_id(pool, user_id)
        .await
        .map_err(|e| format!("failed to find user: {e}"))?
    else {
        return Ok(false);
    };
    if user.tenant_id != tenant_id {
        return Ok(false);
    }

    let now_str = now_ts_str(now);
    ensure_profile_row_exists(pool, tenant_id, user_id, &now_str).await?;

    let status_p = text_param(status.as_str()).map_err(|_| "param error".to_owned())?;
    let reason_p = text_param(reason.trim()).map_err(|_| "param error".to_owned())?;
    let locked_p = opt_text_param(if status == AccountLifecycleStatus::Locked {
        locked_until
    } else {
        None
    })
    .map_err(|_| "param error".to_owned())?;
    let deleted_at_p = opt_text_param(if status == AccountLifecycleStatus::SoftDeleted {
        Some(now_str.as_str())
    } else {
        None
    })
    .map_err(|_| "param error".to_owned())?;
    let del_mode_p = opt_text_param(match status {
        AccountLifecycleStatus::SoftDeleted => Some("soft"),
        AccountLifecycleStatus::Forgotten => Some("hard"),
        _ => None,
    })
    .map_err(|_| "param error".to_owned())?;
    let now_p = text_param(&now_str).map_err(|_| "param error".to_owned())?;
    let uid_p = id_param(user_id).map_err(|_| "param error".to_owned())?;

    exec(
        pool,
        "UPDATE vs_user_profile SET lifecycle_status = ?, status_reason = ?, locked_until = ?, \
         deleted_at = ?, deletion_mode = ?, updated_at = ? WHERE user_id = ?",
        &[
            status_p,
            reason_p,
            locked_p,
            deleted_at_p,
            del_mode_p,
            now_p,
            uid_p.clone(),
        ],
    )
    .await
    .map_err(|e| format!("failed to update profile lifecycle: {e}"))?;

    let auth_st = text_param(status.to_auth_user_status()).map_err(|_| "param error".to_owned())?;
    let auth_now = dialect_time_param(pool, now).map_err(|_| "param error".to_owned())?;
    let tid_p = id_param(tenant_id).map_err(|_| "param error".to_owned())?;
    exec(
        pool,
        "UPDATE auth_user SET status = ?, updated_at = ?, row_version = row_version + 1 \
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL",
        &[auth_st, auth_now, uid_p, tid_p],
    )
    .await
    .map_err(|e| format!("failed to update auth_user status: {e}"))?;

    if status != AccountLifecycleStatus::Active {
        if let Some(auth_svc) = auth {
            let session_ref = Session {
                id: Id::now_v7(),
                user_id,
                tenant_id,
                token_digest: Vec::new(),
                expires_at: now,
            };
            let _ = auth_svc
                .engine()
                .revoke_all_sessions(&session_ref, now)
                .await;
        }
        if matches!(
            status,
            AccountLifecycleStatus::Banned
                | AccountLifecycleStatus::Disabled
                | AccountLifecycleStatus::SoftDeleted
                | AccountLifecycleStatus::Forgotten
        ) {
            let _ = suspend_bots_owned_by(
                pool,
                tenant_id,
                user_id,
                "owner account lifecycle restriction",
            )
            .await;
        }
    }

    Ok(true)
}

async fn reactivate_user_records(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    now: Timestamp,
) -> Result<bool, String> {
    set_account_lifecycle(
        pool,
        None,
        tenant_id,
        user_id,
        AccountLifecycleStatus::Active,
        "",
        None,
        now,
    )
    .await
}

/// Soft-deletes a user account while retaining recoverable profile data and recording
/// uppercase-normalized forensic hashes.
///
/// # Errors
/// Returns an error string on database failures.
pub async fn soft_delete_user(
    pool: &dyn Pool,
    auth: Option<&VaelAuth>,
    tenant_id: Id,
    user_id: Id,
    reason: &str,
) -> Result<bool, String> {
    let now = Timestamp::now_utc();
    let why = if reason.trim().is_empty() {
        "admin_soft_delete"
    } else {
        reason.trim()
    };
    let _ = record_forensic_hashes_for_user(pool, tenant_id, user_id, "soft", why, now).await?;
    set_account_lifecycle(
        pool,
        auth,
        tenant_id,
        user_id,
        AccountLifecycleStatus::SoftDeleted,
        why,
        None,
        now,
    )
    .await
}

/// Restores a previously `soft_deleted` account back to `active`.
///
/// # Errors
/// Returns an error string when the account is not found or not `soft_deleted`.
pub async fn restore_soft_deleted_user(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
) -> Result<bool, String> {
    let Some(user) = VaelUserModel::find_by_id(pool, user_id)
        .await
        .map_err(|e| format!("failed to look up user: {e}"))?
    else {
        return Ok(false);
    };
    if user.tenant_id != tenant_id || user.deleted_at.is_some() {
        return Ok(false);
    }
    let Some(prof) = load_user_profile_row(pool, user_id).await else {
        return Err("account is not soft-deleted".to_owned());
    };
    if prof.lifecycle_status != AccountLifecycleStatus::SoftDeleted.as_str() {
        return Err("only soft_deleted accounts can be restored".to_owned());
    }
    let now = Timestamp::now_utc();
    let restored = reactivate_user_records(pool, tenant_id, user_id, now).await?;
    if restored {
        touch_user_activity(pool, tenant_id, user_id, now).await;
    }
    Ok(restored)
}

/// Disables active accounts across configured tenants whose latest activity is older than
/// `inactivity_disable_days` days before `now`.
pub async fn sweep_inactive_accounts(
    pool: &dyn Pool,
    auth: Option<&VaelAuth>,
    tenant_filter: Option<Id>,
    now: Timestamp,
) -> Vec<Id> {
    let policy_rows = match tenant_filter {
        Some(tid) => {
            let Ok(tid_p) = id_param(tid) else {
                return Vec::new();
            };
            fetch_all(
                pool,
                "SELECT tenant_id, inactivity_disable_days FROM vs_tenant_profile_policy \
                 WHERE tenant_id = ? AND inactivity_disable_days > 0",
                &[tid_p],
            )
            .await
            .unwrap_or_default()
        }
        None => fetch_all(
            pool,
            "SELECT tenant_id, inactivity_disable_days FROM vs_tenant_profile_policy \
             WHERE inactivity_disable_days > 0",
            &[],
        )
        .await
        .unwrap_or_default(),
    };

    let now_dt = now;
    let mut disabled = Vec::new();

    for p_row in policy_rows {
        let Ok(tid) = decode_id_cell(&p_row, "tenant_id") else {
            continue;
        };
        let days = p_row
            .read::<i64>("inactivity_disable_days")
            .unwrap_or(0)
            .max(0);
        if days == 0 {
            continue;
        }
        let cutoff = now_dt - time::Duration::days(days);
        let Ok(tid_p) = id_param(tid) else {
            continue;
        };
        let Ok(rows) = fetch_all(
            pool,
            "SELECT u.id, u.tenant_id, u.email, u.username, u.display_name, u.status, \
                    u.email_verified_at, u.last_login_at, u.created_at, u.updated_at, u.deleted_at, \
                    p.last_activity_at, p.lifecycle_status \
             FROM auth_user u \
             LEFT JOIN vs_user_profile p ON p.user_id = u.id \
             WHERE u.tenant_id = ? AND u.deleted_at IS NULL AND LOWER(u.status) = 'active'",
            &[tid_p],
        )
        .await
        else {
            continue;
        };

        for row in rows {
            let Ok(model) = <VaelUserModel as neotales_dbapi::FromRow>::from_row(&row) else {
                continue;
            };
            let prof_status = read_opt_text(&row, "lifecycle_status");
            if prof_status.as_deref().is_some_and(|s| s != "active") {
                continue;
            }
            let last_active_dt = read_opt_text(&row, "last_activity_at")
                .as_deref()
                .and_then(parse_any_timestamp)
                .or_else(|| model.last_login_at.as_deref().and_then(parse_any_timestamp))
                .or_else(|| parse_any_timestamp(&model.created_at));

            let Some(last_dt) = last_active_dt else {
                continue;
            };
            if last_dt <= cutoff
                && set_account_lifecycle(
                    pool,
                    auth,
                    tid,
                    model.id,
                    AccountLifecycleStatus::Disabled,
                    "inactivity_timeout",
                    None,
                    now,
                )
                .await
                .unwrap_or(false)
            {
                disabled.push(model.id);
            }
        }
    }

    disabled
}

// --- HTTP Handlers ---

/// `GET /admin/profile-policy`
pub(crate) async fn admin_get_profile_policy(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    ok_json(json!(load_profile_policy(&*pool, scoped.tenant_id()).await))
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Deserialize)]
#[serde(default)]
pub(crate) struct UpdateProfilePolicyBody {
    require_name: bool,
    require_dob: bool,
    require_phone: bool,
    require_address: bool,
    require_country: bool,
    require_pseudonym: bool,
    allow_pseudonym_login: bool,
    allow_gravatar: bool,
    inactivity_disable_days: i64,
    default_delete_mode: String,
}

impl Default for UpdateProfilePolicyBody {
    fn default() -> Self {
        let d = TenantProfilePolicy::default();
        Self {
            require_name: d.require_name,
            require_dob: d.require_dob,
            require_phone: d.require_phone,
            require_address: d.require_address,
            require_country: d.require_country,
            require_pseudonym: d.require_pseudonym,
            allow_pseudonym_login: d.allow_pseudonym_login,
            allow_gravatar: d.allow_gravatar,
            inactivity_disable_days: d.inactivity_disable_days,
            default_delete_mode: d.default_delete_mode,
        }
    }
}

/// `PUT /admin/profile-policy`
pub(crate) async fn admin_update_profile_policy(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: UpdateProfilePolicyBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let policy = TenantProfilePolicy {
        require_name: body.require_name,
        require_dob: body.require_dob,
        require_phone: body.require_phone,
        require_address: body.require_address,
        require_country: body.require_country,
        require_pseudonym: body.require_pseudonym,
        allow_pseudonym_login: body.allow_pseudonym_login,
        allow_gravatar: body.allow_gravatar,
        inactivity_disable_days: body.inactivity_disable_days,
        default_delete_mode: body.default_delete_mode,
        updated_at: String::new(),
    };
    match save_profile_policy(&*pool, scoped.tenant_id(), &policy).await {
        Ok(saved) => ok_json(json!(saved)),
        Err(msg) => fail(StatusCode::BAD_REQUEST, &msg),
    }
}

/// `GET /account/profile`
pub(crate) async fn get_own_profile(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Ok(Some(model)) = VaelUserModel::find_by_id(&*pool, user.id).await else {
        return fail(StatusCode::NOT_FOUND, "user not found");
    };
    touch_user_activity(&*pool, scoped.tenant_id(), user.id, Timestamp::now_utc()).await;
    ok_json(build_account_profile_value(&state, &*pool, &model).await)
}

#[derive(Deserialize)]
pub(crate) struct UpdateOwnProfileBody {
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    pseudonym: Option<String>,
    date_of_birth: Option<String>,
    country: Option<String>,
    avatar_mode: Option<String>,
    social_links: Option<Vec<SocialLink>>,
}

/// `PUT /account/profile`
#[allow(clippy::too_many_lines)]
pub(crate) async fn update_own_profile(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: UpdateOwnProfileBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let policy = load_profile_policy(&*pool, scoped.tenant_id()).await;
    let existing = load_user_profile_row(&*pool, user.id)
        .await
        .unwrap_or_default();

    let first_name = body
        .first_name
        .map_or(existing.first_name, |s| s.trim().to_owned());
    let middle_name = body
        .middle_name
        .map_or(existing.middle_name, |s| s.trim().to_owned());
    let last_name = body
        .last_name
        .map_or(existing.last_name, |s| s.trim().to_owned());
    if first_name.len() > 128 || middle_name.len() > 128 || last_name.len() > 128 {
        return fail(
            StatusCode::BAD_REQUEST,
            "name fields must be at most 128 characters",
        );
    }
    if policy.require_name && (first_name.is_empty() || last_name.is_empty()) {
        return fail(
            StatusCode::BAD_REQUEST,
            "first and last name are required by organization policy",
        );
    }

    let (pseudonym, pseudonym_norm) = if let Some(raw) = body.pseudonym {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            if policy.require_pseudonym {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "pseudonym is required by organization policy",
                );
            }
            (None, None)
        } else {
            match validate_pseudonym(trimmed) {
                Ok((disp, norm)) => {
                    if let Err(msg) =
                        ensure_pseudonym_available(&*pool, scoped.tenant_id(), user.id, &norm).await
                    {
                        return fail(StatusCode::CONFLICT, &msg);
                    }
                    (Some(disp), Some(norm))
                }
                Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
            }
        }
    } else {
        let norm = existing.pseudonym.as_ref().map(|s| s.to_ascii_lowercase());
        (existing.pseudonym, norm)
    };
    if policy.require_pseudonym && pseudonym.is_none() {
        return fail(
            StatusCode::BAD_REQUEST,
            "pseudonym is required by organization policy",
        );
    }

    let dob = match body.date_of_birth {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                match validate_dob(trimmed) {
                    Ok(v) => Some(v),
                    Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
                }
            }
        }
        None => existing.date_of_birth,
    };
    if policy.require_dob && dob.is_none() {
        return fail(
            StatusCode::BAD_REQUEST,
            "date of birth is required by organization policy",
        );
    }

    let country = match body.country {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                match validate_country_iso2(trimmed) {
                    Ok(c) => Some(c),
                    Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
                }
            }
        }
        None => existing.country,
    };
    if policy.require_country && country.is_none() {
        return fail(
            StatusCode::BAD_REQUEST,
            "country is required by organization policy",
        );
    }

    let avatar_mode = match body.avatar_mode {
        Some(raw) => match AvatarMode::parse(&raw) {
            Some(AvatarMode::Gravatar) if !policy.allow_gravatar => {
                return fail(
                    StatusCode::FORBIDDEN,
                    "Gravatar is disabled by organization policy",
                );
            }
            Some(AvatarMode::Uploaded) if existing.avatar_png_b64.is_none() => {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "upload an avatar image before selecting uploaded avatar mode",
                );
            }
            Some(mode) => mode,
            None => return fail(StatusCode::BAD_REQUEST, "invalid avatar_mode"),
        },
        None => existing.avatar_mode,
    };

    let social_links = match body.social_links {
        Some(links) => match validate_social_links(&links) {
            Ok(v) => v,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        },
        None => existing.social_links,
    };

    if policy.require_phone
        && load_user_phones(&*pool, scoped.tenant_id(), user.id)
            .await
            .is_empty()
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "at least one phone number is required by organization policy",
        );
    }
    if policy.require_address
        && load_user_addresses(&*pool, scoped.tenant_id(), user.id)
            .await
            .is_empty()
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "at least one address is required by organization policy",
        );
    }

    let now = Timestamp::now_utc();
    let now_str = now_ts_str(now);
    if let Err(msg) = ensure_profile_row_exists(&*pool, scoped.tenant_id(), user.id, &now_str).await
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &msg);
    }

    let social_json = serde_json::to_string(&social_links).unwrap_or_else(|_| "[]".to_owned());
    let (
        Ok(fn_p),
        Ok(mn_p),
        Ok(ln_p),
        Ok(pseudo_p),
        Ok(pseudo_norm_p),
        Ok(dob_p),
        Ok(c_p),
        Ok(av_p),
        Ok(soc_p),
        Ok(now_p),
        Ok(uid_p),
    ) = (
        text_param(&first_name),
        text_param(&middle_name),
        text_param(&last_name),
        opt_text_param(pseudonym.as_deref()),
        opt_text_param(pseudonym_norm.as_deref()),
        opt_text_param(dob.as_deref()),
        opt_text_param(country.as_deref()),
        text_param(avatar_mode.as_str()),
        text_param(&social_json),
        text_param(&now_str),
        id_param(user.id),
    )
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };

    if exec(
        &*pool,
        "UPDATE vs_user_profile SET first_name = ?, middle_name = ?, last_name = ?, \
         pseudonym = ?, pseudonym_normalized = ?, date_of_birth = ?, country = ?, \
         avatar_mode = ?, social_links_json = ?, last_activity_at = ?, updated_at = ? \
         WHERE user_id = ?",
        &[
            fn_p,
            mn_p,
            ln_p,
            pseudo_p,
            pseudo_norm_p,
            dob_p,
            c_p,
            av_p,
            soc_p,
            now_p.clone(),
            now_p,
            uid_p.clone(),
        ],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to save profile");
    }

    let computed_display = format_full_name(&first_name, &middle_name, &last_name);
    if let (Ok(u_p), Ok(dn_p), Ok(ts_p)) = (
        opt_text_param(pseudonym.as_deref()),
        opt_text_param(computed_display.as_deref()),
        dialect_time_param(&*pool, now),
    ) {
        let _ = exec(
            &*pool,
            "UPDATE auth_user SET username = ?, display_name = ?, updated_at = ?, row_version = row_version + 1 WHERE id = ?",
            &[u_p, dn_p, ts_p, uid_p],
        )
        .await;
    }

    let Ok(Some(model)) = VaelUserModel::find_by_id(&*pool, user.id).await else {
        return fail(StatusCode::NOT_FOUND, "user not found");
    };
    ok_json(build_account_profile_value(&state, &*pool, &model).await)
}

/// `PUT /account/avatar`
pub(crate) async fn upload_own_avatar(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let ct = request
        .header(laravel::axum::http::header::CONTENT_TYPE)
        .map(ToOwned::to_owned);
    let body =
        match read_body_bytes_with_limit(request, MAX_ICON_UPLOAD_BYTES + 1024 * 512, 15).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
    let raw = match decode_upload_payload(ct.as_deref(), &body) {
        Ok(b) => b,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    let normalized = match normalize_icon_to_256_png(&raw) {
        Ok(n) => n,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let now_str = now_ts_str(Timestamp::now_utc());
    if let Err(msg) = ensure_profile_row_exists(&*pool, scoped.tenant_id(), user.id, &now_str).await
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &msg);
    }
    let b64 = B64.encode(&normalized.png_bytes);
    let (Ok(mode_p), Ok(b64_p), Ok(sha_p), Ok(now_p), Ok(uid_p)) = (
        text_param(AvatarMode::Uploaded.as_str()),
        text_param(&b64),
        text_param(&normalized.sha256_hex),
        text_param(&now_str),
        id_param(user.id),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "UPDATE vs_user_profile SET avatar_mode = ?, avatar_png_b64 = ?, avatar_sha256 = ?, \
         last_activity_at = ?, updated_at = ? WHERE user_id = ?",
        &[mode_p, b64_p, sha_p.clone(), now_p.clone(), now_p, uid_p],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to save avatar");
    }

    let url = compute_avatar_url(
        &state.config.routes.api_prefix,
        user.id,
        user.email.as_deref().unwrap_or_default(),
        AvatarMode::Uploaded,
        Some(&normalized.sha256_hex),
        true,
    );
    ok_json(json!({
        "avatar_mode": "uploaded",
        "width": 256,
        "height": 256,
        "sha256": normalized.sha256_hex,
        "avatar_url": url,
    }))
}

/// `DELETE /account/avatar`
pub(crate) async fn delete_own_avatar(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (_, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let now_str = now_ts_str(Timestamp::now_utc());
    let (Ok(mode_p), Ok(null_p), Ok(now_p), Ok(uid_p)) = (
        text_param(AvatarMode::None.as_str()),
        opt_text_param(None),
        text_param(&now_str),
        id_param(user.id),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let _ = exec(
        &*pool,
        "UPDATE vs_user_profile SET avatar_mode = ?, avatar_png_b64 = ?, avatar_sha256 = ?, updated_at = ? WHERE user_id = ?",
        &[mode_p, null_p.clone(), null_p, now_p, uid_p],
    )
    .await;
    no_content()
}

/// `GET /users/{user_id}/avatar`: Serves a user's `256×256` PNG avatar if uploaded and non-erased.
pub(crate) async fn get_user_avatar(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let scoped = match resolve_request_auth(&auth, &request).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(raw_uid) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(uid) = Id::parse_str(raw_uid) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user_id");
    };
    let Ok(Some(user)) = VaelUserModel::find_by_id(&*pool, uid).await else {
        return fail(StatusCode::NOT_FOUND, "avatar not found");
    };
    if user.tenant_id != scoped.tenant_id() || user.deleted_at.is_some() {
        return fail(StatusCode::NOT_FOUND, "avatar not found");
    }
    let Some(prof) = load_user_profile_row(&*pool, uid).await else {
        return fail(StatusCode::NOT_FOUND, "avatar not found");
    };
    if prof.avatar_mode != AvatarMode::Uploaded {
        return fail(StatusCode::NOT_FOUND, "avatar not found");
    }
    let (Some(b64), Some(sha)) = (prof.avatar_png_b64, prof.avatar_sha256) else {
        return fail(StatusCode::NOT_FOUND, "avatar not found");
    };
    let Ok(bytes) = B64.decode(b64) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt stored avatar");
    };
    png_response(bytes, &sha, "public, max-age=300")
}

/// `PUT /admin/apps/{app_id}/icon`
pub(crate) async fn admin_upload_app_icon(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(app_id) = request
        .route("app_id")
        .map(str::trim)
        .map(ToOwned::to_owned)
    else {
        return fail(StatusCode::BAD_REQUEST, "missing app_id");
    };
    if app_id.is_empty() || app_id.len() > 255 {
        return fail(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    let ct = request
        .header(laravel::axum::http::header::CONTENT_TYPE)
        .map(ToOwned::to_owned);
    let body =
        match read_body_bytes_with_limit(request, MAX_ICON_UPLOAD_BYTES + 1024 * 512, 15).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
    let raw = match decode_upload_payload(ct.as_deref(), &body) {
        Ok(b) => b,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    let normalized = match normalize_icon_to_256_png(&raw) {
        Ok(n) => n,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    let b64 = B64.encode(&normalized.png_bytes);
    let now_str = now_ts_str(Timestamp::now_utc());
    let Ok(tid_p) = id_param(scoped.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(aid_p) = text_param(&app_id) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(b64_p) = text_param(&b64) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(sha_p) = text_param(&normalized.sha256_hex) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(now_p) = text_param(&now_str) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if exec_upsert(
        &*pool,
        "vs_app_icon",
        &[
            "tenant_id",
            "app_id",
            "icon_png_b64",
            "icon_sha256",
            "updated_at",
        ],
        &["tenant_id", "app_id"],
        &["icon_png_b64", "icon_sha256", "updated_at"],
        &[tid_p, aid_p, b64_p, sha_p, now_p],
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to store app icon",
        );
    }

    ok_json(json!({
        "app_id": app_id,
        "width": 256,
        "height": 256,
        "sha256": normalized.sha256_hex,
        "icon_url": build_app_icon_url(&state.config.routes.api_prefix, &app_id, &normalized.sha256_hex),
    }))
}

/// `DELETE /admin/apps/{app_id}/icon`
pub(crate) async fn admin_delete_app_icon(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(app_id) = request
        .route("app_id")
        .map(str::trim)
        .map(ToOwned::to_owned)
    else {
        return fail(StatusCode::BAD_REQUEST, "missing app_id");
    };
    let (Ok(tid_p), Ok(aid_p)) = (id_param(scoped.tenant_id()), text_param(&app_id)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let _ = exec(
        &*pool,
        "DELETE FROM vs_app_icon WHERE tenant_id = ? AND app_id = ?",
        &[tid_p, aid_p],
    )
    .await;
    no_content()
}

/// `GET /apps/{app_id}/icon`
pub(crate) async fn get_app_icon(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let scoped = match resolve_request_auth(&auth, &request).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Some(app_id) = request
        .route("app_id")
        .map(str::trim)
        .map(ToOwned::to_owned)
    else {
        return fail(StatusCode::BAD_REQUEST, "missing app_id");
    };
    let (Ok(tid_p), Ok(aid_p)) = (id_param(scoped.tenant_id()), text_param(&app_id)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid request");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT icon_png_b64, icon_sha256 FROM vs_app_icon WHERE tenant_id = ? AND app_id = ?",
        &[tid_p, aid_p],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "app icon not found");
    };
    let Ok(b64) = row.read::<String>("icon_png_b64") else {
        return fail(StatusCode::NOT_FOUND, "app icon not found");
    };
    let sha = row.read::<String>("icon_sha256").unwrap_or_default();
    let Ok(bytes) = B64.decode(b64) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt app icon");
    };
    png_response(bytes, &sha, "public, max-age=300")
}

/// `GET /account/emails`
pub(crate) async fn list_own_emails(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Ok(Some(model)) = VaelUserModel::find_by_id(&*pool, user.id).await else {
        return fail(StatusCode::NOT_FOUND, "user not found");
    };
    ensure_primary_email_synced(
        &*pool,
        scoped.tenant_id(),
        model.id,
        &model.email,
        model.email_verified_at.as_deref(),
    )
    .await;
    ok_json(json!({ "emails": load_user_emails(&*pool, scoped.tenant_id(), model.id).await }))
}

#[derive(Deserialize)]
pub(crate) struct AddEmailBody {
    email: String,
}

/// `POST /account/emails`
pub(crate) async fn add_own_email(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: AddEmailBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let clean = match validate_email_syntax(&body.email) {
        Ok(e) => e,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };
    let norm = clean.to_ascii_lowercase();
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Ok(Some(model)) = VaelUserModel::find_by_id(&*pool, user.id).await else {
        return fail(StatusCode::NOT_FOUND, "user not found");
    };
    ensure_primary_email_synced(
        &*pool,
        scoped.tenant_id(),
        model.id,
        &model.email,
        model.email_verified_at.as_deref(),
    )
    .await;

    if let Ok(Some(_)) = VaelUserModel::find_by_email(&*pool, scoped.tenant_id(), &norm).await {
        return fail(StatusCode::CONFLICT, "email address is already in use");
    }
    let (Ok(tid_p), Ok(norm_p)) = (id_param(scoped.tenant_id()), text_param(&norm)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if fetch_one(
        &*pool,
        "SELECT id FROM vs_user_email WHERE tenant_id = ? AND email_normalized = ?",
        &[tid_p.clone(), norm_p.clone()],
    )
    .await
    .is_ok()
    {
        return fail(StatusCode::CONFLICT, "email address is already in use");
    }

    let id = Id::now_v7();
    let now_str = now_ts_str(Timestamp::now_utc());
    let (Ok(id_p), Ok(uid_p), Ok(em_p), Ok(zero_p), Ok(now_p)) = (
        id_param(id),
        id_param(user.id),
        text_param(&clean),
        i64_param(0),
        text_param(&now_str),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_user_email (id, user_id, tenant_id, email, email_normalized, is_primary, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            id_p,
            uid_p,
            tid_p,
            em_p,
            norm_p,
            zero_p,
            now_p.clone(),
            now_p,
        ],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to add email");
    }
    created_json(json!(UserEmailEntry {
        id: id.to_string(),
        email: clean,
        is_primary: false,
        verified_at: None,
        created_at: now_str,
    }))
}

/// `POST /account/emails/{email_id}/verify-request`
pub(crate) async fn request_email_verification(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("email_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing email_id");
    };
    let Ok(eid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid email_id");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(eid_p), Ok(tid_p), Ok(uid_p)) = (
        id_param(eid),
        id_param(scoped.tenant_id()),
        id_param(user.id),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT email FROM vs_user_email WHERE id = ? AND tenant_id = ? AND user_id = ?",
        &[eid_p.clone(), tid_p, uid_p],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "email record not found");
    };
    let Ok(target_email) = row.read::<String>("email") else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt email row");
    };

    let mut raw_bytes = [0_u8; 24];
    if getrandom::fill(&mut raw_bytes).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    }
    let token = hex::encode(raw_bytes);
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    let now = Timestamp::now_utc();
    let expires_dt = now + time::Duration::hours(24);
    let expires_str = expires_dt.format(&Rfc3339).unwrap_or_default();
    let now_str = now_ts_str(now);

    let (Ok(th_p), Ok(exp_p), Ok(now_p)) = (
        text_param(&token_hash),
        text_param(&expires_str),
        text_param(&now_str),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if exec(
        &*pool,
        "UPDATE vs_user_email SET verify_token_hash = ?, verify_expires_at = ?, updated_at = ? WHERE id = ?",
        &[th_p, exp_p, now_p, eid_p],
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to store verification token",
        );
    }

    let msg = EmailMessage {
        to: target_email.clone(),
        subject: "Verify your Vaelspire email address".to_owned(),
        text_body: format!("Your email verification token is:\n\n{token}\n\nExpires in 24 hours."),
        html_body: None,
    };
    let mail_sent = mail::send_email(&state, &dbapi, scoped.tenant_id(), None, &msg)
        .await
        .is_ok();
    let mut payload = json!({
        "status": "verification_issued",
        "email_id": eid.to_string(),
        "email": target_email,
        "delivered_via_mail_provider": mail_sent,
        "expires_at": expires_str,
    });
    if !mail_sent && let Some(obj) = payload.as_object_mut() {
        obj.insert("verification_token".to_owned(), Value::String(token));
    }
    ok_json(payload)
}

#[derive(Deserialize)]
pub(crate) struct ConfirmEmailVerifyBody {
    token: String,
}

/// `POST /account/emails/verify`
pub(crate) async fn confirm_email_verification(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: ConfirmEmailVerifyBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let token = body.token.trim();
    if token.is_empty() {
        return fail(StatusCode::BAD_REQUEST, "verification token is required");
    }
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(tid_p), Ok(uid_p), Ok(th_p)) = (
        id_param(scoped.tenant_id()),
        id_param(user.id),
        text_param(&token_hash),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT id, verify_expires_at, is_primary FROM vs_user_email \
         WHERE tenant_id = ? AND user_id = ? AND verify_token_hash = ?",
        &[tid_p, uid_p.clone(), th_p],
    )
    .await
    else {
        return fail(
            StatusCode::BAD_REQUEST,
            "invalid or expired verification token",
        );
    };

    let now = Timestamp::now_utc();
    if let Some(exp_raw) = read_opt_text(&row, "verify_expires_at")
        && let Some(exp_dt) = parse_any_timestamp(&exp_raw)
        && now > exp_dt
    {
        return fail(StatusCode::BAD_REQUEST, "verification token has expired");
    }
    let Ok(eid) = decode_id_cell(&row, "id") else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt row");
    };
    let now_str = now_ts_str(now);
    let (Ok(eid_p), Ok(now_p), Ok(null_p)) =
        (id_param(eid), text_param(&now_str), opt_text_param(None))
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if exec(
        &*pool,
        "UPDATE vs_user_email SET verified_at = ?, verify_token_hash = ?, verify_expires_at = ?, updated_at = ? WHERE id = ?",
        &[now_p.clone(), null_p.clone(), null_p, now_p, eid_p],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to verify email");
    }

    if bool_cell(&row, "is_primary")
        && let Ok(ts_p) = dialect_time_param(&*pool, now)
    {
        let _ = exec(
            &*pool,
            "UPDATE auth_user SET email_verified_at = ?, updated_at = ?, row_version = row_version + 1 WHERE id = ?",
            &[ts_p.clone(), ts_p, uid_p],
        )
        .await;
    }

    ok_json(json!({
        "status": "verified",
        "email_id": eid.to_string(),
        "verified_at": now_str,
    }))
}

/// `POST /account/emails/{email_id}/primary`
pub(crate) async fn set_primary_email(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("email_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing email_id");
    };
    let Ok(eid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid email_id");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(eid_p), Ok(tid_p), Ok(uid_p)) = (
        id_param(eid),
        id_param(scoped.tenant_id()),
        id_param(user.id),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT email, verified_at, is_primary FROM vs_user_email WHERE id = ? AND tenant_id = ? AND user_id = ?",
        &[eid_p.clone(), tid_p.clone(), uid_p.clone()],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "email record not found");
    };
    let verified_at = read_opt_text(&row, "verified_at");
    if verified_at.is_none() {
        return fail(
            StatusCode::BAD_REQUEST,
            "verify this email address before promoting it to primary",
        );
    }
    let Ok(new_email) = row.read::<String>("email") else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "corrupt email record");
    };
    let now = Timestamp::now_utc();
    if let Err(err) = auth
        .store()
        .change_email(user.id, scoped.tenant_id(), &new_email, None, now)
        .await
    {
        return fail(
            StatusCode::CONFLICT,
            &format!("unable to switch primary email: {err:?}"),
        );
    }
    if let Ok(ts_p) = dialect_time_param(&*pool, now) {
        let _ = exec(
            &*pool,
            "UPDATE auth_user SET email_verified_at = ?, updated_at = ?, row_version = row_version + 1 WHERE id = ?",
            &[ts_p.clone(), ts_p, uid_p.clone()],
        )
        .await;
    }

    let now_str = now_ts_str(now);
    if let Ok(now_p) = text_param(&now_str) {
        let _ = exec(
            &*pool,
            "UPDATE vs_user_email SET is_primary = 0, updated_at = ? WHERE tenant_id = ? AND user_id = ?",
            &[now_p.clone(), tid_p, uid_p],
        )
        .await;
        let _ = exec(
            &*pool,
            "UPDATE vs_user_email SET is_primary = 1, updated_at = ? WHERE id = ?",
            &[now_p, eid_p],
        )
        .await;
    }

    ok_json(json!({
        "status": "updated",
        "primary_email": new_email,
    }))
}

/// `DELETE /account/emails/{email_id}`
pub(crate) async fn delete_own_email(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("email_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing email_id");
    };
    let Ok(eid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid email_id");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(eid_p), Ok(tid_p), Ok(uid_p)) = (
        id_param(eid),
        id_param(scoped.tenant_id()),
        id_param(user.id),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT is_primary FROM vs_user_email WHERE id = ? AND tenant_id = ? AND user_id = ?",
        &[eid_p.clone(), tid_p, uid_p],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "email record not found");
    };
    if bool_cell(&row, "is_primary") {
        return fail(
            StatusCode::BAD_REQUEST,
            "cannot remove the primary email; promote another verified email first",
        );
    }
    let _ = exec(&*pool, "DELETE FROM vs_user_email WHERE id = ?", &[eid_p]).await;
    no_content()
}

/// `GET /account/phones`
pub(crate) async fn list_own_phones(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    ok_json(json!({ "phones": load_user_phones(&*pool, scoped.tenant_id(), user.id).await }))
}

#[derive(Deserialize)]
pub(crate) struct AddPhoneBody {
    phone: String,
    #[serde(default = "default_phone_label")]
    label: String,
    #[serde(default)]
    is_primary: bool,
}

fn default_phone_label() -> String {
    "mobile".to_owned()
}

/// `POST /account/phones`
pub(crate) async fn add_own_phone(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: AddPhoneBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let normalized = match normalize_e164_phone(&body.phone) {
        Ok(p) => p,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };
    let label = body.label.trim();
    if label.is_empty() || label.len() > 32 {
        return fail(
            StatusCode::BAD_REQUEST,
            "phone label must be 1 to 32 characters",
        );
    }
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let existing = load_user_phones(&*pool, scoped.tenant_id(), user.id).await;
    if existing.iter().any(|p| p.phone_e164 == normalized) {
        return fail(StatusCode::CONFLICT, "this phone number is already added");
    }
    let make_primary = body.is_primary || existing.is_empty();
    let now_str = now_ts_str(Timestamp::now_utc());
    let (Ok(tid_p), Ok(uid_p), Ok(now_p)) = (
        id_param(scoped.tenant_id()),
        id_param(user.id),
        text_param(&now_str),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if make_primary {
        let _ = exec(
            &*pool,
            "UPDATE vs_user_phone SET is_primary = 0, updated_at = ? WHERE tenant_id = ? AND user_id = ?",
            &[now_p.clone(), tid_p.clone(), uid_p.clone()],
        )
        .await;
    }

    let id = Id::now_v7();
    let (Ok(id_p), Ok(ph_p), Ok(lbl_p), Ok(pri_p)) = (
        id_param(id),
        text_param(&normalized),
        text_param(label),
        i64_param(i64::from(make_primary)),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_user_phone (id, user_id, tenant_id, phone_e164, label, is_primary, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &[id_p, uid_p, tid_p, ph_p, lbl_p, pri_p, now_p.clone(), now_p],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to add phone number");
    }

    created_json(json!(UserPhoneEntry {
        id: id.to_string(),
        phone_e164: normalized,
        label: label.to_owned(),
        is_primary: make_primary,
        verified_at: None,
        created_at: now_str,
    }))
}

#[derive(Deserialize)]
pub(crate) struct UpdatePhoneBody {
    phone: Option<String>,
    label: Option<String>,
    is_primary: Option<bool>,
}

/// `PATCH /account/phones/{phone_id}`
pub(crate) async fn update_own_phone(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("phone_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing phone_id");
    };
    let Ok(pid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid phone_id");
    };
    let body: UpdatePhoneBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(pid_p), Ok(tid_p), Ok(uid_p)) = (
        id_param(pid),
        id_param(scoped.tenant_id()),
        id_param(user.id),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT phone_e164, label, is_primary FROM vs_user_phone WHERE id = ? AND tenant_id = ? AND user_id = ?",
        &[pid_p.clone(), tid_p.clone(), uid_p.clone()],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "phone record not found");
    };

    let phone = match body.phone {
        Some(raw) => match normalize_e164_phone(&raw) {
            Ok(p) => p,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        },
        None => row.read::<String>("phone_e164").unwrap_or_default(),
    };
    let label = match body.label {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 32 {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "phone label must be 1 to 32 characters",
                );
            }
            trimmed.to_owned()
        }
        None => row
            .read::<String>("label")
            .unwrap_or_else(|_| "mobile".to_owned()),
    };
    let is_primary = body
        .is_primary
        .unwrap_or_else(|| bool_cell(&row, "is_primary"));
    let now_str = now_ts_str(Timestamp::now_utc());
    let Ok(now_p) = text_param(&now_str) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if is_primary {
        let _ = exec(
            &*pool,
            "UPDATE vs_user_phone SET is_primary = 0, updated_at = ? WHERE tenant_id = ? AND user_id = ?",
            &[now_p.clone(), tid_p, uid_p],
        )
        .await;
    }
    let (Ok(ph_p), Ok(lbl_p), Ok(pri_p)) = (
        text_param(&phone),
        text_param(&label),
        i64_param(i64::from(is_primary)),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if exec(
        &*pool,
        "UPDATE vs_user_phone SET phone_e164 = ?, label = ?, is_primary = ?, updated_at = ? WHERE id = ?",
        &[ph_p, lbl_p, pri_p, now_p, pid_p],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to update phone");
    }
    ok_json(
        json!({ "id": pid.to_string(), "phone_e164": phone, "label": label, "is_primary": is_primary }),
    )
}

/// `DELETE /account/phones/{phone_id}`
pub(crate) async fn delete_own_phone(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("phone_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing phone_id");
    };
    let Ok(pid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid phone_id");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let policy = load_profile_policy(&*pool, scoped.tenant_id()).await;
    let phones = load_user_phones(&*pool, scoped.tenant_id(), user.id).await;
    let Some(target) = phones.iter().find(|p| p.id == pid.to_string()) else {
        return fail(StatusCode::NOT_FOUND, "phone record not found");
    };
    if policy.require_phone && phones.len() <= 1 {
        return fail(
            StatusCode::BAD_REQUEST,
            "at least one phone number is required by organization policy",
        );
    }
    let Ok(pid_p) = id_param(pid) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let _ = exec(&*pool, "DELETE FROM vs_user_phone WHERE id = ?", &[pid_p]).await;
    if target.is_primary
        && let Some(next_phone) = phones.iter().find(|p| p.id != pid.to_string())
        && let Ok(npid) = Id::parse_str(&next_phone.id)
        && let (Ok(npid_p), Ok(now_p)) = (
            id_param(npid),
            text_param(&now_ts_str(Timestamp::now_utc())),
        )
    {
        let _ = exec(
            &*pool,
            "UPDATE vs_user_phone SET is_primary = 1, updated_at = ? WHERE id = ?",
            &[now_p, npid_p],
        )
        .await;
    }
    no_content()
}

/// `GET /account/addresses`
pub(crate) async fn list_own_addresses(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    ok_json(json!({ "addresses": load_user_addresses(&*pool, scoped.tenant_id(), user.id).await }))
}

#[derive(Deserialize)]
pub(crate) struct AddressBody {
    #[serde(default)]
    label: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    recipient_name: String,
    line1: String,
    #[serde(default)]
    line2: String,
    city: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    postal_code: String,
    country: String,
    #[serde(default)]
    is_default: bool,
}

/// `POST /account/addresses`
#[allow(clippy::too_many_lines)]
pub(crate) async fn add_own_address(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: AddressBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let tags = match validate_address_tags(&body.tags) {
        Ok(t) => t,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };
    let country = match validate_country_iso2(&body.country) {
        Ok(c) => c,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
    };
    let line1 = body.line1.trim();
    let city = body.city.trim();
    if line1.is_empty() || city.is_empty() || line1.len() > 256 || city.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "line1 and city are required");
    }

    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let existing = load_user_addresses(&*pool, scoped.tenant_id(), user.id).await;
    let is_default = body.is_default || existing.is_empty();
    let now_str = now_ts_str(Timestamp::now_utc());
    let (Ok(tid_p), Ok(uid_p), Ok(now_p)) = (
        id_param(scoped.tenant_id()),
        id_param(user.id),
        text_param(&now_str),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if is_default {
        let _ = exec(
            &*pool,
            "UPDATE vs_user_address SET is_default = 0, updated_at = ? WHERE tenant_id = ? AND user_id = ?",
            &[now_p.clone(), tid_p.clone(), uid_p.clone()],
        )
        .await;
    }

    let id = Id::now_v7();
    let tags_json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".to_owned());
    let (
        Ok(id_p),
        Ok(lbl_p),
        Ok(tags_p),
        Ok(rec_p),
        Ok(l1_p),
        Ok(l2_p),
        Ok(city_p),
        Ok(state_p),
        Ok(post_p),
        Ok(c_p),
        Ok(def_p),
    ) = (
        id_param(id),
        text_param(body.label.trim()),
        text_param(&tags_json),
        text_param(body.recipient_name.trim()),
        text_param(line1),
        text_param(body.line2.trim()),
        text_param(city),
        text_param(body.region.trim()),
        text_param(body.postal_code.trim()),
        text_param(&country),
        i64_param(i64::from(is_default)),
    )
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_user_address \
         (id, user_id, tenant_id, label, tags_json, recipient_name, line1, line2, city, region, postal_code, country, is_default, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            id_p,
            uid_p,
            tid_p,
            lbl_p,
            tags_p,
            rec_p,
            l1_p,
            l2_p,
            city_p,
            state_p,
            post_p,
            c_p,
            def_p,
            now_p.clone(),
            now_p,
        ],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to save address");
    }

    created_json(json!(UserAddressEntry {
        id: id.to_string(),
        label: body.label.trim().to_owned(),
        tags,
        recipient_name: body.recipient_name.trim().to_owned(),
        line1: line1.to_owned(),
        line2: body.line2.trim().to_owned(),
        city: city.to_owned(),
        region: body.region.trim().to_owned(),
        postal_code: body.postal_code.trim().to_owned(),
        country,
        is_default,
        created_at: now_str,
    }))
}

#[derive(Deserialize)]
pub(crate) struct UpdateAddressBody {
    label: Option<String>,
    tags: Option<Vec<String>>,
    recipient_name: Option<String>,
    line1: Option<String>,
    line2: Option<String>,
    city: Option<String>,
    region: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    is_default: Option<bool>,
}

/// `PATCH /account/addresses/{addr_id}`
#[allow(clippy::too_many_lines)]
pub(crate) async fn update_own_address(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("addr_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing addr_id");
    };
    let Ok(aid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid addr_id");
    };
    let body: UpdateAddressBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(aid_p), Ok(tid_p), Ok(uid_p)) = (
        id_param(aid),
        id_param(scoped.tenant_id()),
        id_param(user.id),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT label, tags_json, recipient_name, line1, line2, city, region, postal_code, country, is_default, created_at \
         FROM vs_user_address WHERE id = ? AND tenant_id = ? AND user_id = ?",
        &[aid_p.clone(), tid_p.clone(), uid_p.clone()],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "address record not found");
    };

    let existing_tags = serde_json::from_str::<Vec<String>>(
        &row.read::<String>("tags_json")
            .unwrap_or_else(|_| "[]".to_owned()),
    )
    .unwrap_or_default();
    let tags = match body.tags {
        Some(raw) => match validate_address_tags(&raw) {
            Ok(t) => t,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        },
        None => existing_tags,
    };
    let country = match body.country {
        Some(raw) => match validate_country_iso2(&raw) {
            Ok(c) => c,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        },
        None => row.read::<String>("country").unwrap_or_default(),
    };
    let label = body.label.map_or_else(
        || row.read::<String>("label").unwrap_or_default(),
        |s| s.trim().to_owned(),
    );
    let recipient_name = body.recipient_name.map_or_else(
        || row.read::<String>("recipient_name").unwrap_or_default(),
        |s| s.trim().to_owned(),
    );
    let line1 = body.line1.map_or_else(
        || row.read::<String>("line1").unwrap_or_default(),
        |s| s.trim().to_owned(),
    );
    let line2 = body.line2.map_or_else(
        || row.read::<String>("line2").unwrap_or_default(),
        |s| s.trim().to_owned(),
    );
    let city = body.city.map_or_else(
        || row.read::<String>("city").unwrap_or_default(),
        |s| s.trim().to_owned(),
    );
    let region = body.region.map_or_else(
        || row.read::<String>("region").unwrap_or_default(),
        |s| s.trim().to_owned(),
    );
    let postal_code = body.postal_code.map_or_else(
        || row.read::<String>("postal_code").unwrap_or_default(),
        |s| s.trim().to_owned(),
    );
    if line1.is_empty() || city.is_empty() || line1.len() > 256 || city.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "line1 and city are required");
    }
    let is_default = body
        .is_default
        .unwrap_or_else(|| bool_cell(&row, "is_default"));
    let now_str = now_ts_str(Timestamp::now_utc());
    let Ok(now_p) = text_param(&now_str) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if is_default {
        let _ = exec(
            &*pool,
            "UPDATE vs_user_address SET is_default = 0, updated_at = ? WHERE tenant_id = ? AND user_id = ?",
            &[now_p.clone(), tid_p, uid_p],
        )
        .await;
    }

    let tags_json = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".to_owned());
    let (
        Ok(lbl_p),
        Ok(tags_p),
        Ok(rec_p),
        Ok(l1_p),
        Ok(l2_p),
        Ok(city_p),
        Ok(state_p),
        Ok(post_p),
        Ok(c_p),
        Ok(def_p),
    ) = (
        text_param(&label),
        text_param(&tags_json),
        text_param(&recipient_name),
        text_param(&line1),
        text_param(&line2),
        text_param(&city),
        text_param(&region),
        text_param(&postal_code),
        text_param(&country),
        i64_param(i64::from(is_default)),
    )
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    if exec(
        &*pool,
        "UPDATE vs_user_address \
         SET label = ?, tags_json = ?, recipient_name = ?, line1 = ?, line2 = ?, \
             city = ?, region = ?, postal_code = ?, country = ?, is_default = ?, updated_at = ? \
         WHERE id = ?",
        &[
            lbl_p, tags_p, rec_p, l1_p, l2_p, city_p, state_p, post_p, c_p, def_p, now_p, aid_p,
        ],
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update address",
        );
    }

    ok_json(json!(UserAddressEntry {
        id: aid.to_string(),
        label,
        tags,
        recipient_name,
        line1,
        line2,
        city,
        region,
        postal_code,
        country,
        is_default,
        created_at: row.read::<String>("created_at").unwrap_or_default(),
    }))
}

/// `DELETE /account/addresses/{addr_id}`
pub(crate) async fn delete_own_address(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (scoped, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("addr_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing addr_id");
    };
    let Ok(aid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid addr_id");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let policy = load_profile_policy(&*pool, scoped.tenant_id()).await;
    let addresses = load_user_addresses(&*pool, scoped.tenant_id(), user.id).await;
    if !addresses.iter().any(|a| a.id == aid.to_string()) {
        return fail(StatusCode::NOT_FOUND, "address record not found");
    }
    if policy.require_address && addresses.len() <= 1 {
        return fail(
            StatusCode::BAD_REQUEST,
            "at least one address is required by organization policy",
        );
    }
    let Ok(aid_p) = id_param(aid) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let _ = exec(&*pool, "DELETE FROM vs_user_address WHERE id = ?", &[aid_p]).await;
    no_content()
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct AdminDeleteUserBody {
    mode: Option<String>,
    reason: Option<String>,
}

/// `DELETE /admin/users/{user_id}` (`?mode=soft|hard` or JSON body `{ mode, reason }`)
pub(crate) async fn admin_delete_user(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, actor) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_uid) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(uid) = Id::parse_str(raw_uid) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user_id");
    };
    if uid == actor.id {
        return fail(
            StatusCode::BAD_REQUEST,
            "administrators cannot delete their own active account here",
        );
    }
    let qp = query_params(&request);
    let qs_mode = qp.get("mode").cloned();
    let qs_reason = qp.get("reason").cloned();
    let body: AdminDeleteUserBody = if let Ok(bytes) =
        read_body_bytes_with_limit(request, 16 * 1024, 5).await
        && !bytes.is_empty()
    {
        serde_json::from_slice(&bytes).unwrap_or_default()
    } else {
        AdminDeleteUserBody::default()
    };

    let policy = load_profile_policy(&*pool, scoped.tenant_id()).await;
    let mode = body
        .mode
        .or(qs_mode)
        .unwrap_or_else(|| policy.default_delete_mode.clone())
        .trim()
        .to_ascii_lowercase();
    let reason = body.reason.or(qs_reason).unwrap_or_default();

    match mode.as_str() {
        "soft" => {
            match soft_delete_user(&*pool, Some(&scoped), scoped.tenant_id(), uid, &reason).await {
                Ok(true) => ok_json(json!({
                    "id": uid.to_string(),
                    "deletion_mode": "soft",
                    "status": "soft_deleted",
                })),
                Ok(false) => fail(StatusCode::NOT_FOUND, "user not found"),
                Err(msg) => fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
            }
        }
        "hard" => {
            match crate::gdpr::erase_user_gdpr(&*pool, &scoped, scoped.tenant_id(), uid).await {
                Ok(true) => {
                    state.metrics.record_gdpr_erasure();
                    crate::alerts::notify_gdpr_erasure(state.alerts.as_ref(), uid, "admin");
                    ok_json(json!({
                        "id": uid.to_string(),
                        "deletion_mode": "hard",
                        "status": "forgotten",
                    }))
                }
                Ok(false) => fail(StatusCode::NOT_FOUND, "user not found"),
                Err(msg) => fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
            }
        }
        _ => fail(StatusCode::BAD_REQUEST, "mode must be 'soft' or 'hard'"),
    }
}

/// `POST /admin/users/{user_id}/restore`
pub(crate) async fn admin_restore_user(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_uid) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(uid) = Id::parse_str(raw_uid) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user_id");
    };
    match restore_soft_deleted_user(&*pool, scoped.tenant_id(), uid).await {
        Ok(true) => ok_json(json!({ "id": uid.to_string(), "status": "active" })),
        Ok(false) => fail(StatusCode::NOT_FOUND, "user not found"),
        Err(msg) => fail(StatusCode::BAD_REQUEST, &msg),
    }
}

/// `POST /admin/users/inactivity-sweep`
pub(crate) async fn admin_run_inactivity_sweep(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let disabled = sweep_inactive_accounts(
        &*pool,
        Some(&scoped),
        Some(scoped.tenant_id()),
        Timestamp::now_utc(),
    )
    .await;
    ok_json(json!({
        "disabled_count": disabled.len(),
        "disabled_user_ids": disabled.into_iter().map(|id| id.to_string()).collect::<Vec<_>>(),
    }))
}

#[derive(Deserialize)]
pub(crate) struct ForensicLookupBody {
    kind: String,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    hash: Option<String>,
}

/// `POST /admin/forensics/lookup`
pub(crate) async fn admin_forensic_lookup(
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: ForensicLookupBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Some(kind) = ForensicIdentityKind::parse(&body.kind) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "kind must be 'email', 'phone', or 'pseudonym'",
        );
    };
    let computed_hash = if let Some(raw_hash) = body
        .hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let lower = raw_hash.to_ascii_lowercase();
        if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            return fail(
                StatusCode::BAD_REQUEST,
                "hash must be a 64-character SHA-256 hex digest",
            );
        }
        lower
    } else if let Some(raw_val) = body
        .value
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match forensic_identity_hash(kind, raw_val) {
            Ok(h) => h,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        return fail(
            StatusCode::BAD_REQUEST,
            "either 'value' or 'hash' is required",
        );
    };

    let (Ok(tid_p), Ok(kind_p), Ok(hash_p)) = (
        id_param(scoped.tenant_id()),
        text_param(kind.as_str()),
        text_param(&computed_hash),
    ) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "param error");
    };
    let rows = fetch_all(
        &*pool,
        "SELECT id, user_id, identity_kind, identity_hash, deletion_mode, reason, recorded_at \
         FROM vs_forensic_identity_hash \
         WHERE tenant_id = ? AND identity_kind = ? AND identity_hash = ? \
         ORDER BY recorded_at DESC",
        &[tid_p, kind_p, hash_p],
    )
    .await
    .unwrap_or_default();

    let matches: Vec<ForensicMatch> = rows
        .iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            let user_id = decode_id_cell(r, "user_id").ok()?.to_string();
            Some(ForensicMatch {
                id,
                user_id,
                identity_kind: r.read::<String>("identity_kind").unwrap_or_default(),
                identity_hash: r.read::<String>("identity_hash").unwrap_or_default(),
                deletion_mode: r.read::<String>("deletion_mode").unwrap_or_default(),
                reason: r.read::<String>("reason").unwrap_or_default(),
                recorded_at: r.read::<String>("recorded_at").unwrap_or_default(),
            })
        })
        .collect();

    ok_json(json!({
        "kind": kind.as_str(),
        "query_hash": computed_hash,
        "matches": matches,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_international_e164_phones_strictly() {
        assert_eq!(
            normalize_e164_phone(" +1 (555) 234-5678 ").expect("us phone"),
            "+15552345678"
        );
        assert_eq!(
            normalize_e164_phone("+44 20 7946 0958").expect("uk phone"),
            "+442079460958"
        );
        assert_eq!(
            normalize_e164_phone("+81-3-1234-5678").expect("jp phone"),
            "+81312345678"
        );
        assert!(normalize_e164_phone("555-234-5678").is_err());
        assert!(normalize_e164_phone("+01234567").is_err());
        assert!(normalize_e164_phone("+123456").is_err());
        assert!(normalize_e164_phone("+1234567890123456").is_err());
    }

    #[test]
    fn forensic_hash_uppercases_prior_to_sha256() {
        let lower =
            forensic_identity_hash(ForensicIdentityKind::Email, "alice@example.com").unwrap();
        let mixed =
            forensic_identity_hash(ForensicIdentityKind::Email, "  AlIcE@ExAmPlE.CoM ").unwrap();
        let expected_upper = hex::encode(Sha256::digest(b"ALICE@EXAMPLE.COM"));
        assert_eq!(lower, expected_upper);
        assert_eq!(mixed, expected_upper);

        let pseudo =
            forensic_identity_hash(ForensicIdentityKind::Pseudonym, "DragonRider_9").unwrap();
        assert_eq!(pseudo, hex::encode(Sha256::digest(b"DRAGONRIDER_9")));

        let phone =
            forensic_identity_hash(ForensicIdentityKind::Phone, "+1 (415) 555-0199").unwrap();
        assert_eq!(phone, hex::encode(Sha256::digest(b"+14155550199")));
    }

    #[test]
    fn validates_dob_country_pseudonym_and_address_tags() {
        assert_eq!(validate_dob("1996-02-29").unwrap(), "1996-02-29");
        assert!(validate_dob("1997-02-29").is_err());
        assert_eq!(validate_country_iso2("us").unwrap(), "US");
        assert!(validate_country_iso2("USA").is_err());
        assert_eq!(
            validate_pseudonym("nova.forge").unwrap(),
            ("nova.forge".to_owned(), "nova.forge".to_owned())
        );
        assert!(validate_pseudonym("user@example.com").is_err());
        assert_eq!(
            validate_address_tags(&["Billing".into(), "shipping".into(), "billing".into()])
                .unwrap(),
            vec!["billing".to_owned(), "shipping".to_owned()]
        );
    }
}
