//! Pure-Rust image decoding, validation, and 256×256 PNG normalization for app icons & user avatars.

use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use image::imageops::FilterType;
use image::{GenericImageView as _, ImageFormat, ImageReader, Limits};
use laravel::axum::http::{HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::http::Response;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// Maximum accepted raw upload size for app icons and user avatars (`2 MiB`).
pub const MAX_ICON_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
/// Normalized square icon/avatar output dimension (`256×256`).
pub const ICON_DIMENSION: u32 = 256;
/// Maximum allowed decoded source width/height to bound memory allocations.
pub const MAX_SOURCE_DIMENSION: u32 = 4096;

/// Resized & encoded `256×256` PNG asset together with its SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedIcon {
    /// Canonical `256×256` PNG bytes.
    pub png_bytes: Vec<u8>,
    /// Lowercase hex SHA-256 digest of `png_bytes`.
    pub sha256_hex: String,
}

#[derive(Deserialize)]
struct Base64IconUpload {
    data_base64: String,
}

/// Decodes raw image bytes from either an `image/*` binary body or JSON `{ "data_base64": "..." }`.
///
/// # Errors
/// Returns a descriptive error string when the payload exceeds [`MAX_ICON_UPLOAD_BYTES`],
/// is not valid JSON/base64, or is empty.
pub fn decode_upload_payload(content_type: Option<&str>, body: &[u8]) -> Result<Vec<u8>, String> {
    if body.is_empty() {
        return Err("image payload must not be empty".to_owned());
    }
    if content_type.is_some_and(|ct| ct.trim().to_ascii_lowercase().starts_with("image/")) {
        if body.len() > MAX_ICON_UPLOAD_BYTES {
            return Err("image upload exceeds 2 MiB limit".to_owned());
        }
        return Ok(body.to_vec());
    }

    let parsed: Base64IconUpload = serde_json::from_slice(body).map_err(|_| {
        "expected image/* binary body or JSON {\"data_base64\": \"...\"}".to_owned()
    })?;
    let trimmed = parsed.data_base64.trim();
    let b64_payload = if let Some(after_data) = trimmed.strip_prefix("data:") {
        let Some((meta, rest)) = after_data.split_once(',') else {
            return Err("malformed data URL".to_owned());
        };
        if !meta.to_ascii_lowercase().starts_with("image/")
            || !meta.to_ascii_lowercase().ends_with(";base64")
        {
            return Err("data URL must be base64-encoded image/*".to_owned());
        }
        rest.trim()
    } else {
        trimmed
    };
    if b64_payload.is_empty() {
        return Err("image payload must not be empty".to_owned());
    }
    let decoded = B64
        .decode(b64_payload)
        .map_err(|_| "invalid base64 image payload".to_owned())?;
    if decoded.is_empty() {
        return Err("image payload must not be empty".to_owned());
    }
    if decoded.len() > MAX_ICON_UPLOAD_BYTES {
        return Err("decoded image upload exceeds 2 MiB limit".to_owned());
    }
    Ok(decoded)
}

/// Decodes a supported image (`PNG`, `JPEG`, `WebP`, `GIF`), center-crops and resizes it to
/// `256×256` using Lanczos-3 resampling, and re-encodes a stripped canonical PNG.
///
/// # Errors
/// Returns a descriptive validation/decoding error if the input is oversized, corrupted, or
/// exceeds dimension limits.
pub fn normalize_icon_to_256_png(raw: &[u8]) -> Result<NormalizedIcon, String> {
    if raw.is_empty() {
        return Err("image payload must not be empty".to_owned());
    }
    if raw.len() > MAX_ICON_UPLOAD_BYTES {
        return Err("image upload exceeds 2 MiB limit".to_owned());
    }

    let mut reader = ImageReader::new(Cursor::new(raw))
        .with_guessed_format()
        .map_err(|_| "unable to read image header".to_owned())?;
    if reader.format().is_none() {
        return Err(
            "unsupported or unrecognized image format (use PNG, JPEG, WebP, or GIF)".to_owned(),
        );
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SOURCE_DIMENSION);
    limits.max_image_height = Some(MAX_SOURCE_DIMENSION);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);

    let img = reader
        .decode()
        .map_err(|e| format!("failed to decode image: {e}"))?;
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 || w > MAX_SOURCE_DIMENSION || h > MAX_SOURCE_DIMENSION {
        return Err("image dimensions out of allowed bounds".to_owned());
    }

    let resized = img.resize_to_fill(ICON_DIMENSION, ICON_DIMENSION, FilterType::Lanczos3);
    let mut png_bytes = Vec::new();
    resized
        .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .map_err(|e| format!("failed to encode normalized PNG: {e}"))?;
    let sha256_hex = hex::encode(Sha256::digest(&png_bytes));
    Ok(NormalizedIcon {
        png_bytes,
        sha256_hex,
    })
}

/// Computes a standard Gravatar SHA-256 avatar URL for `email`.
#[must_use]
pub fn gravatar_url_for_email(email: &str, size: u32) -> String {
    let clean = email.trim().to_ascii_lowercase();
    let digest = hex::encode(Sha256::digest(clean.as_bytes()));
    let clamped = size.clamp(16, 1024);
    format!("https://www.gravatar.com/avatar/{digest}?s={clamped}&d=identicon")
}

/// Builds a sandboxed `image/png` HTTP response.
pub(crate) fn png_response(bytes: Vec<u8>, sha256_hex: &str, cache_control: &str) -> Response {
    let builder = axum_response_builder(StatusCode::OK);
    let resp = builder(bytes);
    let mut http_resp = resp.into_response();
    let headers = http_resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    if let Ok(hv) = HeaderValue::from_str(&format!("\"{sha256_hex}\"")) {
        headers.insert(header::ETAG, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(cache_control) {
        headers.insert(header::CACHE_CONTROL, hv);
    }
    Response::from_http(http_resp)
}

fn axum_response_builder(
    status: StatusCode,
) -> impl FnOnce(Vec<u8>) -> laravel::axum::response::Response {
    move |bytes| (status, bytes).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgba};

    #[test]
    fn resizes_non_square_image_to_exact_256x256_png() {
        let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(512, 256, |x, _y| {
            Rgba([u8::try_from(x % 255).unwrap_or(0), 64, 32, 255])
        });
        let mut src_png = Vec::new();
        img.write_to(&mut Cursor::new(&mut src_png), ImageFormat::Png)
            .expect("encode test png");

        let normalized = normalize_icon_to_256_png(&src_png).expect("normalize 512x256 -> 256x256");
        let decoded = ImageReader::new(Cursor::new(&normalized.png_bytes))
            .with_guessed_format()
            .expect("guess format")
            .decode()
            .expect("decode output png");
        assert_eq!(decoded.dimensions(), (256, 256));
        assert_eq!(normalized.sha256_hex.len(), 64);
    }

    #[test]
    fn decodes_data_url_and_computes_gravatar_sha256_url() {
        let payload = format!(
            r#"{{"data_base64":"data:image/png;base64,{}"}}"#,
            B64.encode(b"fake-bytes")
        );
        let raw = decode_upload_payload(Some("application/json"), payload.as_bytes())
            .expect("decode json data url");
        assert_eq!(raw, b"fake-bytes");
        assert_eq!(
            gravatar_url_for_email("  Alice@Example.COM ", 256),
            "https://www.gravatar.com/avatar/ff8d9819fc0e12bf0d24892e45987e249a28dce836a85cad60e28eaaa8c6d976?s=256&d=identicon"
        );
        assert_eq!(
            gravatar_url_for_email("  Alice@Example.COM ", 256),
            gravatar_url_for_email("alice@example.com", 256)
        );
    }

    #[test]
    fn rejects_invalid_or_empty_image_bytes() {
        assert!(normalize_icon_to_256_png(b"").is_err());
        assert!(normalize_icon_to_256_png(b"not-an-image").is_err());
    }
}
