use extism_pdk::*;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

#[derive(Deserialize)]
struct Config {
    from_email: Option<String>,
    from_name: Option<String>,
    region: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
}

#[derive(Deserialize)]
struct Input {
    to: String,
    subject: String,
    text: String,
    /// The same message with the store's logo and color; older cores do not send it.
    html: Option<String>,
    from_email: Option<String>,
    from_name: Option<String>,
    amz_date: String,
    date_stamp: String,
    config: Config,
}

#[derive(Serialize)]
struct Output {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn fail(reason: &str) -> FnResult<Json<Output>> {
    Ok(Json(Output { ok: false, error: Some(reason.to_string()) }))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

struct Signing<'a> {
    access_key_id: &'a str,
    secret_access_key: &'a str,
    region: &'a str,
    service: &'a str,
    amz_date: &'a str,
    date_stamp: &'a str,
}

/// AWS Signature Version 4 for a request with these headers (lowercase names, sorted).
/// Returns the `Authorization` header.
fn authorization(s: &Signing, method: &str, path: &str, query: &str, headers: &[(&str, &str)], payload: &[u8]) -> String {
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{method}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{}",
        sha256_hex(payload)
    );
    let scope = format!("{}/{}/{}/aws4_request", s.date_stamp, s.region, s.service);
    let to_sign = format!("AWS4-HMAC-SHA256\n{}\n{scope}\n{}", s.amz_date, sha256_hex(canonical_request.as_bytes()));
    let k_date = hmac_sha256(format!("AWS4{}", s.secret_access_key).as_bytes(), s.date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, s.region.as_bytes());
    let k_service = hmac_sha256(&k_region, s.service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        s.access_key_id
    )
}

/// A region is lowercase letters, digits and dashes. Anything else could change the host.
fn valid_region(region: &str) -> bool {
    !region.is_empty()
        && region.len() <= 30
        && region.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The sender: the plugin's own settings win; the store's e-mail settings are the fallback.
fn pick_sender(
    own_email: Option<&str>,
    own_name: Option<&str>,
    store_email: Option<&str>,
    store_name: Option<&str>,
) -> Option<(String, Option<String>)> {
    let clean = |v: Option<&str>| v.map(str::trim).filter(|s| !s.is_empty()).map(String::from);
    if let Some(email) = clean(own_email).filter(|e| e.contains('@')) {
        return Some((email, clean(own_name)));
    }
    clean(store_email).filter(|e| e.contains('@')).map(|e| (e, clean(store_name)))
}

fn sender(email: &str, name: Option<&str>) -> String {
    let clean = |s: &str| s.chars().filter(|c| !c.is_control() && !matches!(c, '<' | '>' | '"')).collect::<String>();
    match name.map(clean).filter(|n| !n.trim().is_empty()) {
        Some(n) => format!("{} <{}>", n.trim(), clean(email).trim()),
        None => clean(email).trim().to_string(),
    }
}

/// What to tell the owner for each answer of SES. The message itself is never repeated: it can
/// hold sign-in codes and reset links.
fn explain(status: u16, body: &[u8]) -> String {
    let parsed = serde_json::from_slice::<Value>(body).ok();
    let kind = parsed
        .as_ref()
        .and_then(|v| v.get("__type").or_else(|| v.get("Type")).and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    let detail = parsed
        .as_ref()
        .and_then(|v| v.get("message").or_else(|| v.get("Message")).and_then(Value::as_str))
        .map(|m| m.chars().take(200).collect::<String>());
    match status {
        401 | 403 => "SES refused the access keys. Check the keys, the region and that the IAM user may send e-mail.".to_string(),
        400 if kind.contains("MessageRejected") => {
            format!("SES rejected the message{}", detail.map(|d| format!(": {d}")).unwrap_or_default())
        }
        400 | 404 => format!("SES rejected the request{}", detail.map(|d| format!(": {d}")).unwrap_or_default()),
        429 => "SES is limiting requests or your sending quota is used up. Try again later.".to_string(),
        500..=599 => "SES is unavailable right now. Try again later.".to_string(),
        other => format!("SES answered with HTTP {other}"),
    }
}

#[plugin_fn]
pub fn send_email(Json(input): Json<Input>) -> FnResult<Json<Output>> {
    let cfg = &input.config;
    let (Some(key_id), Some(secret)) = (
        cfg.access_key_id.as_deref().map(str::trim).filter(|v| !v.is_empty()),
        cfg.secret_access_key.as_deref().map(str::trim).filter(|v| !v.is_empty()),
    ) else {
        return fail("The SES access keys are not set.");
    };
    let region = cfg.region.as_deref().map(str::trim).unwrap_or("us-east-1");
    if !valid_region(region) {
        return fail("The AWS region is not valid. Example: us-east-1.");
    }
    let Some((from_email, from_name)) = pick_sender(
        input.config.from_email.as_deref(),
        input.config.from_name.as_deref(),
        input.from_email.as_deref(),
        input.from_name.as_deref(),
    ) else {
        return fail("Set the sender e-mail in this plugin's settings or in the store's e-mail settings.");
    };

    let mut message_body = json!({ "Text": { "Data": input.text, "Charset": "UTF-8" } });
    if let Some(html) = input.html.as_deref().filter(|h| !h.trim().is_empty()) {
        message_body["Html"] = json!({ "Data": html, "Charset": "UTF-8" });
    }
    let body = json!({
        "FromEmailAddress": sender(&from_email, from_name.as_deref()),
        "Destination": { "ToAddresses": [input.to] },
        "Content": { "Simple": {
            "Subject": { "Data": input.subject, "Charset": "UTF-8" },
            "Body": message_body
        } }
    })
    .to_string()
    .into_bytes();

    let host = format!("email.{region}.amazonaws.com");
    let path = "/v2/email/outbound-emails";
    let signing = Signing {
        access_key_id: key_id,
        secret_access_key: secret,
        region,
        service: "ses",
        amz_date: &input.amz_date,
        date_stamp: &input.date_stamp,
    };
    let auth = authorization(
        &signing,
        "POST",
        path,
        "",
        &[("content-type", "application/json"), ("host", &host), ("x-amz-date", &input.amz_date)],
        &body,
    );
    let req = HttpRequest::new(format!("https://{host}{path}"))
        .with_method("POST")
        .with_header("Content-Type", "application/json")
        .with_header("X-Amz-Date", &input.amz_date)
        .with_header("Authorization", auth);
    let res = match http::request::<Vec<u8>>(&req, Some(body)) {
        Ok(res) => res,
        Err(_) => return fail("Could not reach SES. Check the region and the store's network access."),
    };
    if res.status_code() >= 300 {
        return fail(&explain(res.status_code(), &res.body()));
    }
    Ok(Json(Output { ok: true, error: None }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The "get-vanilla" example of the AWS Signature Version 4 test suite.
    #[test]
    fn signature_matches_the_aws_test_vector() {
        let s = Signing {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "service",
            amz_date: "20150830T123600Z",
            date_stamp: "20150830",
        };
        let auth = authorization(&s, "GET", "/", "", &[("host", "example.amazonaws.com"), ("x-amz-date", "20150830T123600Z")], b"");
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }


    #[test]
    fn plugin_sender_wins_and_store_sender_is_the_fallback() {
        assert_eq!(
            pick_sender(Some("a@x.com"), Some("A"), Some("b@x.com"), Some("B")),
            Some(("a@x.com".to_string(), Some("A".to_string())))
        );
        assert_eq!(
            pick_sender(Some("  "), None, Some("b@x.com"), Some("B")),
            Some(("b@x.com".to_string(), Some("B".to_string())))
        );
        assert_eq!(pick_sender(None, None, None, None), None);
        assert_eq!(pick_sender(Some("nope"), None, Some("also nope"), None), None);
    }
    #[test]
    fn region_cannot_change_the_host() {
        assert!(valid_region("sa-east-1"));
        assert!(!valid_region("us-east-1.evil.com"));
        assert!(!valid_region("us-east-1/../"));
        assert!(!valid_region(""));
    }

    #[test]
    fn errors_are_clear_and_do_not_echo_the_message() {
        assert!(explain(403, b"{}").contains("access keys"));
        assert!(explain(400, br#"{"__type":"MessageRejected","message":"Email address is not verified."}"#).contains("not verified"));
        assert!(explain(503, b"").contains("unavailable"));
        assert!(!explain(500, b"code 123456").contains("123456"));
    }
}
