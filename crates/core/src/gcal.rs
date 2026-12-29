//! Google Calendar REST v3 models, RFC 3339 conversion, and OAuth 2.0 PKCE helpers.
//! Pure Rust with zero external crypto dependencies so `smooth.exe` stays small.
use crate::date::{Date, DAY};
use crate::ics::meeting;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SCOPES: &str = "https://www.googleapis.com/auth/calendar.events https://www.googleapis.com/auth/calendar.calendarlist.readonly";

/// User-supplied Google Cloud Desktop OAuth client credentials (stored only in DPAPI-sealed storage).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
}

/// DPAPI-sealed OAuth client + tokens stored in `%LOCALAPPDATA%\Smooth\gcal.sealed`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GcalVault {
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub expires_at_utc: i64,
}

/// DPAPI-sealed offline cache of Google Calendars and synced events.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GcalCache {
    #[serde(default)]
    pub calendars: Vec<GcalCalendar>,
    #[serde(default)]
    pub events: Vec<GcalEvent>,
}

/// Metadata for a Google Calendar in the user's account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcalCalendar {
    pub id: String,
    pub summary: String,
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub writable: bool,
    #[serde(default)]
    pub color: Option<String>,
}

/// A synced Google Calendar event cached locally (times are local seconds).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcalEvent {
    pub id: String,
    pub calendar_id: String,
    pub title: String,
    #[serde(default)]
    pub place: String,
    #[serde(default)]
    pub notes: String,
    pub start: i64,
    pub end: i64,
    #[serde(default)]
    pub all_day: bool,
    #[serde(default)]
    pub link: Option<String>,
    #[serde(default)]
    pub html_link: Option<String>,
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub writable: bool,
}

/// Editable fields used when creating or updating a local or Google Calendar event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventDraft {
    pub title: String,
    pub day: Date,
    /// Minutes after midnight (`None` for all-day events).
    pub start_min: Option<i64>,
    /// Duration in minutes (`1440` for single all-day events).
    pub duration_min: i64,
    pub place: String,
    pub notes: String,
}

/// FIPS 180-4 SHA-256 implementation (no external crate needed).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// RFC 4648 URL-safe base64 without padding.
pub fn base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

/// RFC 7636 PKCE S256 challenge derived from a high-entropy verifier string.
pub fn pkce_challenge(verifier: &str) -> String {
    base64url(&sha256(verifier.as_bytes()))
}

/// RFC 3986 percent-encoding for path segments and form values.
pub fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}
fn hex_upper(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        _ => (b'A' + (n - 10)) as char,
    }
}
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b[i]);
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v))).collect::<Vec<_>>().join("&")
}

/// Parses query parameters from an HTTP request line such as `GET /callback?code=a&state=b HTTP/1.1`.
pub fn parse_query_params(request_line: &str) -> Vec<(String, String)> {
    let target = request_line.split_whitespace().nth(1).unwrap_or("");
    let Some((_, query)) = target.split_once('?') else { return vec![] };
    let query = query.split('#').next().unwrap_or(query);
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (pct_decode(k), pct_decode(v)),
            None => (pct_decode(pair), String::new()),
        })
        .collect()
}

/// Constant-time string comparison for OAuth `state` validation.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = a.len() ^ b.len();
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

/// Accepts Google Cloud Console's `installed` JSON, `web` JSON, or a flat `{client_id, client_secret}` object.
pub fn parse_client_json(json: &str) -> Result<OAuthClient, String> {
    let v: Value = serde_json::from_str(json).map_err(|_| "Invalid JSON file".to_string())?;
    let obj = v.get("installed").or_else(|| v.get("web")).unwrap_or(&v);
    let client_id = obj.get("client_id").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let client_secret = obj.get("client_secret").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if client_id.is_empty() || client_id.contains(char::is_whitespace) {
        return Err("Missing valid client_id in JSON".to_string());
    }
    Ok(OAuthClient { client_id, client_secret })
}

/// Displays a redacted identifier hint without revealing secrets.
pub fn masked_client_id(id: &str) -> String {
    let id = id.trim();
    if id.is_empty() {
        return String::new();
    }
    let head: String = id.chars().take(8).collect();
    if let Some((_, suffix)) = id.split_once('.') {
        format!("{head}…{suffix}")
    } else if id.chars().count() > 12 {
        let tail: String = id.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
        format!("{head}…{tail}")
    } else {
        head
    }
}

/// Builds the Google OAuth 2.0 authorization URL with PKCE S256 and offline refresh access.
pub fn auth_url(client_id: &str, redirect_uri: &str, state: &str, challenge: &str) -> String {
    let query = form_encode(&[
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("scope", SCOPES),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("state", state),
        ("access_type", "offline"),
        ("prompt", "consent"),
    ]);
    format!("https://accounts.google.com/o/oauth2/v2/auth?{query}")
}

/// Parses an RFC 3339 timestamp (`Z`, `±HH:MM`, optional fractional seconds) into UTC seconds since 1970-01-01.
pub fn parse_rfc3339_utc(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 19 {
        return None;
    }
    let (date_str, rest) = s.split_once(['T', 't', ' '])?;
    let date = Date::parse(date_str)?;
    let bytes = rest.as_bytes();
    if bytes.len() < 8 || bytes[2] != b':' || bytes[5] != b':' {
        return None;
    }
    let h: i64 = rest.get(0..2)?.parse().ok()?;
    let m: i64 = rest.get(3..5)?.parse().ok()?;
    let sec: i64 = rest.get(6..8)?.parse().ok()?;
    if h >= 24 || m >= 60 || sec >= 60 {
        return None;
    }
    let mut tz = &rest[8..];
    if let Some(after_dot) = tz.strip_prefix('.') {
        let frac = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        tz = &after_dot[frac..];
    }
    let offset = if tz.eq_ignore_ascii_case("Z") {
        0
    } else {
        let sign_rest = tz.strip_prefix('+').or_else(|| tz.strip_prefix('-'))?;
        let sign = if tz.starts_with('-') { -1i64 } else { 1i64 };
        if sign_rest.len() == 5 && sign_rest.as_bytes()[2] == b':' {
            let oh: i64 = sign_rest[0..2].parse().ok()?;
            let om: i64 = sign_rest[3..5].parse().ok()?;
            if oh >= 24 || om >= 60 {
                return None;
            }
            sign * (oh * 3600 + om * 60)
        } else if sign_rest.len() == 4 && sign_rest.bytes().all(|b| b.is_ascii_digit()) {
            let oh: i64 = sign_rest[0..2].parse().ok()?;
            let om: i64 = sign_rest[2..4].parse().ok()?;
            if oh >= 24 || om >= 60 {
                return None;
            }
            sign * (oh * 3600 + om * 60)
        } else {
            return None;
        }
    };
    Some(date.days() * DAY + h * 3600 + m * 60 + sec - offset)
}

/// Formats local seconds and UTC offset (local − UTC, in seconds) as RFC 3339.
pub fn format_rfc3339_local(local_secs: i64, offset_secs: i64) -> String {
    let d = Date::of(local_secs);
    let secs = local_secs.rem_euclid(DAY);
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if offset_secs == 0 {
        format!("{:04}-{:02}-{:02}T{h:02}:{m:02}:{s:02}Z", d.y, d.m, d.d)
    } else {
        let sign = if offset_secs < 0 { '-' } else { '+' };
        let abs = offset_secs.abs();
        let (oh, om) = (abs / 3600, abs / 60 % 60);
        format!("{:04}-{:02}-{:02}T{h:02}:{m:02}:{s:02}{sign}{oh:02}:{om:02}", d.y, d.m, d.d)
    }
}

/// Parses Google Calendar `calendarList` JSON. Primary calendar is sorted first.
pub fn parse_calendars_response(json: &str) -> Result<Vec<GcalCalendar>, String> {
    let v: Value = serde_json::from_str(json).map_err(|_| "Invalid calendar list response".to_string())?;
    let mut out = vec![];
    for item in v.get("items").and_then(Value::as_array).into_iter().flatten() {
        if item.get("deleted").and_then(Value::as_bool) == Some(true) || item.get("hidden").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(id) = item.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else { continue };
        let summary = item.get("summaryOverride").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).or_else(|| item.get("summary").and_then(Value::as_str)).unwrap_or(id).to_string();
        let primary = item.get("primary").and_then(Value::as_bool).unwrap_or(false);
        let role = item.get("accessRole").and_then(Value::as_str).unwrap_or("");
        let writable = matches!(role, "owner" | "writer");
        let color = item.get("backgroundColor").and_then(Value::as_str).map(String::from);
        out.push(GcalCalendar { id: id.to_string(), summary, primary, writable, color });
    }
    out.sort_by(|a, b| b.primary.cmp(&a.primary).then_with(|| a.summary.to_lowercase().cmp(&b.summary.to_lowercase())));
    Ok(out)
}

fn event_video_link(item: &Value, place: &str, notes: &str) -> Option<String> {
    if let Some(u) = item.get("hangoutLink").and_then(Value::as_str).filter(|u| u.starts_with("https://")) {
        return Some(u.to_string());
    }
    if let Some(eps) = item.get("conferenceData").and_then(|c| c.get("entryPoints")).and_then(Value::as_array) {
        for ep in eps {
            if ep.get("entryPointType").and_then(Value::as_str) == Some("video") {
                if let Some(u) = ep.get("uri").and_then(Value::as_str).filter(|u| u.starts_with("https://")) {
                    return Some(u.to_string());
                }
            }
        }
    }
    meeting(place).or_else(|| meeting(notes)).map(String::from)
}

/// Parses one Google Calendar event JSON item into a local-time `GcalEvent`.
pub fn parse_event_item(item: &Value, calendar_id: &str, writable: bool, to_local: &dyn Fn(i64) -> i64) -> Option<GcalEvent> {
    if item.get("status").and_then(Value::as_str) == Some("cancelled") {
        return None;
    }
    let id = item.get("id").and_then(Value::as_str).filter(|s| !s.is_empty())?.to_string();
    let title = item.get("summary").and_then(Value::as_str).unwrap_or("(No title)").trim().to_string();
    let place = item.get("location").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let notes = item.get("description").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let start_obj = item.get("start")?;
    let end_obj = item.get("end");
    let (start, end, all_day) = if let Some(d_str) = start_obj.get("date").and_then(Value::as_str) {
        let s_date = Date::parse(d_str)?;
        let e_date = end_obj.and_then(|e| e.get("date")).and_then(Value::as_str).and_then(Date::parse).unwrap_or_else(|| s_date.add(1));
        (s_date.at(0), e_date.at(0).max(s_date.add(1).at(0)), true)
    } else {
        let dt_str = start_obj.get("dateTime").and_then(Value::as_str)?;
        let s_utc = parse_rfc3339_utc(dt_str)?;
        let e_utc = end_obj.and_then(|e| e.get("dateTime")).and_then(Value::as_str).and_then(parse_rfc3339_utc).unwrap_or(s_utc + 3600);
        let s_loc = to_local(s_utc);
        let e_loc = to_local(e_utc).max(s_loc + 60);
        (s_loc, e_loc, false)
    };
    let link = event_video_link(item, &place, &notes);
    let html_link = item.get("htmlLink").and_then(Value::as_str).filter(|u| u.starts_with("https://")).map(String::from);
    let etag = item.get("etag").and_then(Value::as_str).unwrap_or("").to_string();
    Some(GcalEvent { id, calendar_id: calendar_id.to_string(), title, place, notes, start, end, all_day, link, html_link, etag, writable })
}

/// Parses a page of Google Calendar events JSON, returning `(events, next_page_token)`.
pub fn parse_events_response(json: &str, calendar_id: &str, writable: bool, to_local: &dyn Fn(i64) -> i64) -> Result<(Vec<GcalEvent>, Option<String>), String> {
    let v: Value = serde_json::from_str(json).map_err(|_| "Invalid events response".to_string())?;
    let mut out = vec![];
    for item in v.get("items").and_then(Value::as_array).into_iter().flatten() {
        if let Some(ev) = parse_event_item(item, calendar_id, writable, to_local) {
            out.push(ev);
        }
    }
    let next = v.get("nextPageToken").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from);
    Ok((out, next))
}

/// Builds the JSON payload for Google Calendar `POST /events` or `PATCH /events/{id}`.
pub fn build_event_payload(draft: &EventDraft, offset_secs_at: &dyn Fn(i64) -> i64) -> Value {
    let (start, end) = match draft.start_min {
        None => {
            let days = (draft.duration_min / 1440).max(1);
            (json!({ "date": draft.day.key() }), json!({ "date": draft.day.add(days).key() }))
        }
        Some(min) => {
            let s_loc = draft.day.at(min.clamp(0, 1439));
            let e_loc = s_loc + draft.duration_min.max(15) * 60;
            (json!({ "dateTime": format_rfc3339_local(s_loc, offset_secs_at(s_loc)) }), json!({ "dateTime": format_rfc3339_local(e_loc, offset_secs_at(e_loc)) }))
        }
    };
    json!({
        "summary": draft.title.trim(),
        "location": draft.place.trim(),
        "description": draft.notes.trim(),
        "start": start,
        "end": end,
    })
}

/// Formats an event's time range for the inline editor input field.
pub fn format_time_input(start: i64, end: i64, all_day: bool) -> String {
    if all_day {
        return String::new();
    }
    let s = start.rem_euclid(DAY) / 60;
    let sh = s / 60;
    let sm = s % 60;
    if end <= start {
        format!("{sh:02}:{sm:02}")
    } else {
        let dur_min = (end - start) / 60;
        let e = s + dur_min.clamp(15, 24 * 60);
        let eh = (e / 60) % 24;
        let em = e % 60;
        format!("{sh:02}:{sm:02} - {eh:02}:{em:02}")
    }
}

fn parse_clock_token(s: &str) -> Option<i64> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let (body, pm) = if let Some(b) = s.strip_suffix("pm") {
        (b.trim(), Some(true))
    } else if let Some(b) = s.strip_suffix("am") {
        (b.trim(), Some(false))
    } else {
        (s.as_str(), None)
    };
    let (h, m) = match body.split_once(':') {
        Some((hs, ms)) => (hs.trim().parse::<i64>().ok()?, ms.trim().parse::<i64>().ok()?),
        None if pm.is_some() => (body.parse::<i64>().ok()?, 0),
        None => return None,
    };
    if m >= 60 {
        return None;
    }
    let h = match pm {
        Some(true) if (1..=12).contains(&h) => h % 12 + 12,
        Some(false) if (1..=12).contains(&h) => h % 12,
        None if (0..=23).contains(&h) => h,
        _ => return None,
    };
    Some(h * 60 + m)
}

/// Parses an inline editor time string such as `""`, `"all day"`, `"14:30"`, `"2:30pm"`,
/// `"14:30 - 16:00"`, `"2pm-3:30pm"`, `"14:30–15:15"`, or `"9:00 45m"`.
/// Returns `Some((start_minutes, duration_minutes))`.
pub fn parse_time_input(s: &str) -> Option<(Option<i64>, i64)> {
    let t = s.trim();
    if t.is_empty() || matches!(t.to_ascii_lowercase().as_str(), "all day" | "all-day" | "allday") {
        return Some((None, 1440));
    }
    if let Some((left, right)) = t.split_once(" - ").or_else(|| t.split_once('–')).or_else(|| t.split_once('-')) {
        let start = parse_clock_token(left)?;
        let end = parse_clock_token(right)?;
        let dur = if end > start { end - start } else { (end + 1440) - start };
        return Some((Some(start), dur.max(15)));
    }
    if let Some((left, right)) = t.split_once(' ') {
        let r = right.trim().to_ascii_lowercase();
        if let Some(mins) = r.strip_suffix('m').and_then(|n| n.parse::<i64>().ok()) {
            let start = parse_clock_token(left)?;
            return Some((Some(start), mins.max(15)));
        }
        if let Some(hrs) = r.strip_suffix('h').and_then(|n| n.parse::<i64>().ok()) {
            let start = parse_clock_token(left)?;
            return Some((Some(start), (hrs * 60).max(15)));
        }
    }
    let start = parse_clock_token(t)?;
    Some((Some(start), 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha256_matches_fips_vectors() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    #[test]
    fn pkce_matches_rfc7636_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(pkce_challenge(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
    }

    #[test]
    fn encoding_and_query_parsing_handle_special_chars() {
        assert_eq!(pct_encode("me@gmail.com"), "me%40gmail.com");
        assert_eq!(form_encode(&[("a", "1 2"), ("b", "x+y")]), "a=1%202&b=x%2By");
        let params = parse_query_params("GET /callback?code=4%2Fabc&state=s_1%202 HTTP/1.1");
        assert_eq!(params, vec![("code".into(), "4/abc".into()), ("state".into(), "s_1 2".into())]);
        assert!(ct_eq("secret-state", "secret-state"));
        assert!(!ct_eq("secret-state", "secret-statx"));
        assert!(!ct_eq("short", "longer"));
    }

    #[test]
    fn client_json_supports_installed_web_and_flat() {
        let installed = r#"{"installed":{"client_id":"123456789.apps.googleusercontent.com","client_secret":"sec-1"}}"#;
        let c = parse_client_json(installed).unwrap();
        assert_eq!(c.client_id, "123456789.apps.googleusercontent.com");
        assert_eq!(c.client_secret, "sec-1");
        assert_eq!(masked_client_id(&c.client_id), "12345678…apps.googleusercontent.com");

        let web = r#"{"web":{"client_id":"abc.apps.googleusercontent.com"}}"#;
        assert_eq!(parse_client_json(web).unwrap().client_secret, "");

        let flat = r#"{"client_id":"my-id","client_secret":"my-sec"}"#;
        assert_eq!(parse_client_json(flat).unwrap().client_id, "my-id");

        assert!(parse_client_json(r#"{"installed":{}}"#).is_err());
        assert!(parse_client_json("not json").is_err());
    }

    #[test]
    fn rfc3339_round_trips_and_handles_offsets() {
        let z = parse_rfc3339_utc("2026-12-29T14:30:00Z").unwrap();
        assert_eq!(format_rfc3339_local(z, 0), "2026-12-29T14:30:00Z");
        let plus2 = parse_rfc3339_utc("2026-12-29T16:30:00.250+02:00").unwrap();
        assert_eq!(z, plus2);
        let minus5 = parse_rfc3339_utc("2026-12-29T09:30:00-05:00").unwrap();
        assert_eq!(z, minus5);
        assert_eq!(format_rfc3339_local(z + 7200, 7200), "2026-12-29T16:30:00+02:00");
        assert_eq!(format_rfc3339_local(z - 18000, -18000), "2026-12-29T09:30:00-05:00");
        assert!(parse_rfc3339_utc("2026-13-01T00:00:00Z").is_none());
    }

    #[test]
    fn parses_calendars_and_events_and_builds_payloads() {
        let cals_json = r#"{
            "items": [
                {"id": "work", "summary": "Work", "accessRole": "writer"},
                {"id": "ro", "summary": "Holidays", "accessRole": "reader"},
                {"id": "del", "summary": "Old", "deleted": true},
                {"id": "p", "summary": "Personal", "primary": true, "accessRole": "owner"}
            ]
        }"#;
        let cals = parse_calendars_response(cals_json).unwrap();
        assert_eq!(cals.iter().map(|c| (c.id.as_str(), c.primary, c.writable)).collect::<Vec<_>>(), vec![("p", true, true), ("ro", false, false), ("work", false, true)]);

        let ev_json = r#"{
            "nextPageToken": "tok2",
            "items": [
                {"id": "c1", "status": "cancelled"},
                {
                    "id": "e1",
                    "summary": "Standup",
                    "location": "Room A",
                    "description": "Notes",
                    "hangoutLink": "https://meet.google.com/abc-defg-hij",
                    "start": {"dateTime": "2026-12-29T10:00:00Z"},
                    "end": {"dateTime": "2026-12-29T10:30:00Z"}
                },
                {
                    "id": "e2",
                    "summary": "Offsite",
                    "start": {"date": "2026-12-30"},
                    "end": {"date": "2027-01-01"}
                }
            ]
        }"#;
        let (evs, next) = parse_events_response(ev_json, "p", true, &|u| u + 7200).unwrap();
        assert_eq!(next.as_deref(), Some("tok2"));
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].title, "Standup");
        assert_eq!(evs[0].start, Date::new(2026, 12, 29).at(12 * 60));
        assert_eq!(evs[0].end, Date::new(2026, 12, 29).at(12 * 60 + 30));
        assert_eq!(evs[0].link.as_deref(), Some("https://meet.google.com/abc-defg-hij"));
        assert!(evs[1].all_day);
        assert_eq!(evs[1].start, Date::new(2026, 12, 30).at(0));
        assert_eq!(evs[1].end, Date::new(2027, 1, 1).at(0));

        let payload =
            build_event_payload(&EventDraft { title: "Dentist".into(), day: Date::new(2026, 12, 29), start_min: Some(15 * 60), duration_min: 45, place: "Clinic".into(), notes: "".into() }, &|_| 7200);
        assert_eq!(payload["summary"], "Dentist");
        assert_eq!(payload["start"]["dateTime"], "2026-12-29T15:00:00+02:00");
        assert_eq!(payload["end"]["dateTime"], "2026-12-29T15:45:00+02:00");

        let allday = build_event_payload(&EventDraft { title: "Holiday".into(), day: Date::new(2026, 12, 30), start_min: None, duration_min: 1440, place: "".into(), notes: "".into() }, &|_| 0);
        assert_eq!(allday["start"]["date"], "2026-12-30");
        assert_eq!(allday["end"]["date"], "2026-12-31");
    }

    #[test]
    fn parses_and_formats_time_inputs() {
        assert_eq!(parse_time_input(""), Some((None, 1440)));
        assert_eq!(parse_time_input("all day"), Some((None, 1440)));
        assert_eq!(parse_time_input("14:30"), Some((Some(870), 60)));
        assert_eq!(parse_time_input("2:30pm"), Some((Some(870), 60)));
        assert_eq!(parse_time_input("14:30 - 16:00"), Some((Some(870), 90)));
        assert_eq!(parse_time_input("2pm-3:30pm"), Some((Some(840), 90)));
        assert_eq!(parse_time_input("14:30–15:15"), Some((Some(870), 45)));
        assert_eq!(parse_time_input("9:00 45m"), Some((Some(540), 45)));
        assert_eq!(parse_time_input("9:00 2h"), Some((Some(540), 120)));
        assert!(parse_time_input("not a time").is_none());

        let d = Date::new(2026, 12, 29);
        assert_eq!(format_time_input(d.at(0), d.at(1440), true), "");
        assert_eq!(format_time_input(d.at(870), d.at(870), false), "14:30");
        assert_eq!(format_time_input(d.at(870), d.at(960), false), "14:30 - 16:00");
    }
}
