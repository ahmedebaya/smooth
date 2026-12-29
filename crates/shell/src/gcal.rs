//! DPAPI-sealed Google Calendar OAuth 2.0 PKCE client and two-way sync engine.
//!
//! Privacy & security design:
//! - Zero developer client secrets embedded in the binary or repository.
//! - Users supply their own Google Cloud Desktop OAuth client JSON file.
//! - Client credentials and tokens live exclusively in `%LOCALAPPDATA%\Smooth\gcal.sealed`,
//!   encrypted with Windows DPAPI (`smooth_platform::vault`). Never written to `config.toml` or exported.
//! - Offline event cache lives in `%LOCALAPPDATA%\Smooth\gcal-cache.sealed` (DPAPI-encrypted too).
//! - Direct HTTPS (`WINHTTP_FLAG_SECURE`) to Google APIs only — zero proxy server or telemetry.
use crate::jobs::{Link, Msg};
use serde_json::Value;
use smooth_core::date::Date;
use smooth_core::gcal::{
    auth_url, base64url, build_event_payload, ct_eq, form_encode, masked_client_id, parse_calendars_response, parse_client_json, parse_event_item, parse_events_response, parse_query_params,
    pct_encode, pkce_challenge, EventDraft, GcalCache, GcalCalendar, GcalEvent, GcalVault,
};
use smooth_core::store::{write_atomic, OwnEvent};
use smooth_platform as os;
use smooth_platform::util::{data_dir, local_now, local_offset_at, now, random_bytes, thread, to_local};
use smooth_platform::vault;
use smooth_platform::web;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

const VAULT_FILE: &str = "gcal.sealed";
const CACHE_FILE: &str = "gcal-cache.sealed";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";
const API_BASE: &str = "https://www.googleapis.com/calendar/v3";
const MAX_BODY: usize = 16 << 20;
const MAX_PAGES: usize = 10;

static AUTH_TURN: AtomicU64 = AtomicU64::new(0);
static SYNC_TURN: AtomicU64 = AtomicU64::new(0);

/// Safe public status shown in UI (never contains secrets or tokens).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcalStatus {
    pub has_client: bool,
    pub client_hint: String,
    pub connected: bool,
    pub connecting: bool,
    pub syncing: bool,
    pub last_sync: Option<i64>,
    pub error: Option<String>,
}

/// Delta returned by create/update/delete calls so the UI updates immediately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GcalChange {
    Created(Box<GcalEvent>),
    Updated(Box<GcalEvent>),
    Deleted { calendar_id: String, event_id: String },
}

fn vault_path() -> PathBuf {
    data_dir().join(VAULT_FILE)
}
fn cache_path() -> PathBuf {
    data_dir().join(CACHE_FILE)
}

fn read_vault() -> Option<GcalVault> {
    let bytes = vault::read(vault_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}
fn write_vault(v: &GcalVault) -> Result<(), String> {
    let plain = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    let sealed = vault::seal(plain);
    write_atomic(&vault_path(), &sealed).map_err(|e| e.to_string())
}

pub fn load_cache() -> GcalCache {
    let Ok(bytes) = vault::read(cache_path()) else { return GcalCache::default() };
    serde_json::from_slice(&bytes).unwrap_or_default()
}
pub fn save_cache(calendars: &[GcalCalendar], events: &[GcalEvent]) {
    if let Ok(plain) = serde_json::to_vec(&GcalCache { calendars: calendars.to_vec(), events: events.to_vec() }) {
        let _ = write_atomic(&cache_path(), &vault::seal(plain));
    }
}

pub fn status() -> GcalStatus {
    match read_vault() {
        Some(v) if !v.client_id.trim().is_empty() => {
            GcalStatus { has_client: true, client_hint: masked_client_id(&v.client_id), connected: !v.refresh_token.trim().is_empty(), ..GcalStatus::default() }
        }
        _ => GcalStatus::default(),
    }
}

pub fn sync_turn_counts(turn: u64) -> bool {
    SYNC_TURN.load(SeqCst) == turn
}

pub fn cancel_connect() {
    AUTH_TURN.fetch_add(1, SeqCst);
}

/// Lets the user choose their Google Cloud Desktop OAuth JSON file and stores it DPAPI-sealed.
pub fn import_json(link: &Link) {
    let link = link.clone();
    thread("gcal-import", move || {
        let Some(path) = crate::pick::json() else { return };
        let res = (|| -> Result<String, String> {
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let client = parse_client_json(&text)?;
            let mut v = read_vault().unwrap_or_default();
            if v.client_id != client.client_id {
                v.refresh_token.clear();
                v.access_token.clear();
                v.expires_at_utc = 0;
            }
            v.client_id = client.client_id.clone();
            v.client_secret = client.client_secret;
            write_vault(&v)?;
            Ok(masked_client_id(&client.client_id))
        })();
        link.send(Msg::GcalClientImported(res));
    });
}

fn api_error(status: u32, body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if let Some(msg) = v.get("error").and_then(|e| e.get("message").or(Some(e))).and_then(Value::as_str) {
            return format!("HTTP {status}: {msg}");
        }
        if let Some(desc) = v.get("error_description").and_then(Value::as_str) {
            return format!("HTTP {status}: {desc}");
        }
    }
    format!("HTTP {status}")
}

fn form_post(url: &str, pairs: &[(&str, &str)]) -> Result<web::Response, String> {
    let encoded = form_encode(pairs);
    let headers = [("Content-Type", "application/x-www-form-urlencoded")];
    web::request("POST", url, &headers, Some(encoded.as_bytes()), MAX_BODY).map_err(|e| e.message())
}

fn ensure_token(v: &mut GcalVault) -> Result<String, String> {
    if v.client_id.trim().is_empty() || v.refresh_token.trim().is_empty() {
        return Err("Not connected to Google Calendar".into());
    }
    if !v.access_token.is_empty() && v.expires_at_utc > now() + 60 {
        return Ok(v.access_token.clone());
    }
    let mut params = vec![("client_id", v.client_id.as_str()), ("refresh_token", v.refresh_token.as_str()), ("grant_type", "refresh_token")];
    if !v.client_secret.is_empty() {
        params.push(("client_secret", v.client_secret.as_str()));
    }
    let resp = form_post(TOKEN_URL, &params)?;
    if resp.status != 200 {
        let text = String::from_utf8_lossy(&resp.body);
        if text.contains("invalid_grant") {
            v.refresh_token.clear();
            v.access_token.clear();
            v.expires_at_utc = 0;
            let _ = write_vault(v);
            return Err("Google sign-in expired. Please connect again.".into());
        }
        return Err(api_error(resp.status, &resp.body));
    }
    let json: Value = serde_json::from_slice(&resp.body).map_err(|_| "Invalid token response".to_string())?;
    let token = json.get("access_token").and_then(Value::as_str).ok_or("Missing access_token")?.to_string();
    let expires_in = json.get("expires_in").and_then(Value::as_i64).unwrap_or(3600);
    if let Some(rt) = json.get("refresh_token").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        v.refresh_token = rt.to_string();
    }
    v.access_token = token.clone();
    v.expires_at_utc = now() + expires_in;
    write_vault(v)?;
    Ok(token)
}

fn authed_json(method: &str, url: &str, body: Option<&Value>) -> Result<web::Response, String> {
    let mut v = read_vault().ok_or("Not connected to Google Calendar")?;
    let payload = body.map(|val| serde_json::to_vec(val).unwrap_or_default());
    for attempt in 0..2 {
        let token = ensure_token(&mut v)?;
        let auth = format!("Bearer {token}");
        let mut headers = vec![("Authorization", auth.as_str())];
        if payload.is_some() {
            headers.push(("Content-Type", "application/json; charset=utf-8"));
        }
        let resp = web::request(method, url, &headers, payload.as_deref(), MAX_BODY).map_err(|e| e.message())?;
        if resp.status == 401 && attempt == 0 {
            v.access_token.clear();
            v.expires_at_utc = 0;
            continue;
        }
        return Ok(resp);
    }
    Err("Google authorization failed".into())
}

fn reply_html(stream: &mut std::net::TcpStream, ok: bool, msg: &str) {
    let status = if ok { "200 OK" } else { "400 Bad Request" };
    let body = format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>Smooth</title></head>\
         <body style='font-family:system-ui,sans-serif;background:#111;color:#eee;display:grid;place-items:center;height:100vh;margin:0'>\
         <div style='text-align:center;max-width:420px;padding:24px'><h2>{msg}</h2><p style='opacity:.7'>You can close this browser tab.</p></div></body></html>"
    );
    let resp = format!("HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// Runs RFC 8252 loopback OAuth 2.0 + PKCE S256 sign-in in the user's browser.
pub fn connect(link: &Link) {
    let turn = AUTH_TURN.fetch_add(1, SeqCst) + 1;
    let link = link.clone();
    thread("gcal-auth", move || {
        let res = (|| -> Result<(), String> {
            let mut v = read_vault().filter(|x| !x.client_id.trim().is_empty()).ok_or("Import a Google OAuth client JSON file first")?;
            let verifier = base64url(&random_bytes(32).map_err(|e| e.message())?);
            let state = base64url(&random_bytes(24).map_err(|e| e.message())?);
            let challenge = pkce_challenge(&verifier);

            let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let redirect_uri = format!("http://127.0.0.1:{port}/callback");
            let url = auth_url(&v.client_id, &redirect_uri, &state, &challenge);
            os::util::open(&url);

            let deadline = Instant::now() + Duration::from_secs(180);
            let code = loop {
                if AUTH_TURN.load(SeqCst) != turn {
                    return Err("Sign-in cancelled".into());
                }
                if Instant::now() > deadline {
                    return Err("Sign-in timed out".into());
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first = req.lines().next().unwrap_or("");
                        if first.contains("favicon.ico") {
                            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                            continue;
                        }
                        let params = parse_query_params(first);
                        let find = |k: &str| params.iter().find(|(pk, _)| pk == k).map(|(_, pv)| pv.as_str());
                        if let Some(err) = find("error") {
                            reply_html(&mut stream, false, "Google sign-in was not completed");
                            return Err(format!("OAuth error: {err}"));
                        }
                        let Some(returned_state) = find("state") else {
                            reply_html(&mut stream, false, "Invalid callback request");
                            continue;
                        };
                        if !ct_eq(returned_state, &state) {
                            reply_html(&mut stream, false, "Security check failed");
                            return Err("OAuth state mismatch".into());
                        }
                        let Some(code) = find("code").filter(|s| !s.is_empty()) else {
                            reply_html(&mut stream, false, "Missing authorization code");
                            return Err("Missing authorization code".into());
                        };
                        reply_html(&mut stream, true, "Google Calendar connected to Smooth");
                        break code.to_string();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Err(e) => return Err(e.to_string()),
                }
            };
            drop(listener);

            let mut params =
                vec![("code", code.as_str()), ("client_id", v.client_id.as_str()), ("code_verifier", verifier.as_str()), ("redirect_uri", redirect_uri.as_str()), ("grant_type", "authorization_code")];
            if !v.client_secret.is_empty() {
                params.push(("client_secret", v.client_secret.as_str()));
            }
            let resp = form_post(TOKEN_URL, &params)?;
            if resp.status != 200 {
                return Err(api_error(resp.status, &resp.body));
            }
            let json: Value = serde_json::from_slice(&resp.body).map_err(|_| "Invalid token response".to_string())?;
            let access = json.get("access_token").and_then(Value::as_str).ok_or("Missing access_token")?.to_string();
            let expires_in = json.get("expires_in").and_then(Value::as_i64).unwrap_or(3600);
            if let Some(rt) = json.get("refresh_token").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                v.refresh_token = rt.to_string();
            }
            if v.refresh_token.is_empty() {
                return Err("Google did not return a refresh token. Try removing access and reconnecting.".into());
            }
            v.access_token = access;
            v.expires_at_utc = now() + expires_in;
            write_vault(&v)?;
            Ok(())
        })();
        link.send(Msg::GcalAuthDone(res));
    });
}

fn fetch_calendars() -> Result<Vec<GcalCalendar>, String> {
    let url = format!("{API_BASE}/users/me/calendarList?minAccessRole=reader");
    let resp = authed_json("GET", &url, None)?;
    if resp.status != 200 {
        return Err(api_error(resp.status, &resp.body));
    }
    parse_calendars_response(&String::from_utf8_lossy(&resp.body))
}

/// Syncs calendar list and events (-60d .. +370d) from Google Calendar.
pub fn sync(link: &Link, selected_calendars: Vec<String>) {
    let turn = SYNC_TURN.fetch_add(1, SeqCst) + 1;
    let link = link.clone();
    thread("gcal-sync", move || {
        let res = (|| -> Result<(Vec<GcalCalendar>, Vec<GcalEvent>), String> {
            let calendars = fetch_calendars()?;
            let chosen: Vec<&GcalCalendar> = if selected_calendars.is_empty() {
                let primary: Vec<&GcalCalendar> = calendars.iter().filter(|c| c.primary).collect();
                if primary.is_empty() {
                    calendars.first().into_iter().collect()
                } else {
                    primary
                }
            } else {
                calendars.iter().filter(|c| selected_calendars.contains(&c.id)).collect()
            };
            let today = Date::of(local_now());
            let time_min = format!("{}T00:00:00Z", today.add(-60).key());
            let time_max = format!("{}T23:59:59Z", today.add(370).key());
            let mut events = vec![];
            for cal in chosen {
                let cal_seg = pct_encode(&cal.id);
                let mut page_token: Option<String> = None;
                for _ in 0..MAX_PAGES {
                    let mut pairs = vec![("singleEvents", "true"), ("orderBy", "startTime"), ("maxResults", "2500"), ("timeMin", time_min.as_str()), ("timeMax", time_max.as_str())];
                    if let Some(ref pt) = page_token {
                        pairs.push(("pageToken", pt.as_str()));
                    }
                    let url = format!("{API_BASE}/calendars/{cal_seg}/events?{}", form_encode(&pairs));
                    let resp = authed_json("GET", &url, None)?;
                    if resp.status != 200 {
                        return Err(api_error(resp.status, &resp.body));
                    }
                    let (page_evs, next) = parse_events_response(&String::from_utf8_lossy(&resp.body), &cal.id, cal.writable, &to_local)?;
                    events.extend(page_evs);
                    page_token = next;
                    if page_token.is_none() {
                        break;
                    }
                }
            }
            events.sort_by_key(|e| (e.start, e.title.clone()));
            save_cache(&calendars, &events);
            Ok((calendars, events))
        })();
        link.send(Msg::GcalSynced(turn, res));
    });
}

pub fn create_event(link: &Link, calendar_id: String, draft: EventDraft) {
    let link = link.clone();
    thread("gcal-create", move || {
        let res = (|| -> Result<GcalChange, String> {
            let body = build_event_payload(&draft, &local_offset_at);
            let url = format!("{API_BASE}/calendars/{}/events", pct_encode(&calendar_id));
            let resp = authed_json("POST", &url, Some(&body))?;
            if !matches!(resp.status, 200 | 201) {
                return Err(api_error(resp.status, &resp.body));
            }
            let item: Value = serde_json::from_slice(&resp.body).map_err(|_| "Invalid created event response".to_string())?;
            let ev = parse_event_item(&item, &calendar_id, true, &to_local).ok_or("Could not parse created event")?;
            Ok(GcalChange::Created(Box::new(ev)))
        })();
        link.send(Msg::GcalMutated(res));
    });
}

pub fn update_event(link: &Link, calendar_id: String, event_id: String, draft: EventDraft) {
    let link = link.clone();
    thread("gcal-update", move || {
        let res = (|| -> Result<GcalChange, String> {
            let body = build_event_payload(&draft, &local_offset_at);
            let url = format!("{API_BASE}/calendars/{}/events/{}", pct_encode(&calendar_id), pct_encode(&event_id));
            let resp = authed_json("PATCH", &url, Some(&body))?;
            if resp.status != 200 {
                return Err(api_error(resp.status, &resp.body));
            }
            let item: Value = serde_json::from_slice(&resp.body).map_err(|_| "Invalid updated event response".to_string())?;
            let ev = parse_event_item(&item, &calendar_id, true, &to_local).ok_or("Could not parse updated event")?;
            Ok(GcalChange::Updated(Box::new(ev)))
        })();
        link.send(Msg::GcalMutated(res));
    });
}

pub fn delete_event(link: &Link, calendar_id: String, event_id: String) {
    let link = link.clone();
    thread("gcal-delete", move || {
        let res = (|| -> Result<GcalChange, String> {
            let url = format!("{API_BASE}/calendars/{}/events/{}", pct_encode(&calendar_id), pct_encode(&event_id));
            let resp = authed_json("DELETE", &url, None)?;
            if !matches!(resp.status, 200 | 204 | 404 | 410) {
                return Err(api_error(resp.status, &resp.body));
            }
            Ok(GcalChange::Deleted { calendar_id, event_id })
        })();
        link.send(Msg::GcalMutated(res));
    });
}

/// Uploads local `own.json` events that aren't already present in Google Calendar by `(title, start)`.
pub fn push_local_events(link: &Link, calendar_id: String, local: Vec<OwnEvent>, existing: Vec<GcalEvent>) {
    let link = link.clone();
    thread("gcal-push", move || {
        let res = (|| -> Result<Vec<usize>, String> {
            let mut uploaded = vec![];
            for (i, ev) in local.iter().enumerate() {
                if existing.iter().any(|g| g.title.eq_ignore_ascii_case(&ev.title) && g.start == ev.start) {
                    uploaded.push(i);
                    continue;
                }
                let day = Date::of(ev.start);
                let start_min = smooth_core::date::minutes(ev.start);
                let is_all_day = ev.all_day || (start_min == 0 && ev.end <= ev.start);
                let duration_min = if is_all_day {
                    1440
                } else if ev.end > ev.start {
                    ((ev.end - ev.start) / 60).max(15)
                } else {
                    60
                };
                let draft = EventDraft { title: ev.title.clone(), day, start_min: (!is_all_day).then_some(start_min), duration_min, place: ev.place.clone(), notes: String::new() };
                let body = build_event_payload(&draft, &local_offset_at);
                let url = format!("{API_BASE}/calendars/{}/events", pct_encode(&calendar_id));
                let resp = authed_json("POST", &url, Some(&body))?;
                if !matches!(resp.status, 200 | 201) {
                    return Err(api_error(resp.status, &resp.body));
                }
                uploaded.push(i);
            }
            Ok(uploaded)
        })();
        link.send(Msg::GcalPushed(res));
    });
}

/// Revokes Google OAuth token (best-effort) and deletes both DPAPI-sealed vault and cache files.
pub fn disconnect(link: &Link) {
    AUTH_TURN.fetch_add(1, SeqCst);
    SYNC_TURN.fetch_add(1, SeqCst);
    let link = link.clone();
    thread("gcal-disconnect", move || {
        if let Some(v) = read_vault() {
            let tok = if !v.refresh_token.is_empty() { v.refresh_token } else { v.access_token };
            if !tok.is_empty() {
                let _ = form_post(REVOKE_URL, &[("token", tok.as_str())]);
            }
        }
        let _ = std::fs::remove_file(vault_path());
        let _ = std::fs::remove_file(cache_path());
        link.send(Msg::GcalDisconnected);
    });
}
