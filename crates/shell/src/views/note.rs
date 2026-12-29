//! A notification on a card of its own, in a corner of the screen.
use crate::state::*;
use crate::ui::*;
use smooth_compose::painter::Shared;
use smooth_compose::{Align, TextStyle};
use smooth_core::color::Color;
use smooth_core::i18n::{pair, tr};
use smooth_core::{rect, Rect};

const W: f32 = 360.0;
/// Where the words begin, and how wide they may be.
const X: f32 = 66.0;
const WORDS: f32 = W - X - 18.0;
const TOP: f32 = 54.0;
/// Four lines.
const MOST: f32 = 68.0;

/// What it says, and where a click on it leads.
pub fn whole(t: &Toast) -> (String, Act) {
    let act = match &t.to {
        To::Sender | To::Flash | To::Timer(_) | To::Event(_) => Act::NoteOpen(t.note.id),
        To::Thread(id) => Act::Agent(id.clone()),
        To::File(p) if smooth_core::downloads::starts_something(p) => Act::Reveal(p.clone()),
        To::File(p) => Act::Url(p.clone()),
        To::Update => Act::Open(What::Update),
    };
    (pair(t.note.whole_sender(), format!("{}. {}", t.note.title, t.note.body)), act)
}
/// A right click on it leads to a menu about whoever sent it, if that is not us.
pub fn about(st: &State, n: &smooth_platform::notify::Note, flash: bool) -> Option<Act> {
    (!n.aumid.is_empty()).then(|| Act::Open(What::Menu(Menu::Sender(st.sender(n), flash))))
}
/// What else can be done about it: the words on the button, what they mean, and how wide it is.
pub fn extra(sh: &Shared, t: &Toast) -> Option<(String, &'static str, Act, f32)> {
    let (label, name, act) = match &t.to {
        To::Timer(_) => (format!("+5 {}", tr("min")), tr("Five more minutes"), Act::Snooze),
        To::Event(Some(link)) => (tr("Join").into(), tr("Join"), Act::Join(link.clone())),
        _ => return None,
    };
    let w = sh.measure(&label, 13.0, 600, None).0.ceil() + 24.0;
    Some((label, name, act, w))
}
/// Who it is from, or the file or the colour it is about.
pub fn face(ui: &mut Ui, t: &Toast, r: Rect) {
    let n = &t.note;
    if let To::File(p) = &t.to {
        return ui.picture(&IconRef::File(p.clone()), r.center(32.0, 32.0));
    }
    match Color::parse(&n.body) {
        _ if !n.aumid.is_empty() || n.face.is_some() => ui.sender(n, r.center(34.0, 34.0)),
        Some(picked) => ui.p.fill(r.center(30.0, 30.0), 9.0, picked),
        None if n.app == smooth_core::APP => super::welcome::mark(ui, r.center(26.0, 26.0)),
        None => ui.p.icon(g::BELL, r, 20.0, ui.c.dim),
    }
}

const TOP_PILL_H: f32 = 62.0;

pub fn size(st: &State, sh: &Shared) -> (f32, f32) {
    if st.cfg.alerts.card == smooth_core::config::Corner::TopPill {
        let Some(t) = &st.toast else { return (320.0, TOP_PILL_H) };
        let n = &t.note;
        let body = n.body.replace('\n', " · ");
        let site = n.source.as_ref().map_or(0.0, |s| (sh.measure(s, 11.5, 400, None).0 + 10.0).min(140.0));
        let text_w = (sh.measure(if n.title.is_empty() { &n.app } else { &n.title }, 13.5, 600, None).0 + site)
            .max(sh.measure(if body.is_empty() { &n.app } else { &body }, 12.5, 400, None).0)
            .clamp(160.0, 300.0)
            .ceil()
            + 2.0;
        let file_w = if matches!(t.to, To::File(_)) { 30.0 } else { 0.0 };
        let extra_w = extra(sh, t).map_or(0.0, |e| e.3 + 6.0);
        let di = st.cfg.pill.dynamic_island;
        let music_w = if di && st.music().is_some_and(|tr| tr.playing) { super::bar::MUSIC_CHIP_W + 8.0 } else { 0.0 };
        let dots_w = if di {
            let w = super::bar::privacy_dots_w(st);
            if w > 0.0 {
                w + 6.0
            } else {
                0.0
            }
        } else {
            0.0
        };
        let w = (16.0 + 32.0 + 12.0 + text_w + 8.0 + file_w + extra_w + music_w + dots_w + 30.0 + 12.0).min(560.0);
        return (w.ceil(), TOP_PILL_H);
    }
    let body = st.toast.as_ref().map_or("", |t| &t.note.body);
    let h = if body.is_empty() { 0.0 } else { sh.measure(body, 12.5, 400, Some(WORDS)).1.min(MOST).ceil() + 1.0 };
    (W, TOP + h + 14.0)
}
pub fn draw(ui: &mut Ui) {
    let (st, c, a) = (ui.st, ui.c, ui.p.area());
    let Some(t) = &st.toast else { return };
    let n = &t.note;
    let (label, act) = whole(t);
    let s = ui.spot(a, &label, super::radius(st, &What::Note, (a.w, a.h)), act);
    s.take = super::bar::offered(st);
    s.alt = about(st, n, t.to == To::Flash).unwrap_or(Act::None);
    if st.cfg.alerts.card == smooth_core::config::Corner::TopPill {
        let mut r = a;
        r.cut_left(16.0);
        face(ui, t, r.cut_left(32.0));
        r.cut_left(12.0);
        r.cut_right(12.0);
        ui.icon_button(r.cut_right(30.0).center(28.0, 28.0), g::CLOSE, tr("Dismiss"), Act::NoteDismiss(n.id));
        if st.cfg.pill.dynamic_island {
            let dots_w = super::bar::privacy_dots_w(st);
            if dots_w > 0.0 {
                let dr = r.cut_right(dots_w);
                super::bar::privacy_dots(ui, st, dr);
                r.cut_right(6.0);
            }
            if st.music().is_some_and(|tr| tr.playing) {
                let mr = r.cut_right(super::bar::MUSIC_CHIP_W);
                super::bar::draw_music_chip(ui, st, mr);
                r.cut_right(8.0);
            }
        }
        if let Some((label, name, act, w)) = extra(ui.p.shared(), t) {
            ui.button(r.cut_right(w).center(w, 28.0), None, &label, Kind::Normal, act).label = name.into();
            r.cut_right(6.0);
        }
        if let To::File(p) = &t.to {
            ui.icon_button(r.cut_right(30.0).center(28.0, 28.0), g::FOLDER, tr("Show in folder"), Act::Reveal(p.clone()));
        }
        r.cut_right(8.0);
        let body = n.body.replace('\n', " · ");
        ui.headline(if n.title.is_empty() { &n.app } else { &n.title }, n.source.as_deref(), rect(r.x, 11.0, r.w, 20.0), 13.5);
        ui.text(if body.is_empty() { &n.app } else { &body }, rect(r.x, 31.0, r.w, 18.0), 12.5, 400, c.dim);
        return;
    }
    face(ui, t, rect(16.0, 16.0, 36.0, 36.0));
    ui.text(&n.app, rect(X, 13.0, WORDS - 58.0, 17.0), 11.5, 400, c.faint);
    ui.headline(if n.title.is_empty() { &n.app } else { &n.title }, n.source.as_deref(), rect(X, 31.0, WORDS, 20.0), 13.5);
    ui.p.text(&n.body, rect(X, TOP, WORDS, a.h - TOP - 14.0), TextStyle { size: 12.5, weight: 400, align: Align::Left, color: c.dim, wrap: true });
    if let Some((label, name, act, w)) = extra(ui.p.shared(), t) {
        ui.button(rect(a.w - w - 14.0, a.h - 42.0, w, 28.0), None, &label, Kind::Normal, act).label = name.into();
    }
    ui.icon_button(rect(a.w - 38.0, 8.0, 28.0, 28.0), g::CLOSE, tr("Dismiss"), Act::NoteDismiss(n.id));
    if let To::File(p) = &t.to {
        ui.icon_button(rect(a.w - 68.0, 8.0, 28.0, 28.0), g::FOLDER, tr("Show in folder"), Act::Reveal(p.clone()));
    }
}
