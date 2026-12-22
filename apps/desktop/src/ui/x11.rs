//! Bringing the main window back from the mini widget on X11.
//!
//! winit restores with an "application" `_NET_ACTIVE_WINDOW` request, which
//! GNOME/mutter's focus-stealing prevention ignores for a minimised window.
//! A "pager" request (source indication 2) is what the taskbar sends and is
//! always honoured.
//!
//! Reparenting window managers (mutter, kwin, xfwm, …) wrap each client window
//! in a frame window. The request must name the outer frame, not the client.
//!
//! All calls run on the UI thread. They share one connection and interned
//! atoms, the widget's window id is cached, and the active-window query is
//! throttled, because the focus guard asks for it every frame.

use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{AtomEnum, ClientMessageEvent, ConnectionExt, EventMask};
use x11rb::rust_connection::RustConnection;

const WIDGET_TITLE: &str = "PrivacyShield widget";
/// How long an active-window answer is reused.
const ACTIVE_TTL: Duration = Duration::from_millis(100);

struct Link {
    conn: RustConnection,
    root: u32,
    net_active: u32,
    net_wm_name: u32,
    wm_name: u32,
    utf8: u32,
    string: u32,
}

thread_local! {
    static LINK: RefCell<Option<Link>> = const { RefCell::new(None) };
    static WIDGET: Cell<Option<u32>> = const { Cell::new(None) };
    static ACTIVE: Cell<Option<(Instant, Option<u32>)>> = const { Cell::new(None) };
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Link {
    fn connect() -> Result<Link, String> {
        let (conn, screen) = x11rb::connect(None).map_err(err)?;
        let root = conn.setup().roots[screen].root;
        let names: [&[u8]; 5] = [b"_NET_ACTIVE_WINDOW", b"_NET_WM_NAME", b"WM_NAME", b"UTF8_STRING", b"STRING"];
        let cookies = names.iter().map(|n| conn.intern_atom(false, n)).collect::<Result<Vec<_>, _>>().map_err(err)?;
        let mut atoms = [0u32; 5];
        for (slot, cookie) in atoms.iter_mut().zip(cookies) {
            *slot = cookie.reply().map_err(err)?.atom;
        }
        let [net_active, net_wm_name, wm_name, utf8, string] = atoms;
        Ok(Link { conn, root, net_active, net_wm_name, wm_name, utf8, string })
    }
}

/// Runs `f` on the shared connection, reconnecting if the X server went away.
fn with_link<T>(f: impl FnOnce(&Link) -> Result<T, String>) -> Result<T, String> {
    LINK.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Some(Link::connect()?);
        }
        let r = f(slot.as_ref().expect("connected above"));
        if r.is_err() && slot.as_ref().is_some_and(|l| l.conn.flush().is_err()) {
            *slot = None;
        }
        r
    })
}

/// Bring a window to the front through the taskbar path.
pub fn activate(window: u32) -> Result<(), String> {
    ACTIVE.with(|c| c.set(None));
    with_link(|l| {
        let mut target = window;
        let mut cur = window;
        for _ in 0..8 {
            let parent = l.conn.query_tree(cur).map_err(err)?.reply().map_err(err)?.parent;
            if parent == l.root || parent == 0 {
                break;
            }
            target = parent;
            cur = parent;
        }
        let ev = ClientMessageEvent::new(32, target, l.net_active, [2u32, 0, 0, 0, 0]);
        let cookie = l
            .conn
            .send_event(false, l.root, EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY, ev)
            .map_err(err)?;
        l.conn.flush().map_err(err)?;
        cookie.check().map_err(err)?;
        // Make sure the request was processed by the X server before returning.
        l.conn.get_input_focus().map_err(err)?.reply().map_err(err)?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Shaped (rounded) widget window
// ---------------------------------------------------------------------------

/// Whether a window's `_NET_WM_NAME` or `WM_NAME` equals `title`.
fn has_title(l: &Link, window: u32, title: &str) -> bool {
    [(l.net_wm_name, l.utf8), (l.wm_name, l.string)].into_iter().any(|(name, kind)| {
        l.conn
            .get_property(false, window, name, kind, 0, 256)
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some_and(|r| r.value == title.as_bytes())
    })
}

/// Find a top-level window by its name. Walks the whole tree: only on cache misses.
fn find_named(l: &Link, window: u32, title: &str, depth: u8) -> Option<u32> {
    if depth > 8 {
        return None;
    }
    if has_title(l, window, title) {
        return Some(window);
    }
    let tree = l.conn.query_tree(window).ok()?.reply().ok()?;
    tree.children.into_iter().find_map(|child| find_named(l, child, title, depth + 1))
}

/// The currently focused top-level window (`_NET_ACTIVE_WINDOW` on the root).
/// Answers are reused for a short time.
pub fn active_window() -> Option<u32> {
    if let Some((at, value)) = ACTIVE.with(|c| c.get()) {
        if at.elapsed() < ACTIVE_TTL {
            return value;
        }
    }
    let value = with_link(|l| {
        let reply =
            l.conn.get_property(false, l.root, l.net_active, AtomEnum::ANY, 0, 1).map_err(err)?.reply().map_err(err)?;
        let id = reply.value32().and_then(|mut v| v.next()).unwrap_or(0);
        Ok((id != 0).then_some(id))
    })
    .ok()
    .flatten();
    ACTIVE.with(|c| c.set(Some((Instant::now(), value))));
    value
}

/// Size of the whole X desktop (root window) in pixels.
pub fn root_size() -> Option<(u32, u32)> {
    let g = with_link(|l| l.conn.get_geometry(l.root).map_err(err)?.reply().map_err(err)).ok()?;
    Some((u32::from(g.width), u32::from(g.height)))
}

/// Whether an X11 window still exists.
pub fn alive(window: u32) -> bool {
    with_link(|l| l.conn.get_window_attributes(window).map_err(err)?.reply().map_err(err).map(|_| ())).is_ok()
}

/// Find the mini widget window by title (without changing its shape). The id
/// is cached and re-validated, so the tree is walked only when the widget is new.
pub fn widget_window() -> Option<u32> {
    with_link(|l| {
        if let Some(w) = WIDGET.with(|c| c.get()) {
            if has_title(l, w, WIDGET_TITLE) {
                return Ok(Some(w));
            }
        }
        let found = find_named(l, l.root, WIDGET_TITLE, 0);
        WIDGET.with(|c| c.set(found));
        Ok(found)
    })
    .ok()
    .flatten()
}

/// Give the widget window a rounded silhouette using the X Shape extension.
///
/// The GL surface on X11/XWayland is opaque, so transparency cannot remove the
/// square corners. Clipping the window itself does.
pub fn round_widget(window: u32, width: u16, height: u16, radius: u16) -> Result<(), String> {
    use x11rb::protocol::shape::{self, ConnectionExt as ShapeExt, SK, SO};
    use x11rb::protocol::xproto::{ClipOrdering, Rectangle};
    let r = f32::from(radius);
    let mut rects = Vec::with_capacity(usize::from(height));
    for y in 0..height {
        let fy = f32::from(y) + 0.5;
        let dy = if fy < r {
            r - fy
        } else if fy > f32::from(height) - r {
            fy - (f32::from(height) - r)
        } else {
            0.0
        };
        let inset = if dy > 0.0 { (r - (r * r - dy * dy).max(0.0).sqrt()).round() as i16 } else { 0 };
        let w = width.saturating_sub(u16::try_from(inset * 2).unwrap_or(0)).max(1);
        rects.push(Rectangle { x: inset, y: y as i16, width: w, height: 1 });
    }
    with_link(|l| {
        let cookie = shape::rectangles(&l.conn, SO::SET, SK::BOUNDING, ClipOrdering::UNSORTED, window, 0, 0, &rects)
            .map_err(err)?;
        l.conn.flush().map_err(err)?;
        cookie.check().map_err(err)?;
        let ext = l.conn.shape_query_extents(window).map_err(err)?.reply().map_err(err)?;
        if !ext.bounding_shaped {
            return Err("shape was not applied".into());
        }
        Ok(())
    })
}

/// Find the mini widget window by title and shape it. Returns its id on success.
pub fn shape_widget_window() -> Result<u32, String> {
    let window = widget_window().ok_or_else(|| "widget window not found".to_string())?;
    let geom = with_link(|l| l.conn.get_geometry(window).map_err(err)?.reply().map_err(err))?;
    let radius = (u32::from(geom.width) * 14 / 300).max(1).min(u32::from(geom.height).max(1) / 2) as u16;
    round_widget(window, geom.width, geom.height, radius)?;
    Ok(window)
}
