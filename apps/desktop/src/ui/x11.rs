//! Bringing the main window back from the mini widget on X11.
//!
//! winit restores with an "application" `_NET_ACTIVE_WINDOW` request, which
//! GNOME/mutter's focus-stealing prevention ignores for a minimised window.
//! A "pager" request (source indication 2) is what the taskbar sends and is
//! always honoured.
//!
//! Reparenting window managers (mutter, kwin, xfwm, …) wrap each client window
//! in a frame window; the request must name the outer frame, not the client.

use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ClientMessageEvent, ConnectionExt, EventMask};

pub fn activate(window: u32) -> Result<(), String> {
    let (conn, screen) = x11rb::connect(None).map_err(|e| e.to_string())?;
    let root = conn.setup().roots[screen].root;
    let mut target = window;
    let mut cur = window;
    for _ in 0..8 {
        let parent = conn.query_tree(cur).map_err(|e| e.to_string())?.reply().map_err(|e| e.to_string())?.parent;
        if parent == root || parent == 0 {
            break;
        }
        target = parent;
        cur = parent;
    }
    let atom = conn
        .intern_atom(false, b"_NET_ACTIVE_WINDOW")
        .map_err(|e| e.to_string())?
        .reply()
        .map_err(|e| e.to_string())?
        .atom;
    let ev = ClientMessageEvent::new(32, target, atom, [2u32, 0, 0, 0, 0]);
    let cookie = conn
        .send_event(false, root, EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY, ev)
        .map_err(|e| e.to_string())?;
    conn.flush().map_err(|e| e.to_string())?;
    cookie.check().map_err(|e| e.to_string())?;
    // Make sure the request was processed by the X server before the
    // connection is closed.
    conn.get_input_focus().map_err(|e| e.to_string())?.reply().map_err(|e| e.to_string())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Shaped (rounded) widget window
// ---------------------------------------------------------------------------

/// Find a top-level window by its `_NET_WM_NAME` / `WM_NAME`.
fn find_named(conn: &impl Connection, window: u32, title: &str, depth: u8) -> Option<u32> {
    if depth > 8 {
        return None;
    }
    for (atom_name, is_utf8) in [(&b"_NET_WM_NAME"[..], true), (&b"WM_NAME"[..], false)] {
        let atom = conn.intern_atom(false, atom_name).ok()?.reply().ok()?.atom;
        let kind_name = if is_utf8 { &b"UTF8_STRING"[..] } else { &b"STRING"[..] };
        let kind = conn.intern_atom(false, kind_name).ok()?.reply().ok()?.atom;
        if let Ok(cookie) = conn.get_property(false, window, atom, kind, 0, 256) {
            if let Ok(reply) = cookie.reply() {
                if reply.value == title.as_bytes() {
                    return Some(window);
                }
            }
        }
    }
    let tree = conn.query_tree(window).ok()?.reply().ok()?;
    for child in tree.children {
        if let Some(found) = find_named(conn, child, title, depth + 1) {
            return Some(found);
        }
    }
    None
}

/// The currently focused top-level window (`_NET_ACTIVE_WINDOW` on the root).
pub fn active_window() -> Option<u32> {
    let (conn, screen) = x11rb::connect(None).ok()?;
    let root = conn.setup().roots[screen].root;
    let atom = conn.intern_atom(false, b"_NET_ACTIVE_WINDOW").ok()?.reply().ok()?.atom;
    let reply =
        conn.get_property(false, root, atom, x11rb::protocol::xproto::AtomEnum::ANY, 0, 1).ok()?.reply().ok()?;
    let id = reply.value32()?.next()?;
    (id != 0).then_some(id)
}

/// Whether an X11 window still exists.
pub fn alive(window: u32) -> bool {
    let Ok((conn, _)) = x11rb::connect(None) else { return false };
    conn.get_window_attributes(window).is_ok_and(|c| c.reply().is_ok())
}

/// Find the mini widget window by title (without changing its shape).
pub fn widget_window() -> Option<u32> {
    let (conn, screen) = x11rb::connect(None).ok()?;
    let root = conn.setup().roots[screen].root;
    find_named(&conn, root, "PrivacyShield widget", 0)
}

/// Give the widget window a rounded silhouette using the X Shape extension.
///
/// The GL surface on X11/XWayland is opaque, so transparency cannot remove the
/// square corners; clipping the window itself does.
pub fn round_widget(window: u32, width: u16, height: u16, radius: u16) -> Result<(), String> {
    let (conn, _) = x11rb::connect(None).map_err(|e| e.to_string())?;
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
    let cookie = shape::rectangles(&conn, SO::SET, SK::BOUNDING, ClipOrdering::UNSORTED, window, 0, 0, &rects)
        .map_err(|e| e.to_string())?;
    conn.flush().map_err(|e| e.to_string())?;
    cookie.check().map_err(|e| e.to_string())?;
    let ext = conn.shape_query_extents(window).map_err(|e| e.to_string())?.reply().map_err(|e| e.to_string())?;
    if !ext.bounding_shaped {
        return Err("shape was not applied".into());
    }
    Ok(())
}

/// Find the mini widget window by title and shape it. Returns its id on success.
pub fn shape_widget_window() -> Result<u32, String> {
    let (conn, screen) = x11rb::connect(None).map_err(|e| e.to_string())?;
    let root = conn.setup().roots[screen].root;
    let window =
        find_named(&conn, root, "PrivacyShield widget", 0).ok_or_else(|| "widget window not found".to_string())?;
    let geom = conn.get_geometry(window).map_err(|e| e.to_string())?.reply().map_err(|e| e.to_string())?;
    let radius = (u32::from(geom.width) * 14 / 300).max(1).min(u32::from(geom.height).max(1) / 2) as u16;
    round_widget(window, geom.width, geom.height, radius)?;
    Ok(window)
}
