use crate::error::{ZerionError, ZerionResult};
use crate::sec::ipc_guard::assert_shell_caller;
use crate::state::AppState;
use std::sync::atomic::Ordering;
use tauri::{AppHandle, LogicalPosition, LogicalSize, Manager, Monitor, State, Webview, Window};

#[tauri::command]
pub fn window_minimize(webview: Webview, app: AppHandle) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    if let Some(win) = app.get_window("main") {
        win.minimize().map_err(|e| ZerionError::System(e.to_string()))?;
    }
    Ok(())
}

#[tauri::command]
pub fn window_toggle_maximize(webview: Webview, app: AppHandle) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    if let Some(win) = app.get_window("main") {
        let is_max = win.is_maximized().unwrap_or(false);
        if is_max {
            win.unmaximize().map_err(|e| ZerionError::System(e.to_string()))?;
        } else {
            win.maximize().map_err(|e| ZerionError::System(e.to_string()))?;
        }
    }
    Ok(())
}

#[tauri::command]
pub fn window_toggle_always_on_top(
    webview: Webview,
    app: AppHandle,
    state: State<'_, AppState>,
) -> ZerionResult<bool> {
    assert_shell_caller(&webview)?;
    let next = !state.always_on_top.load(Ordering::Relaxed);
    if let Some(win) = app.get_window("main") {
        win.set_always_on_top(next)
            .map_err(|e| ZerionError::System(e.to_string()))?;
    }
    state.always_on_top.store(next, Ordering::Relaxed);
    Ok(next)
}

#[tauri::command]
pub fn window_close(webview: Webview, app: AppHandle) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    if let Some(win) = app.get_window("main") {
        win.close().map_err(|e| ZerionError::System(e.to_string()))?;
    }
    Ok(())
}

#[tauri::command]
pub fn window_start_drag(webview: Webview, app: AppHandle) -> ZerionResult<()> {
    assert_shell_caller(&webview)?;
    if let Some(win) = app.get_window("main") {
        win.start_dragging().map_err(|e| ZerionError::System(e.to_string()))?;
    }
    Ok(())
}


#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ClampedWindowGeometry {
    pub width: f64,
    pub height: f64,
    pub min_width: f64,
    pub min_height: f64,
    pub pos_x: f64,
    pub pos_y: f64,
}

pub fn compute_clamped_window_geometry(
    screen_w: f64,
    screen_h: f64,
    origin_x: f64,
    origin_y: f64,
) -> ClampedWindowGeometry {
    let safe_sw = if screen_w.is_finite() && screen_w >= 480.0 {
        screen_w
    } else {
        1280.0
    };
    let safe_sh = if screen_h.is_finite() && screen_h >= 360.0 {
        screen_h
    } else {
        720.0
    };
    let safe_ox = if origin_x.is_finite() { origin_x } else { 0.0 };
    let safe_oy = if origin_y.is_finite() { origin_y } else { 0.0 };

    let usable_w = (safe_sw - 24.0).max(480.0).min(safe_sw);
    let usable_h = (safe_sh - 64.0).max(360.0).min(safe_sh);

    let width = 1380.0_f64.min(usable_w).floor();
    let height = 860.0_f64.min(usable_h).floor();

    let min_width = 760.0_f64.min(width).floor();
    let min_height = 500.0_f64.min(height).floor();

    let pos_x = (safe_ox + ((safe_sw - width) * 0.5).max(0.0)).floor();
    let pos_y = (safe_oy + (((safe_sh - 48.0).max(height) - height) * 0.5).max(0.0)).floor();

    ClampedWindowGeometry {
        width,
        height,
        min_width,
        min_height,
        pos_x,
        pos_y,
    }
}

pub fn geometry_for_monitor(monitor: Option<&Monitor>) -> ClampedWindowGeometry {
    if let Some(m) = monitor {
        let scale = m.scale_factor().max(0.5);
        let size = m.size();
        let pos = m.position();
        let sw = (size.width as f64) / scale;
        let sh = (size.height as f64) / scale;
        let ox = (pos.x as f64) / scale;
        let oy = (pos.y as f64) / scale;
        return compute_clamped_window_geometry(sw, sh, ox, oy);
    }
    compute_clamped_window_geometry(1280.0, 720.0, 0.0, 0.0)
}

pub fn clamp_window_to_monitor(win: &Window) {
    if win.is_minimized().unwrap_or(false) || win.is_maximized().unwrap_or(false) {
        return;
    }
    let monitor = win
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| win.primary_monitor().ok().flatten());
    let Some(m) = monitor else {
        return;
    };
    let scale = m.scale_factor().max(0.5);
    let m_size = m.size();
    let m_pos = m.position();
    let sw = (m_size.width as f64) / scale;
    let sh = (m_size.height as f64) / scale;
    let ox = (m_pos.x as f64) / scale;
    let oy = (m_pos.y as f64) / scale;

    let max_w = (sw - 16.0).max(480.0).min(sw).floor();
    let max_h = (sh - 56.0).max(360.0).min(sh).floor();

    let cur_size = match win.inner_size() {
        Ok(s) => s,
        Err(_) => return,
    };
    let cur_w = (cur_size.width as f64) / scale;
    let cur_h = (cur_size.height as f64) / scale;

    let new_w = cur_w.min(max_w).floor();
    let new_h = cur_h.min(max_h).floor();

    if cur_w > max_w + 1.0 || cur_h > max_h + 1.0 {
        let _ = win.set_min_size(Some(LogicalSize::new(
            760.0_f64.min(new_w).floor(),
            500.0_f64.min(new_h).floor(),
        )));
        let _ = win.set_size(LogicalSize::new(new_w, new_h));
    }

    if let Ok(cur_pos) = win.outer_position() {
        let px = (cur_pos.x as f64) / scale;
        let py = (cur_pos.y as f64) / scale;
        let right_limit = ox + sw - new_w;
        let bottom_limit = oy + (sh - 40.0).max(new_h) - new_h;
        let clamped_x = px.max(ox).min(right_limit.max(ox)).floor();
        let clamped_y = py.max(oy).min(bottom_limit.max(oy)).floor();
        if (clamped_x - px).abs() > 1.0 || (clamped_y - py).abs() > 1.0 {
            let _ = win.set_position(LogicalPosition::new(clamped_x, clamped_y));
        }
    }
}
