use crate::error::{ZerionError, ZerionResult};
use crate::sec::ipc_guard::assert_shell_caller;
use crate::state::AppState;
use std::sync::atomic::Ordering;
use tauri::{AppHandle, Manager, State, Webview};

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
