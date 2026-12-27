use crate::error::{ZerionError, ZerionResult};
use tauri::Webview;
use url::Url;

pub fn is_allowed_shell_url(url: &Url) -> bool {
    let raw = url.as_str().trim().to_ascii_lowercase();
    if raw == "about:blank" {
        return true;
    }
    let scheme = url.scheme().to_ascii_lowercase();
    if matches!(scheme.as_str(), "tauri" | "asset" | "ipc") {
        return true;
    }
    if scheme == "http" || scheme == "https" {
        if let Some(host) = url.host_str() {
            let h = host.to_ascii_lowercase();
            if h == "tauri.localhost"
                || h == "asset.localhost"
                || h == "ipc.localhost"
                || h.ends_with(".tauri.localhost")
            {
                return true;
            }
            if cfg!(debug_assertions) && (h == "localhost" || h == "127.0.0.1") {
                return true;
            }
        }
    }
    false
}

pub fn is_forbidden_content_navigation(url: &Url) -> bool {
    let raw_lower = url.as_str().trim().to_ascii_lowercase();
    if raw_lower == "about:srcdoc"
        || raw_lower.starts_with("about:srcdoc?")
        || raw_lower.starts_with("about:srcdoc#")
    {
        return true;
    }
    let scheme = url.scheme().to_ascii_lowercase();
    if matches!(
        scheme.as_str(),
        "file"
            | "tauri"
            | "asset"
            | "ipc"
            | "javascript"
            | "vbscript"
            | "filesystem"
            | "chrome"
            | "chrome-extension"
            | "edge"
            | "view-source"
            | "ms-appx"
            | "ms-appx-web"
            | "mhtml"
            | "res"
            | "shell"
            | "ftp"
            | "ws"
    ) {
        return true;
    }
    if scheme == "data"
        && (raw_lower.starts_with("data:text/html")
            || raw_lower.starts_with("data:application/xhtml")
            || raw_lower.starts_with("data:image/svg+xml")
            || raw_lower.starts_with("data:text/javascript")
            || raw_lower.starts_with("data:application/javascript"))
    {
        return true;
    }
    if let Some(host) = url.host_str() {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h == "tauri.localhost"
            || h == "asset.localhost"
            || h == "ipc.localhost"
            || h.ends_with(".tauri.localhost")
            || h.ends_with(".asset.localhost")
            || h.ends_with(".ipc.localhost")
        {
            return true;
        }
    }
    false
}

pub fn assert_shell_caller(webview: &Webview) -> ZerionResult<()> {
    if webview.label() != "shell" {
        return Err(ZerionError::NavigationBlocked(
            "IPC denied: non-shell caller".to_string(),
        ));
    }
    let current_url = webview.url().map_err(|_| {
        ZerionError::NavigationBlocked("IPC denied: unverifiable shell origin".to_string())
    })?;
    if !is_allowed_shell_url(&current_url) {
        return Err(ZerionError::NavigationBlocked(
            "IPC denied: untrusted shell origin".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_url_whitelist_blocks_external_and_allows_local() {
        assert!(is_allowed_shell_url(&Url::parse("http://tauri.localhost/index.html").unwrap()));
        assert!(is_allowed_shell_url(&Url::parse("https://tauri.localhost/index.html").unwrap()));
        assert!(is_allowed_shell_url(&Url::parse("tauri://localhost/index.html").unwrap()));
        assert!(is_allowed_shell_url(&Url::parse("about:blank").unwrap()));
        assert!(!is_allowed_shell_url(&Url::parse("about:srcdoc").unwrap()));
        assert!(!is_allowed_shell_url(&Url::parse("https://evil.example/").unwrap()));
        assert!(!is_allowed_shell_url(&Url::parse("file:///C:/Windows/win.ini").unwrap()));
        assert!(!is_allowed_shell_url(&Url::parse("javascript:alert(1)").unwrap()));
    }

    #[test]
    fn content_navigation_blocks_dangerous_schemes_and_tauri_origin() {
        assert!(is_forbidden_content_navigation(&Url::parse("file:///C:/Users/test").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("tauri://localhost/index.html").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("https://tauri.localhost/").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("https://asset.localhost/index.html").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("https://ipc.localhost/invoke").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("javascript:void(0)").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("data:text/html,<script>1</script>").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("data:image/svg+xml,<svg/>").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("about:srcdoc").unwrap()));
        assert!(is_forbidden_content_navigation(&Url::parse("ms-appx-web:///index.html").unwrap()));
        assert!(!is_forbidden_content_navigation(&Url::parse("https://github.com/login").unwrap()));
    }
}
