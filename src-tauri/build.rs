#[cfg(target_os = "windows")]
fn find_windows_rc() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;

    for key in ["RC", "RC_x86_64_pc_windows_msvc", "RC_x86_64-pc-windows-msvc"] {
        if let Ok(val) = std::env::var(key) {
            let p = PathBuf::from(val.trim().trim_matches('"'));
            if p.is_file() {
                return Some(p);
            }
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    let mut kit_roots: Vec<PathBuf> = vec![
        PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin"),
        PathBuf::from(r"C:\Program Files\Windows Kits\10\bin"),
        PathBuf::from(r"C:\Program Files (x86)\Windows Kits\11\bin"),
        PathBuf::from(r"C:\Program Files\Windows Kits\11\bin"),
    ];
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        kit_roots.push(PathBuf::from(&pf86).join(r"Windows Kits\10\bin"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        kit_roots.push(PathBuf::from(&pf).join(r"Windows Kits\10\bin"));
    }

    for root in kit_roots {
        if !root.is_dir() {
            continue;
        }
        let mut versions: Vec<PathBuf> = std::fs::read_dir(&root)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();

        for ver in versions {
            for arch in ["x64", "x86", "arm64"] {
                let cand = ver.join(arch).join("rc.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        for arch in ["x64", "x86"] {
            let cand = root.join(arch).join("rc.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    let fallbacks = [
        r"C:\Program Files\LLVM\bin\llvm-rc.exe",
        r"C:\Program Files (x86)\LLVM\bin\llvm-rc.exe",
    ];
    for fb in fallbacks {
        let p = PathBuf::from(fb);
        if p.is_file() {
            return Some(p);
        }
    }

    None
}

#[cfg(target_os = "windows")]
fn ensure_rc_in_env() {
    if let Some(rc_path) = find_windows_rc() {
        let rc_str = rc_path.to_string_lossy().to_string();
        std::env::set_var("RC", &rc_str);
        std::env::set_var("RC_x86_64_pc_windows_msvc", &rc_str);
        if let Some(parent) = rc_path.parent() {
            let mut paths: Vec<std::path::PathBuf> = vec![parent.to_path_buf()];
            if let Ok(existing) = std::env::var("PATH") {
                paths.extend(std::env::split_paths(&existing));
            }
            if let Ok(joined) = std::env::join_paths(paths) {
                std::env::set_var("PATH", joined);
            }
        }
    } else {
        println!("cargo:warning=Windows SDK rc.exe not found. Install 'Windows 10/11 SDK' in Visual Studio Installer.");
    }
}

#[cfg(not(target_os = "windows"))]
fn ensure_rc_in_env() {}

fn main() {
    ensure_rc_in_env();
    tauri_build::build();
}
