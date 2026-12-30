//! Per-user Windows Explorer context menu registration (`HKCU\Software\Classes`).
//!
//! Does not require administrator privileges. Registers instant 1-click extract
//! and compress actions plus GUI launchers when `rustzip-gui.exe` sits next to
//! `rustzip.exe`.

#[cfg(windows)]
pub fn install() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("cannot locate current executable: {e}"))?;
    let exe_str = exe.to_string_lossy();
    let gui_path = exe.with_file_name("rustzip-gui.exe");
    let has_gui = gui_path.exists();
    let gui_str = gui_path.to_string_lossy();

    let extract_exts = [
        ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".txz", ".bz2", ".tbz2", ".zst",
        ".tzst",
    ];
    for ext in extract_exts {
        let key = format!(r"HKCU\Software\Classes\SystemFileAssociations\{ext}\shell\rustzip_extract");
        reg_add(&key, None, "Estrai qui con rustzip")?;
        reg_add(&key, Some("Icon"), &exe_str)?;
        // Extract into a sibling folder named after the archive (PowerShell-free direct cmd).
        reg_add(
            &format!(r"{key}\command"),
            None,
            &format!(r#""{exe_str}" x "%1""#),
        )?;

        if has_gui {
            let gkey = format!(r"HKCU\Software\Classes\SystemFileAssociations\{ext}\shell\rustzip_gui_extract");
            reg_add(&gkey, None, "Apri / Estrai con rustzip...")?;
            reg_add(&gkey, Some("Icon"), &gui_str)?;
            reg_add(
                &format!(r"{gkey}\command"),
                None,
                &format!(r#""{gui_str}" --extract "%1""#),
            )?;
        }
    }

    // Context menu on both folders (`Directory`) and individual files (`*`)
    for scope in ["Directory", "*"] {
        if has_gui {
            let key = format!(r"HKCU\Software\Classes\{scope}\shell\rustzip_gui_compress");
            reg_add(&key, None, "Comprimi con rustzip...")?;
            reg_add(&key, Some("Icon"), &gui_str)?;
            reg_add(
                &format!(r"{key}\command"),
                None,
                &format!(r#""{gui_str}" --compress "%1""#),
            )?;
        }

        for (id, label, ext) in [
            ("rustzip_zip", "Comprimi subito in .zip (rustzip)", ".zip"),
            ("rustzip_zst", "Comprimi subito in .tar.zst (rustzip)", ".tar.zst"),
        ] {
            let key = format!(r"HKCU\Software\Classes\{scope}\shell\{id}");
            reg_add(&key, None, label)?;
            reg_add(&key, Some("Icon"), &exe_str)?;
            reg_add(
                &format!(r"{key}\command"),
                None,
                &format!(r#""{exe_str}" c "%1{ext}" "%1""#),
            )?;
        }
    }

    println!("Installed rustzip context menu entries for current user (HKCU).");
    Ok(())
}

#[cfg(windows)]
pub fn uninstall() -> Result<(), String> {
    let extract_exts = [
        ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".txz", ".bz2", ".tbz2", ".zst",
        ".tzst",
    ];
    for ext in extract_exts {
        for suffix in ["rustzip_extract", "rustzip_gui_extract"] {
            let key = format!(r"HKCU\Software\Classes\SystemFileAssociations\{ext}\shell\{suffix}");
            let _ = std::process::Command::new("reg")
                .args(["delete", &key, "/f"])
                .output();
        }
    }
    for scope in ["Directory", "*"] {
        for id in ["rustzip_gui_compress", "rustzip_zip", "rustzip_zst", "rustzip_7z"] {
            let key = format!(r"HKCU\Software\Classes\{scope}\shell\{id}");
            let _ = std::process::Command::new("reg")
                .args(["delete", &key, "/f"])
                .output();
        }
    }
    println!("Removed rustzip context menu entries for current user (HKCU).");
    Ok(())
}

#[cfg(windows)]
fn reg_add(key: &str, value_name: Option<&str>, data: &str) -> Result<(), String> {
    let mut cmd = std::process::Command::new("reg");
    cmd.args(["add", key]);
    if let Some(name) = value_name {
        cmd.args(["/v", name]);
    } else {
        cmd.arg("/ve");
    }
    cmd.args(["/t", "REG_SZ", "/d", data, "/f"]);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run reg.exe: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "reg add failed for {key}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn install() -> Result<(), String> {
    Err("Windows Explorer context menu is only available on Windows".into())
}

#[cfg(not(windows))]
pub fn uninstall() -> Result<(), String> {
    Err("Windows Explorer context menu is only available on Windows".into())
}
