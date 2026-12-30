#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("rustzip-gui is only available on Windows.");
}

#[cfg(windows)]
fn main() {
    win_gui::run();
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms)]
mod win_gui {
    use std::ffi::OsStr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Mutex;

    type HWND = isize;
    type HINSTANCE = isize;
    type HMENU = isize;
    type HFONT = isize;
    type HBRUSH = isize;
    type HICON = isize;
    type HCURSOR = isize;
    type WPARAM = usize;
    type LPARAM = isize;
    type LRESULT = isize;
    type HDROP = isize;

    const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
    const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
    const WS_THICKFRAME: u32 = 0x0004_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_TABSTOP: u32 = 0x0001_0000;
    const WS_VSCROLL: u32 = 0x0020_0000;
    const WS_BORDER: u32 = 0x0080_0000;
    const WS_EX_ACCEPTFILES: u32 = 0x0000_0010;
    const WS_EX_CLIENTEDGE: u32 = 0x0000_0200;

    const ES_AUTOHSCROLL: u32 = 0x0080;
    const ES_AUTOVSCROLL: u32 = 0x0040;
    const ES_MULTILINE: u32 = 0x0004;
    const ES_READONLY: u32 = 0x0800;
    const ES_PASSWORD: u32 = 0x0020;

    const BS_PUSHBUTTON: u32 = 0x0000;
    const BS_DEFPUSHBUTTON: u32 = 0x0001;
    const CBS_DROPDOWNLIST: u32 = 0x0003;

    const WM_CREATE: u32 = 0x0001;
    const WM_DESTROY: u32 = 0x0002;
    const WM_SETFONT: u32 = 0x0030;
    const WM_COMMAND: u32 = 0x0111;
    const WM_DROPFILES: u32 = 0x0233;
    const WM_APP_DONE: u32 = 0x8001;

    const CB_ADDSTRING: u32 = 0x0143;
    const CB_GETCURSEL: u32 = 0x0147;
    const CB_SETCURSEL: u32 = 0x014E;
    const CBN_SELCHANGE: u16 = 1;

    const COLOR_WINDOW: isize = 5;
    const COLOR_BTNFACE: isize = 15;
    const IDC_ARROW: usize = 32512;
    const SW_SHOW: i32 = 5;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
    const BIF_NEWDIALOGSTYLE: u32 = 0x0040;

    // Control IDs
    const IDC_INPUT: i32 = 101;
    const IDC_BTN_FILE: i32 = 102;
    const IDC_BTN_FOLDER: i32 = 103;
    const IDC_OUTPUT: i32 = 104;
    const IDC_BTN_OUT: i32 = 105;
    const IDC_FORMAT: i32 = 106;
    const IDC_LEVEL: i32 = 107;
    const IDC_PASS: i32 = 108;
    const IDC_BTN_COMPRESS: i32 = 109;
    const IDC_BTN_EXTRACT: i32 = 110;
    const IDC_BTN_TEST: i32 = 111;
    const IDC_BTN_LIST: i32 = 112;
    const IDC_LOG: i32 = 113;

    const FORMATS: [(&str, &str); 6] = [
        (".zip (Smart)", ".zip"),
        (".tar.zst (Ultra Fast)", ".tar.zst"),
        (".7z (Max Ratio)", ".7z"),
        (".rar (RAR 5.0)", ".rar"),
        (".tar.gz", ".tar.gz"),
        (".tar.xz", ".tar.xz"),
    ];

    const LEVELS: [(&str, &str); 5] = [
        ("Auto (Smart)", "auto"),
        ("Fast (1)", "1"),
        ("Balanced (6)", "6"),
        ("Best (12)", "12"),
        ("Store (0)", "0"),
    ];

    static RESULT_MSG: Mutex<Option<String>> = Mutex::new(None);
    static INIT_ARGS: Mutex<Option<(String, PathBuf)>> = Mutex::new(None);

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: HINSTANCE,
        h_icon: HICON,
        h_cursor: HCURSOR,
        hbr_background: HBRUSH,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: HICON,
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: HWND,
        message: u32,
        w_param: WPARAM,
        l_param: LPARAM,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: HWND,
        h_instance: HINSTANCE,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: usize,
        lp_template_name: *const u16,
        pv_reserved: *mut core::ffi::c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[repr(C)]
    struct BrowseInfoW {
        hwnd_owner: HWND,
        pidl_root: *const core::ffi::c_void,
        psz_display_name: *mut u16,
        lpsz_title: *const u16,
        ul_flags: u32,
        lpfn: usize,
        l_param: isize,
        i_image: i32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> HINSTANCE;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassExW(wc: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: HWND,
            menu: HMENU,
            inst: HINSTANCE,
            param: *const core::ffi::c_void,
        ) -> HWND;
        fn ShowWindow(hwnd: HWND, cmd: i32) -> i32;
        fn UpdateWindow(hwnd: HWND) -> i32;
        fn GetMessageW(msg: *mut Msg, hwnd: HWND, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const Msg) -> i32;
        fn DispatchMessageW(msg: *const Msg) -> LRESULT;
        fn DefWindowProcW(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT;
        fn PostQuitMessage(code: i32);
        fn PostMessageW(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> i32;
        fn SendMessageW(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT;
        fn GetDlgItem(hwnd: HWND, id: i32) -> HWND;
        fn SetWindowTextW(hwnd: HWND, text: *const u16) -> i32;
        fn GetWindowTextLengthW(hwnd: HWND) -> i32;
        fn GetWindowTextW(hwnd: HWND, buf: *mut u16, max: i32) -> i32;
        fn EnableWindow(hwnd: HWND, enable: i32) -> i32;
        fn LoadCursorW(inst: HINSTANCE, name: usize) -> HCURSOR;
        fn GetSystemMetrics(idx: i32) -> i32;
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateFontW(
            h: i32,
            w: i32,
            esc: i32,
            ori: i32,
            weight: i32,
            italic: u32,
            underline: u32,
            strike: u32,
            charset: u32,
            out_prec: u32,
            clip_prec: u32,
            quality: u32,
            pitch: u32,
            face: *const u16,
        ) -> HFONT;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn DragQueryFileW(hdrop: HDROP, idx: u32, buf: *mut u16, cap: u32) -> u32;
        fn DragFinish(hdrop: HDROP);
        fn SHBrowseForFolderW(bi: *mut BrowseInfoW) -> *mut core::ffi::c_void;
        fn SHGetPathFromIDListW(pidl: *const core::ffi::c_void, path: *mut u16) -> i32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: *mut core::ffi::c_void, coinit: u32) -> i32;
        fn CoTaskMemFree(pv: *mut core::ffi::c_void);
    }

    #[link(name = "comdlg32")]
    unsafe extern "system" {
        fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
        fn GetSaveFileNameW(ofn: *mut OpenFileNameW) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn get_text(hwnd: HWND, id: i32) -> String {
        unsafe {
            let ctl = GetDlgItem(hwnd, id);
            let len = GetWindowTextLengthW(ctl);
            if len <= 0 {
                return String::new();
            }
            let mut buf = vec![0u16; (len + 1) as usize];
            let got = GetWindowTextW(ctl, buf.as_mut_ptr(), len + 1);
            std::ffi::OsString::from_wide(&buf[..got as usize])
                .to_string_lossy()
                .into_owned()
        }
    }

    fn set_text(hwnd: HWND, id: i32, text: &str) {
        let w = wide(text);
        unsafe {
            SetWindowTextW(GetDlgItem(hwnd, id), w.as_ptr());
        }
    }

    fn is_archive_path(p: &Path) -> bool {
        let s = p
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        [
            ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".xz", ".txz", ".bz2", ".tbz2", ".zst",
            ".tzst",
        ]
        .iter()
        .any(|ext| s.ends_with(ext))
    }

    fn selected_format_ext(hwnd: HWND) -> &'static str {
        let idx = unsafe { SendMessageW(GetDlgItem(hwnd, IDC_FORMAT), CB_GETCURSEL, 0, 0) };
        FORMATS
            .get(idx as usize)
            .map(|(_, ext)| *ext)
            .unwrap_or(".zip")
    }

    fn selected_level(hwnd: HWND) -> &'static str {
        let idx = unsafe { SendMessageW(GetDlgItem(hwnd, IDC_LEVEL), CB_GETCURSEL, 0, 0) };
        LEVELS
            .get(idx as usize)
            .map(|(_, val)| *val)
            .unwrap_or("auto")
    }

    fn suggest_output(hwnd: HWND, input: &str, force_extract: Option<bool>) {
        let p = Path::new(input.trim());
        if p.as_os_str().is_empty() {
            return;
        }
        let extract = force_extract.unwrap_or_else(|| is_archive_path(p));
        let out = if extract {
            let parent = p.parent().unwrap_or_else(|| Path::new("."));
            let stem = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "extracted".into());
            // Strip double ext like .tar.zst -> strip .tar too
            let stem = stem.strip_suffix(".tar").unwrap_or(&stem);
            parent.join(stem)
        } else {
            let ext = selected_format_ext(hwnd);
            PathBuf::from(format!("{}{ext}", p.display()))
        };
        set_text(hwnd, IDC_OUTPUT, &out.to_string_lossy());
    }

    fn find_rustzip_cli() -> PathBuf {
        if let Ok(me) = std::env::current_exe() {
            let sibling = me.with_file_name("rustzip.exe");
            if sibling.exists() {
                return sibling;
            }
        }
        PathBuf::from("rustzip.exe")
    }

    fn set_buttons_enabled(hwnd: HWND, enabled: bool) {
        let v = if enabled { 1 } else { 0 };
        for id in [IDC_BTN_COMPRESS, IDC_BTN_EXTRACT, IDC_BTN_TEST, IDC_BTN_LIST] {
            unsafe { EnableWindow(GetDlgItem(hwnd, id), v) };
        }
    }

    fn run_cli_async(hwnd: HWND, args: Vec<String>, label: &str) {
        set_buttons_enabled(hwnd, false);
        set_text(hwnd, IDC_LOG, &format!("{label}...\r\n"));
        let cli = find_rustzip_cli();
        std::thread::spawn(move || {
            let res = Command::new(&cli)
                .args(&args)
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let msg = match res {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    let mut combined = String::new();
                    if !stdout.is_empty() {
                        combined.push_str(&stdout);
                    }
                    if !stderr.is_empty() {
                        if !combined.is_empty() {
                            combined.push('\n');
                        }
                        combined.push_str(&stderr);
                    }
                    if combined.trim().is_empty() {
                        if out.status.success() {
                            "Completato con successo.".into()
                        } else {
                            format!("Errore (exit {}).", out.status.code().unwrap_or(-1))
                        }
                    } else {
                        combined.replace('\n', "\r\n")
                    }
                }
                Err(e) => format!("Impossibile avviare {}: {e}", cli.display()),
            };
            if let Ok(mut guard) = RESULT_MSG.lock() {
                *guard = Some(msg);
            }
            unsafe {
                PostMessageW(hwnd, WM_APP_DONE, 0, 0);
            }
        });
    }

    fn pick_file(hwnd: HWND, save: bool) -> Option<String> {
        let mut buf = vec![0u16; 32768];
        let filter = wide("Tutti i file (*.*)\0*.*\0Archivi (*.zip;*.7z;*.tar.zst;*.gz;*.tar;*.rar)\0*.zip;*.7z;*.tar.zst;*.gz;*.tar;*.rar\0\0");
        let title = wide(if save { "Salva archivio come" } else { "Seleziona file o archivio" });
        let mut ofn: OpenFileNameW = unsafe { core::mem::zeroed() };
        ofn.l_struct_size = core::mem::size_of::<OpenFileNameW>() as u32;
        ofn.hwnd_owner = hwnd;
        ofn.lpstr_filter = filter.as_ptr();
        ofn.lpstr_file = buf.as_mut_ptr();
        ofn.n_max_file = buf.len() as u32;
        ofn.lpstr_title = title.as_ptr();
        ofn.flags = if save {
            OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT
        } else {
            OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST
        };
        let ok = unsafe {
            if save {
                GetSaveFileNameW(&mut ofn)
            } else {
                GetOpenFileNameW(&mut ofn)
            }
        };
        if ok != 0 {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(
                std::ffi::OsString::from_wide(&buf[..len])
                    .to_string_lossy()
                    .into_owned(),
            )
        } else {
            None
        }
    }

    fn pick_folder(hwnd: HWND, title_str: &str) -> Option<String> {
        let mut display = vec![0u16; 260];
        let title = wide(title_str);
        let mut bi: BrowseInfoW = unsafe { core::mem::zeroed() };
        bi.hwnd_owner = hwnd;
        bi.psz_display_name = display.as_mut_ptr();
        bi.lpsz_title = title.as_ptr();
        bi.ul_flags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
        unsafe {
            let pidl = SHBrowseForFolderW(&mut bi);
            if pidl.is_null() {
                return None;
            }
            let mut path = vec![0u16; 32768];
            let ok = SHGetPathFromIDListW(pidl, path.as_mut_ptr());
            CoTaskMemFree(pidl);
            if ok != 0 {
                let len = path.iter().position(|&c| c == 0).unwrap_or(path.len());
                Some(
                    std::ffi::OsString::from_wide(&path[..len])
                        .to_string_lossy()
                        .into_owned(),
                )
            } else {
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn create_ctl(
        parent: HWND,
        class: &str,
        text: &str,
        style: u32,
        ex_style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        id: i32,
        font: HFONT,
    ) -> HWND {
        let wc = wide(class);
        let wt = wide(text);
        let ctl = unsafe {
            CreateWindowExW(
                ex_style,
                wc.as_ptr(),
                wt.as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                x,
                y,
                w,
                h,
                parent,
                id as HMENU,
                GetModuleHandleW(core::ptr::null()),
                core::ptr::null(),
            )
        };
        unsafe {
            SendMessageW(ctl, WM_SETFONT, font as WPARAM, 1);
        }
        ctl
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_CREATE => {
                let font_name = wide("Segoe UI");
                let font = unsafe {
                    CreateFontW(-14, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, font_name.as_ptr())
                };
                let mono_name = wide("Consolas");
                let mono = unsafe {
                    CreateFontW(-13, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, mono_name.as_ptr())
                };

                unsafe {
                    create_ctl(hwnd, "STATIC", "Input (file, cartella o archivio — puoi anche trascinarlo qui):", 0, 0, 16, 14, 590, 20, 0, font);
                    create_ctl(hwnd, "EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 16, 36, 420, 26, IDC_INPUT, font);
                    create_ctl(hwnd, "BUTTON", "File...", WS_TABSTOP | BS_PUSHBUTTON, 0, 444, 35, 76, 28, IDC_BTN_FILE, font);
                    create_ctl(hwnd, "BUTTON", "Cartella...", WS_TABSTOP | BS_PUSHBUTTON, 0, 526, 35, 86, 28, IDC_BTN_FOLDER, font);

                    create_ctl(hwnd, "STATIC", "Output (archivio da creare o cartella di destinazione):", 0, 0, 16, 74, 590, 20, 0, font);
                    create_ctl(hwnd, "EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, 16, 96, 496, 26, IDC_OUTPUT, font);
                    create_ctl(hwnd, "BUTTON", "Sfoglia...", WS_TABSTOP | BS_PUSHBUTTON, 0, 520, 95, 92, 28, IDC_BTN_OUT, font);

                    create_ctl(hwnd, "STATIC", "Formato:", 0, 0, 16, 136, 65, 20, 0, font);
                    let cb_fmt = create_ctl(hwnd, "COMBOBOX", "", WS_TABSTOP | CBS_DROPDOWNLIST, 0, 82, 133, 165, 200, IDC_FORMAT, font);
                    for (label, _) in FORMATS {
                        let w = wide(label);
                        SendMessageW(cb_fmt, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                    }
                    SendMessageW(cb_fmt, CB_SETCURSEL, 0, 0);

                    create_ctl(hwnd, "STATIC", "Livello:", 0, 0, 260, 136, 52, 20, 0, font);
                    let cb_lvl = create_ctl(hwnd, "COMBOBOX", "", WS_TABSTOP | CBS_DROPDOWNLIST, 0, 314, 133, 128, 200, IDC_LEVEL, font);
                    for (label, _) in LEVELS {
                        let w = wide(label);
                        SendMessageW(cb_lvl, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                    }
                    SendMessageW(cb_lvl, CB_SETCURSEL, 0, 0);

                    create_ctl(hwnd, "STATIC", "Password:", 0, 0, 452, 136, 64, 20, 0, font);
                    create_ctl(hwnd, "EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, WS_EX_CLIENTEDGE, 518, 133, 94, 24, IDC_PASS, font);

                    create_ctl(hwnd, "BUTTON", "Comprimi", WS_TABSTOP | BS_DEFPUSHBUTTON, 0, 16, 174, 142, 34, IDC_BTN_COMPRESS, font);
                    create_ctl(hwnd, "BUTTON", "Estrai", WS_TABSTOP | BS_PUSHBUTTON, 0, 168, 174, 142, 34, IDC_BTN_EXTRACT, font);
                    create_ctl(hwnd, "BUTTON", "Verifica (CRC)", WS_TABSTOP | BS_PUSHBUTTON, 0, 320, 174, 142, 34, IDC_BTN_TEST, font);
                    create_ctl(hwnd, "BUTTON", "Lista contenuto", WS_TABSTOP | BS_PUSHBUTTON, 0, 472, 174, 140, 34, IDC_BTN_LIST, font);

                    create_ctl(hwnd, "STATIC", "Output / Log:", 0, 0, 16, 218, 150, 20, 0, font);
                    create_ctl(
                        hwnd,
                        "EDIT",
                        "Pronto. Trascina un file, una cartella o un archivio sulla finestra.\r\nFormati supportati: .zip, .7z, .tar.zst, .tar.xz, .tar.bz2, .tar.gz, .tar, .rar.",
                        ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL | WS_BORDER,
                        WS_EX_CLIENTEDGE,
                        16,
                        240,
                        596,
                        226,
                        IDC_LOG,
                        mono,
                    );
                }

                // Pre-fill if launched from Windows Explorer right-click menu.
                if let Ok(mut guard) = INIT_ARGS.lock()
                    && let Some((mode, path)) = guard.take()
                {
                    let s = path.to_string_lossy().into_owned();
                    set_text(hwnd, IDC_INPUT, &s);
                    suggest_output(hwnd, &s, Some(mode == "extract"));
                    set_text(
                        hwnd,
                        IDC_LOG,
                        &format!(
                            "Pronto ({}). Controlla formato/opzioni e premi {}.\r\n",
                            if mode == "extract" { "Estrazione" } else { "Compressione" },
                            if mode == "extract" { "Estrai" } else { "Comprimi" }
                        ),
                    );
                }
                0
            }
            WM_DROPFILES => {
                let hdrop = wp as HDROP;
                let mut buf = vec![0u16; 32768];
                let len = unsafe { DragQueryFileW(hdrop, 0, buf.as_mut_ptr(), buf.len() as u32) };
                unsafe { DragFinish(hdrop) };
                if len > 0 {
                    let path = std::ffi::OsString::from_wide(&buf[..len as usize])
                        .to_string_lossy()
                        .into_owned();
                    set_text(hwnd, IDC_INPUT, &path);
                    suggest_output(hwnd, &path, None);
                }
                0
            }
            WM_COMMAND => {
                let id = (wp & 0xFFFF) as i32;
                let code = ((wp >> 16) & 0xFFFF) as u16;
                match id {
                    IDC_BTN_FILE => {
                        if let Some(p) = pick_file(hwnd, false) {
                            set_text(hwnd, IDC_INPUT, &p);
                            suggest_output(hwnd, &p, None);
                        }
                    }
                    IDC_BTN_FOLDER => {
                        if let Some(p) = pick_folder(hwnd, "Seleziona cartella da comprimere") {
                            set_text(hwnd, IDC_INPUT, &p);
                            suggest_output(hwnd, &p, Some(false));
                        }
                    }
                    IDC_BTN_OUT => {
                        let input = get_text(hwnd, IDC_INPUT);
                        let p = Path::new(input.trim());
                        let picked = if is_archive_path(p) {
                            pick_folder(hwnd, "Seleziona cartella di estrazione")
                        } else {
                            pick_file(hwnd, true)
                        };
                        if let Some(out) = picked {
                            set_text(hwnd, IDC_OUTPUT, &out);
                        }
                    }
                    IDC_FORMAT if code == CBN_SELCHANGE => {
                        let input = get_text(hwnd, IDC_INPUT);
                        if !input.trim().is_empty() && !is_archive_path(Path::new(input.trim())) {
                            suggest_output(hwnd, &input, Some(false));
                        }
                    }
                    IDC_BTN_COMPRESS => {
                        let input = get_text(hwnd, IDC_INPUT);
                        let mut output = get_text(hwnd, IDC_OUTPUT);
                        if input.trim().is_empty() {
                            set_text(hwnd, IDC_LOG, "Seleziona prima un file o una cartella da comprimere.");
                            return 0;
                        }
                        if output.trim().is_empty() {
                            suggest_output(hwnd, &input, Some(false));
                            output = get_text(hwnd, IDC_OUTPUT);
                        }
                        let mut args = vec![
                            "c".to_string(),
                            "-l".to_string(),
                            selected_level(hwnd).to_string(),
                        ];
                        let pw = get_text(hwnd, IDC_PASS);
                        if !pw.is_empty() {
                            args.push("-p".to_string());
                            args.push(pw);
                        }
                        args.push(output.trim().to_string());
                        args.push(input.trim().to_string());
                        run_cli_async(hwnd, args, "Compressione in corso");
                    }
                    IDC_BTN_EXTRACT => {
                        let input = get_text(hwnd, IDC_INPUT);
                        let mut output = get_text(hwnd, IDC_OUTPUT);
                        if input.trim().is_empty() {
                            set_text(hwnd, IDC_LOG, "Seleziona prima un archivio da estrarre.");
                            return 0;
                        }
                        if output.trim().is_empty() {
                            suggest_output(hwnd, &input, Some(true));
                            output = get_text(hwnd, IDC_OUTPUT);
                        }
                        let mut args = vec!["x".to_string()];
                        let pw = get_text(hwnd, IDC_PASS);
                        if !pw.is_empty() {
                            args.push("-p".to_string());
                            args.push(pw);
                        }
                        args.push(input.trim().to_string());
                        args.push(output.trim().to_string());
                        run_cli_async(hwnd, args, "Estrazione in corso");
                    }
                    IDC_BTN_TEST => {
                        let input = get_text(hwnd, IDC_INPUT);
                        if input.trim().is_empty() {
                            set_text(hwnd, IDC_LOG, "Seleziona prima un archivio da verificare.");
                            return 0;
                        }
                        let mut args = vec!["t".to_string()];
                        let pw = get_text(hwnd, IDC_PASS);
                        if !pw.is_empty() {
                            args.push("-p".to_string());
                            args.push(pw);
                        }
                        args.push(input.trim().to_string());
                        run_cli_async(hwnd, args, "Verifica integrita in corso");
                    }
                    IDC_BTN_LIST => {
                        let input = get_text(hwnd, IDC_INPUT);
                        if input.trim().is_empty() {
                            set_text(hwnd, IDC_LOG, "Seleziona prima un archivio da elencare.");
                            return 0;
                        }
                        let mut args = vec!["l".to_string()];
                        let pw = get_text(hwnd, IDC_PASS);
                        if !pw.is_empty() {
                            args.push("-p".to_string());
                            args.push(pw);
                        }
                        args.push(input.trim().to_string());
                        run_cli_async(hwnd, args, "Lettura contenuto");
                    }
                    _ => {}
                }
                0
            }
            WM_APP_DONE => {
                set_buttons_enabled(hwnd, true);
                if let Ok(mut guard) = RESULT_MSG.lock()
                    && let Some(msg) = guard.take()
                {
                    set_text(hwnd, IDC_LOG, &msg);
                }
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
        }
    }

    pub fn run() {
        let mut args = std::env::args().skip(1);
        if let Some(first) = args.next() {
            if first == "--compress" {
                if let Some(p) = args.next() {
                    *INIT_ARGS.lock().unwrap() = Some(("compress".into(), PathBuf::from(p)));
                }
            } else if first == "--extract" {
                if let Some(p) = args.next() {
                    *INIT_ARGS.lock().unwrap() = Some(("extract".into(), PathBuf::from(p)));
                }
            } else {
                let p = PathBuf::from(first);
                let mode = if is_archive_path(&p) { "extract" } else { "compress" };
                *INIT_ARGS.lock().unwrap() = Some((mode.into(), p));
            }
        }

        unsafe {
            let _ = CoInitializeEx(core::ptr::null_mut(), 2); // COINIT_APARTMENTTHREADED
            let hinst = GetModuleHandleW(core::ptr::null());
            let class_name = wide("RustZipGuiWindow");
            let title = wide("rustzip — Compressore & Estrattore Universale");

            let wc = WndClassExW {
                cb_size: core::mem::size_of::<WndClassExW>() as u32,
                style: 0,
                lpfn_wnd_proc: wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: 0,
                h_cursor: LoadCursorW(0, IDC_ARROW),
                hbr_background: (COLOR_BTNFACE + 1) as HBRUSH,
                lpsz_menu_name: core::ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
                h_icon_sm: 0,
            };
            let _ = COLOR_WINDOW;
            RegisterClassExW(&wc);

            let width = 640;
            let height = 520;
            let x = (GetSystemMetrics(SM_CXSCREEN) - width) / 2;
            let y = (GetSystemMetrics(SM_CYSCREEN) - height) / 2;
            let style = (WS_OVERLAPPEDWINDOW & !WS_MAXIMIZEBOX & !WS_THICKFRAME) | WS_VISIBLE;

            let hwnd = CreateWindowExW(
                WS_EX_ACCEPTFILES,
                class_name.as_ptr(),
                title.as_ptr(),
                style,
                x.max(0),
                y.max(0),
                width,
                height,
                0,
                0,
                hinst,
                core::ptr::null(),
            );
            if hwnd == 0 {
                return;
            }
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);

            let mut msg: Msg = core::mem::zeroed();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}
