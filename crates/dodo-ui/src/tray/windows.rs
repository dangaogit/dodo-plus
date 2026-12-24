//! A hidden top-level window (not HWND_MESSAGE) receives TaskbarCreated broadcasts.
//! Only its pump thread owns shell resources. No synchronous cross-thread window messages.
use super::{Events, MenuRow, TrayAction, TraySnapshot};
use std::{
    cell::{Cell, OnceCell},
    ffi::c_void,
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicPtr, Ordering},
    },
    thread,
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        System::{
            LibraryLoader::GetModuleHandleW,
            Threading::{CreateMutexW, GetCurrentProcessId},
        },
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::w,
};

const CLASS: *const u16 = w!("DodoPlus.TrayHost");
const TRAY_CLICK: u32 = WM_APP + 1;
const WM_DODO_TRAY_SHOW: u32 = WM_APP + 2;
const UPDATE: u32 = WM_APP + 3;
const SHOW: u32 = WM_APP + 4;
const RETRY: usize = 1;
const FOCUS: usize = 2;

pub(crate) struct Instance(HANDLE);
impl Drop for Instance {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub(crate) fn start_gui() -> Result<Option<Instance>, String> {
    unsafe {
        let mutex = CreateMutexW(null(), 0, w!("Local\\DodoPlusUiSingleInstance"));
        if mutex.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let guard = Instance(mutex);
        if GetLastError() == ERROR_ALREADY_EXISTS {
            // The first launch may still be constructing its window.
            for _ in 0..50 {
                let hwnd = FindWindowW(CLASS, null());
                let mut pid = 0;
                if !hwnd.is_null() && GetWindowThreadProcessId(hwnd, &mut pid) != 0 {
                    AllowSetForegroundWindow(pid);
                    if PostMessageW(hwnd, WM_DODO_TRAY_SHOW, 0, 0) != 0 {
                        return Ok(None);
                    }
                }
                thread::sleep(Duration::from_millis(60));
            }
            return Err("The running Dodo Plus window could not be reached".into());
        }
        if GetSystemMetrics(SM_REMOTESESSION) != 0
            && std::env::var_os("OXIVIEW_FORCE_CPU").is_none()
        {
            // Environment updates are thread-safe on Windows and precede oxiview startup.
            std::env::set_var("OXIVIEW_FORCE_CPU", "1");
        }
        Ok(Some(guard))
    }
}

struct Icon(HICON);
impl Icon {
    fn load(module: HINSTANCE, size: i32) -> Option<Self> {
        // No LR_SHARED: both paths return an owned handle.
        let image = unsafe {
            LoadImageW(
                module,
                1 as *const u16,
                IMAGE_ICON,
                size,
                size,
                LR_DEFAULTCOLOR,
            )
        };
        if !image.is_null() {
            return Some(Self(image));
        }
        let group = include_bytes!(concat!(env!("OUT_DIR"), "/dodo_app_icon.grp"));
        let ico = include_bytes!("../../../dodo-bridge/win_icon/AppIcon.ico");
        let id =
            unsafe { LookupIconIdFromDirectoryEx(group.as_ptr(), 1, size, size, LR_DEFAULTCOLOR) };
        let index = usize::try_from(id).ok()?.checked_sub(1)?;
        let entry = ico[6..].chunks_exact(16).nth(index)?;
        let len = u32::from_le_bytes(entry[8..12].try_into().ok()?);
        let offset = u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize;
        let bytes = ico.get(offset..)?.get(..len as usize)?;
        let icon = unsafe {
            CreateIconFromResourceEx(bytes.as_ptr(), len, 1, 0x30000, size, size, LR_DEFAULTCOLOR)
        };
        (!icon.is_null()).then_some(Self(icon))
    }
}
impl Drop for Icon {
    fn drop(&mut self) {
        unsafe {
            DestroyIcon(self.0);
        }
    }
}

struct Shared {
    host: AtomicPtr<c_void>,
    main: AtomicPtr<c_void>,
    registered: AtomicBool,
    stopping: AtomicBool,
    snapshot: Mutex<TraySnapshot>,
}

impl Shared {
    fn post(&self, msg: u32) {
        let host = self.host.load(Ordering::Acquire);
        if !host.is_null() {
            unsafe {
                PostMessageW(host, msg, 0, 0);
            }
        }
    }

    fn snapshot(&self) -> TraySnapshot {
        *self.snapshot.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(super) struct Tray {
    shared: Arc<Shared>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Tray {
    pub fn new(snapshot: TraySnapshot, events: Events) -> Option<Self> {
        let shared = Arc::new(Shared {
            host: AtomicPtr::default(),
            main: AtomicPtr::default(),
            registered: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            snapshot: Mutex::new(snapshot),
        });
        let state = shared.clone();
        let thread = thread::Builder::new()
            .name("dodo-tray".into())
            .spawn(move || pump(state, events))
            .ok()?;
        Some(Self {
            shared,
            thread: Some(thread),
        })
    }

    pub fn update(&self, snapshot: TraySnapshot) {
        *self
            .shared
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = snapshot;
        self.shared.post(UPDATE);
    }

    pub fn hide(&self) -> bool {
        let main = self.shared.main.load(Ordering::Acquire);
        !main.is_null()
            && self.shared.registered.load(Ordering::Acquire)
            && unsafe { ShowWindowAsync(main, SW_HIDE) != 0 }
    }

    pub fn show(&self) {
        self.shared.post(SHOW);
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        self.shared.post(WM_CANCELMODE);
        self.shared.post(WM_CLOSE);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct State {
    shared: Arc<Shared>,
    events: Events,
    taskbar_created: u32,
    big: Icon,
    small: Icon,
    pending_show: Cell<bool>,
}

thread_local! {
    static STATE: OnceCell<State> = const { OnceCell::new() };
}

unsafe extern "system" fn find_main(hwnd: HWND, param: LPARAM) -> i32 {
    let mut pid = 0;
    let mut class = [0u16; 64];
    // SAFETY: EnumWindows runs synchronously with a live pointer to the caller's HWND.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == GetCurrentProcessId() {
            let len = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
            if class[..len as usize]
                .iter()
                .copied()
                .eq("oxiview.NativeWindow".encode_utf16())
            {
                *(param as *mut HWND) = hwnd;
                return 0;
            }
        }
    }
    1
}

impl State {
    fn bind(&self, host: HWND) {
        unsafe {
            if self.shared.main.load(Ordering::Acquire).is_null() {
                let mut main: HWND = null_mut();
                EnumWindows(Some(find_main), (&mut main as *mut HWND) as isize);
                if !main.is_null() {
                    for (kind, class, icon) in [
                        (ICON_BIG, GCLP_HICON, &self.big),
                        (ICON_SMALL, GCLP_HICONSM, &self.small),
                    ] {
                        SetClassLongPtrW(main, class, icon.0 as isize);
                        PostMessageW(main, WM_SETICON, kind as usize, icon.0 as isize);
                    }
                    self.shared.main.store(main, Ordering::Release);
                    if self.pending_show.take() {
                        self.show(host);
                    }
                }
            }
            if !self.shared.registered.load(Ordering::Acquire) {
                let added = self.notify(host, NIM_ADD);
                self.shared.registered.store(added, Ordering::Release);
            }
            if self.shared.main.load(Ordering::Acquire).is_null()
                || !self.shared.registered.load(Ordering::Acquire)
            {
                SetTimer(host, RETRY, 500, None);
            } else {
                KillTimer(host, RETRY);
            }
        }
    }

    fn show(&self, host: HWND) {
        let main = self.shared.main.load(Ordering::Acquire);
        if main.is_null() {
            self.pending_show.set(true);
            return;
        }
        unsafe {
            ShowWindowAsync(
                main,
                if IsIconic(main) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOW
                },
            );
            // SW_SHOW is queued on the native thread. Retry foreground activation
            // after the window becomes visible if the first call raced it.
            if IsWindowVisible(main) == 0 || SetForegroundWindow(main) == 0 {
                SetTimer(host, FOCUS, 100, None);
            }
        }
    }

    fn notify(&self, host: HWND, op: NOTIFY_ICON_MESSAGE) -> bool {
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: host,
            uID: 1,
            uFlags: NIF_ICON | NIF_TIP | NIF_MESSAGE,
            uCallbackMessage: TRAY_CLICK,
            hIcon: self.small.0,
            ..Default::default()
        };
        let mut used = 0;
        for ch in self.shared.snapshot().tooltip().chars() {
            if used + ch.len_utf16() >= data.szTip.len() {
                break;
            }
            used += ch.encode_utf16(&mut data.szTip[used..]).len();
        }
        unsafe { Shell_NotifyIconW(op, &data) != 0 }
    }

    fn menu(&self, host: HWND) {
        let rows = self.shared.snapshot().menu();
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            for (i, row) in rows.iter().enumerate() {
                let (title, flags) = match row {
                    MenuRow::Separator => ("", MF_SEPARATOR),
                    MenuRow::Status(text) => (text.as_str(), MF_GRAYED),
                    MenuRow::Item(title, _, checked, enabled) => {
                        let mut flags = MF_STRING;
                        if *checked {
                            flags |= MF_CHECKED;
                        }
                        if !enabled {
                            flags |= MF_GRAYED;
                        }
                        (*title, flags)
                    }
                };
                let label: Vec<u16> = title.encode_utf16().chain([0]).collect();
                AppendMenuW(menu, flags, i + 1, label.as_ptr());
            }
            let mut p = POINT::default();
            GetCursorPos(&mut p);
            SetForegroundWindow(host);
            let id = TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                p.x,
                p.y,
                0,
                host,
                null(),
            );
            PostMessageW(host, WM_NULL, 0, 0);
            DestroyMenu(menu);
            if id > 0
                && let Some(MenuRow::Item(_, action, _, true)) = rows.get(id as usize - 1)
            {
                self.events.send(*action);
            }
        }
    }
}

unsafe extern "system" fn proc(host: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    STATE.with(|slot| {
        let default = || unsafe { DefWindowProcW(host, msg, w, l) };
        let Some(s) = slot.get() else {
            return default();
        };
        match msg {
            WM_DODO_TRAY_SHOW => s.events.send(TrayAction::ShowWindow),
            TRAY_CLICK => match l as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => s.events.send(TrayAction::ShowWindow),
                WM_RBUTTONUP => s.menu(host),
                _ => {}
            },
            SHOW => s.show(host),
            UPDATE => {
                if !s.notify(host, NIM_MODIFY) {
                    s.shared.registered.store(false, Ordering::Release);
                    s.bind(host);
                }
            }
            WM_TIMER if w == RETRY => s.bind(host),
            WM_TIMER if w == FOCUS => unsafe {
                KillTimer(host, FOCUS);
                SetForegroundWindow(s.shared.main.load(Ordering::Acquire));
            },
            WM_CLOSE if s.shared.stopping.load(Ordering::Acquire) => unsafe {
                PostQuitMessage(0);
            },
            WM_CLOSE => {}
            WM_ENDSESSION if w != 0 => s.events.send(TrayAction::Quit),
            _ if msg != 0 && msg == s.taskbar_created => {
                s.shared.registered.store(false, Ordering::Release);
                s.bind(host);
            }
            _ => return default(),
        }
        0
    })
}

fn pump(shared: Arc<Shared>, events: Events) {
    // SAFETY: Class, window and icons belong to this thread. STATE is immutable
    // after installation, allowing nested window callbacks during TrackPopupMenu.
    unsafe {
        let module = GetModuleHandleW(null());
        let Some(big) = Icon::load(module, GetSystemMetrics(SM_CXICON)) else {
            return;
        };
        let Some(small) = Icon::load(module, GetSystemMetrics(SM_CXSMICON)) else {
            return;
        };
        let class = WNDCLASSW {
            hInstance: module,
            lpszClassName: CLASS,
            lpfnWndProc: Some(proc),
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            return;
        }
        let host = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            CLASS,
            null(),
            WS_POPUP,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            module,
            null(),
        );
        if !host.is_null() {
            shared.host.store(host, Ordering::SeqCst);
            STATE.with(|slot| {
                let state = slot.get_or_init(|| State {
                    shared: shared.clone(),
                    events,
                    big,
                    small,
                    pending_show: Cell::new(false),
                    taskbar_created: RegisterWindowMessageW(w!("TaskbarCreated")),
                });
                state.bind(host);
                let mut msg = MSG::default();
                while !shared.stopping.load(Ordering::SeqCst)
                    && GetMessageW(&mut msg, null_mut(), 0, 0) > 0
                {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                shared.registered.store(false, Ordering::Release);
                state.notify(host, NIM_DELETE);
                shared.host.store(null_mut(), Ordering::Release);
                DestroyWindow(host);
            });
        }
        UnregisterClassW(CLASS, module);
    }
}
