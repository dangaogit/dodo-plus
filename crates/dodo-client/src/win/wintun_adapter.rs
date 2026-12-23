//! The DLL, adapter and session outlive the reader and all outstanding sends.
use super::{executable, reject_reparse, wide};
use crate::tun_io::{TUN_BATCH_PACKETS, WindowsTunHandle};
use anyhow::{Context, Result, ensure};
use dodo_bridge::control::{WINDOWS_WINTUN_ADAPTER_NAME, WINDOWS_WINTUN_TUNNEL_TYPE};
use std::{
    collections::VecDeque,
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr::{null, null_mut},
    sync::Arc,
    thread,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Security::WinTrust::*,
        Storage::FileSystem::FILE_SHARE_READ,
        System::{LibraryLoader::*, Threading::*},
    },
    core::GUID,
};

const ADAPTER_ID: GUID = GUID::from_u128(0x0d0d0a77_12b8_47aa_8001_aa0d0d0a7721);
struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

fn load() -> Result<Library> {
    let path = executable()?.with_file_name("wintun.dll");
    reject_reparse(&path)?;
    // Deny writers and deletion between verification and loading.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    #[cfg(target_arch = "x86_64")]
    const SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
    #[cfg(target_arch = "aarch64")]
    const SHA256: &str = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80";
    use std::io::{Read, Seek};
    let mut hash = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buf = [0; 16384];
    loop {
        let n = (&file).read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    let actual: String = hash
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    ensure!(actual == SHA256, "expected official Wintun 0.14.1 SHA-256");
    (&file).rewind()?;
    let name = wide(&path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as _,
        pcwszFilePath: name.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let mut trust = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as _,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let code =
        unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &mut policy, (&raw mut trust).cast()) };
    ensure!(
        code == 0,
        "wintun.dll Authenticode verification failed: {code:#x}"
    );
    let module = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    Ok(Library(module))
}

macro_rules! api {
    ($($field:ident : $symbol:ident ($($arg:ty),*) -> $ret:ty),* $(,)?) => {
        struct Api {
            _library: Library,
            $($field: unsafe extern "system" fn($($arg),*) -> $ret,)*
        }
        impl Api {
            fn new() -> Result<Self> {
                let lib = load()?;
                // Each signature follows wintun.h. No function pointer escapes the library guard.
                Ok(Self {
                    $($field: unsafe {
                        let name = concat!(stringify!($symbol), "\0");
                        let p = GetProcAddress(lib.0, name.as_ptr()).context(stringify!($symbol))?;
                        std::mem::transmute::<
                            unsafe extern "system" fn() -> isize,
                            unsafe extern "system" fn($($arg),*) -> $ret
                        >(p)
                    },)*
                    _library: lib,
                })
            }
        }
    }
}
api! {
    create: WintunCreateAdapter(*const u16, *const u16, *const GUID) -> HANDLE,
    open: WintunOpenAdapter(*const u16) -> HANDLE,
    close: WintunCloseAdapter(HANDLE) -> (),
    luid: WintunGetAdapterLUID(HANDLE, *mut u64) -> (),
    start: WintunStartSession(HANDLE, u32) -> HANDLE,
    end: WintunEndSession(HANDLE) -> (),
    event: WintunGetReadWaitEvent(HANDLE) -> HANDLE,
    receive: WintunReceivePacket(HANDLE, *mut u32) -> *mut u8,
    release: WintunReleaseReceivePacket(HANDLE, *mut u8) -> (),
    allocate: WintunAllocateSendPacket(HANDLE, u32) -> *mut u8,
    send: WintunSendPacket(HANDLE, *mut u8) -> (),
}
impl Api {
    fn cleanup(&self) {
        unsafe {
            let old = (self.open)(wide(WINDOWS_WINTUN_ADAPTER_NAME).as_ptr());
            if !old.is_null() {
                (self.close)(old)
            }
        }
    }
}
pub(super) fn cleanup() {
    if let Ok(api) = Api::new() {
        api.cleanup()
    }
}
struct Session {
    api: Api,
    adapter: HANDLE,
    session: HANDLE,
    shutdown: HANDLE,
}
// Wintun permits simultaneous receive/send. The last Arc closes handles after join.
unsafe impl Send for Session {}
unsafe impl Sync for Session {}
impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            if !self.shutdown.is_null() {
                CloseHandle(self.shutdown);
            }
            if !self.session.is_null() {
                (self.api.end)(self.session);
            }
            (self.api.close)(self.adapter);
        }
    }
}
pub(crate) struct Ring {
    session: Arc<Session>,
    reader: Option<thread::JoinHandle<()>>,
}
impl Drop for Ring {
    fn drop(&mut self) {
        unsafe {
            SetEvent(self.session.shutdown);
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
impl Ring {
    pub(super) fn start() -> Result<(u64, WindowsTunHandle)> {
        let api = Api::new()?;
        api.cleanup();
        unsafe {
            let adapter = (api.create)(
                wide(WINDOWS_WINTUN_ADAPTER_NAME).as_ptr(),
                wide(WINDOWS_WINTUN_TUNNEL_TYPE).as_ptr(),
                &ADAPTER_ID,
            );
            if adapter.is_null() {
                return Err(io::Error::last_os_error()).context("WintunCreateAdapter");
            }
            let mut s = Session {
                api,
                adapter,
                session: null_mut(),
                shutdown: null_mut(),
            };
            let mut luid = 0;
            (s.api.luid)(adapter, &mut luid);
            s.session = (s.api.start)(adapter, 0x40_0000);
            if s.session.is_null() {
                return Err(io::Error::last_os_error()).context("WintunStartSession");
            }
            s.shutdown = CreateEventW(null(), 1, 0, null());
            if s.shutdown.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            let session = Arc::new(s);
            let worker = session.clone();
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            let reader = thread::Builder::new()
                .name("wintun-reader".into())
                .spawn(move || {
                    if let Err(e) = worker.read(tx) {
                        tracing::warn!(%e,"Wintun read stopped");
                    }
                })?;
            Ok((
                luid,
                WindowsTunHandle::ring(
                    rx,
                    Self {
                        session,
                        reader: Some(reader),
                    },
                ),
            ))
        }
    }
    pub(crate) fn send(&self, data: &[u8]) -> io::Result<()> {
        let s = &self.session;
        unsafe {
            let packet = (s.api.allocate)(s.session, data.len() as u32);
            if packet.is_null() {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                    use std::sync::atomic::{AtomicU64, Ordering};
                    static DROPS: AtomicU64 = AtomicU64::new(0);
                    let drops = DROPS.fetch_add(1, Ordering::Relaxed) + 1;
                    if drops.is_power_of_two() {
                        tracing::warn!(drops, "Wintun send ring full");
                    }
                    return Ok(());
                }
                return Err(err);
            }
            std::ptr::copy_nonoverlapping(data.as_ptr(), packet, data.len());
            (s.api.send)(s.session, packet);
        }
        Ok(())
    }
}
impl Session {
    fn read(&self, tx: tokio::sync::mpsc::Sender<VecDeque<Vec<u8>>>) -> io::Result<()> {
        unsafe {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
            let events = [self.shutdown, (self.api.event)(self.session)];
            loop {
                let mut packets = VecDeque::with_capacity(TUN_BATCH_PACKETS);
                while packets.len() < TUN_BATCH_PACKETS {
                    let mut len = 0;
                    let packet = (self.api.receive)(self.session, &mut len);
                    if packet.is_null() {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() != Some(ERROR_NO_MORE_ITEMS as i32) {
                            return Err(err);
                        }
                        break;
                    }
                    let copy = std::slice::from_raw_parts(packet, len as usize).to_vec();
                    (self.api.release)(self.session, packet);
                    packets.push_back(copy);
                }
                if packets.is_empty() {
                    match WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) {
                        WAIT_OBJECT_0 => return Ok(()),
                        n if n == WAIT_OBJECT_0 + 1 => continue,
                        _ => return Err(io::Error::last_os_error()),
                    }
                } else if tx.blocking_send(packets).is_err() {
                    return Ok(());
                }
            }
        }
    }
}

#[test]
fn executable_relative_driver_is_absolute() {
    let exe = executable().unwrap();
    let dll = exe.with_file_name("wintun.dll");
    assert!(dll.is_absolute());
    assert_eq!(exe.parent(), dll.parent());
}
