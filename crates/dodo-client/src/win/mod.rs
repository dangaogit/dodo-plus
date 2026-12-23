//! Windows service and in-process capture backend.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("Dodo Plus requires 64-bit Windows");

pub(crate) mod evidence;
pub(crate) mod netcfg;
pub(crate) mod protector;
pub mod service;
mod wfp;
pub(crate) mod wintun_adapter;

use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    },
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
    System::LibraryLoader::*,
};

pub fn verify_wfp_hold() -> anyhow::Result<()> {
    use std::io::Write;
    let _lock = dodo_bridge::lifecycle::InstanceLock::capture()?;
    let _engine = wfp::Engine::open(1, "10.8.0.1".parse()?, true, true)?;
    println!("WFP_READY");
    std::io::stdout().flush()?;
    loop {
        std::thread::park();
    }
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
fn check(code: u32) -> io::Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn executable() -> io::Result<PathBuf> {
    let mut buf = vec![0; 32768];
    let len =
        unsafe { GetModuleFileNameW(null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    let path = PathBuf::from(OsString::from_wide(&buf[..len]));
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(path)
}
fn reject_reparse(path: &Path) -> io::Result<()> {
    for p in path.ancestors().filter(|p| p.is_absolute()) {
        if p.symlink_metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing reparse point",
            ));
        }
    }
    Ok(())
}
pub(crate) fn program_data() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()))
        .join(dodo_bridge::control::WINDOWS_PROGRAM_DATA_SUBDIR)
}
struct Descriptor(PSECURITY_DESCRIPTOR);
impl Descriptor {
    fn new(sddl: &str) -> io::Result<Self> {
        let mut p = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut p,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(p))
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
const PIPE_ACL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
const DIR_ACL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
pub(crate) fn pipe(
    name: &str,
    first: bool,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let sd = Descriptor::new(PIPE_ACL)?;
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as _,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // CreateNamedPipe copies the descriptor before returning.
    unsafe {
        tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut sa).cast())
    }
}
pub fn secure_dir() -> io::Result<()> {
    let dir = program_data();
    let sd = Descriptor::new(DIR_ACL)?;
    reject_reparse(dir.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    let path = wide(&dir);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as _,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    if unsafe { windows_sys::Win32::Storage::FileSystem::CreateDirectoryW(path.as_ptr(), &sa) } == 0
    {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err);
        }
    }
    reject_reparse(&dir)?;
    if !dir.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if unsafe {
        SetFileSecurityW(
            path.as_ptr(),
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            sd.0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[test]
fn descriptors_and_local_pipe() {
    use dodo_bridge::control::*;
    for acl in [PIPE_ACL, DIR_ACL] {
        Descriptor::new(acl).unwrap();
    }
    assert_eq!(
        windows_pipe_path(Path::new(DEFAULT_CONTROL_ENDPOINT)).unwrap(),
        r"\\.\pipe\dodo-plus-client"
    );
}
