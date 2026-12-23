use super::DEFAULT_CONTROL_ENDPOINT;
use crate::windows::{name_hash, owned, wait_ms, wide};
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, GENERIC_READ,
        GENERIC_WRITE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_TYPE_PIPE, GetFileType, OPEN_EXISTING, ReadFile,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED},
        Pipes::WaitNamedPipeW,
        Threading::{CreateEventW, INFINITE},
    },
};

use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::{Authorization::ConvertSidToStringSidW, *},
    System::{
        Pipes::{GetNamedPipeServerProcessId, ImpersonateNamedPipeClient},
        Services::*,
        Threading::*,
    },
};

fn token_sid(token: HANDLE) -> io::Result<String> {
    let mut size = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size);
        if size < size_of::<TOKEN_USER>() as u32 {
            return Err(io::Error::last_os_error());
        }
        let mut data = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        let user = data.as_mut_ptr().cast::<TOKEN_USER>();
        if GetTokenInformation(token, TokenUser, user.cast(), size, &mut size) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut text = null_mut();
        if ConvertSidToStringSidW((*user).User.Sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(sid)
    }
}

/// Call synchronously after reading the request. Never cross an await while impersonating.
pub fn pipe_client_sid(pipe: &impl AsRawHandle) -> io::Result<String> {
    unsafe {
        if ImpersonateNamedPipeClient(pipe.as_raw_handle()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut token = null_mut();
        let ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
        let err = io::Error::last_os_error();
        if RevertToSelf() == 0 {
            std::process::abort();
        }
        if ok == 0 {
            return Err(err);
        }
        let token = owned(token)?;
        token_sid(token.as_raw_handle())
    }
}

fn running_service(pid: u32) -> bool {
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let svc = OpenServiceW(
            scm,
            wide(super::WINDOWS_SERVICE_NAME).as_ptr(),
            SERVICE_QUERY_STATUS,
        );
        CloseServiceHandle(scm);
        if svc.is_null() {
            return false;
        }
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut size = 0;
        let ok = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as _,
            &mut size,
        );
        CloseServiceHandle(svc);
        ok != 0 && status.dwCurrentState == SERVICE_RUNNING && status.dwProcessId == pid
    }
}
fn process_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        owned(token)
    }
}
pub fn current_user_sid() -> io::Result<String> {
    token_sid(process_token(unsafe { GetCurrentProcess() })?.as_raw_handle())
}

fn verify_server(pipe: HANDLE) -> io::Result<()> {
    unsafe {
        let mut pid = 0;
        if GetNamedPipeServerProcessId(pipe, &mut pid) == 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == GetCurrentProcessId() || running_service(pid) {
            return Ok(());
        }
        let process = owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid))?;
        let token = process_token(process.as_raw_handle())?;
        let sid = token_sid(token.as_raw_handle())?;
        let mut elevated = TOKEN_ELEVATION::default();
        let mut size = 0;
        if sid == "S-1-5-18"
            || sid == current_user_sid()?
            || (GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevated).cast(),
                size_of::<TOKEN_ELEVATION>() as _,
                &mut size,
            ) != 0
                && elevated.TokenIsElevated != 0)
        {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "untrusted control pipe server",
        ))
    }
}

/// Both server and client must use this mapping for legacy socket paths.
/// Never pass an arbitrary file or remote UNC path to CreateFileW.
pub fn windows_pipe_path(endpoint: &Path) -> io::Result<String> {
    const PREFIX: &str = r"\\.\pipe\";
    let path = endpoint.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    if path.is_empty() || path.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if path.eq_ignore_ascii_case("/tmp/dodo-plus-client.sock") {
        return Ok(DEFAULT_CONTROL_ENDPOINT.to_owned());
    }
    if path
        .get(..PREFIX.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(PREFIX))
    {
        let name = &path[PREFIX.len()..];
        if name.is_empty() || name.contains(['/', '\\']) || matches!(name, "." | "..") {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        return Ok(format!("{PREFIX}{name}"));
    }
    if !path.contains(['/', '\\', ':']) && !matches!(path, "." | "..") {
        return Ok(format!("{PREFIX}{path}"));
    }
    Ok(format!("{PREFIX}dodo-plus-{:016x}", name_hash(path)))
}

#[derive(Debug)]
pub struct ControlClientStream {
    pipe: OwnedHandle,
    event: OwnedHandle,
    timeout_ms: AtomicU32,
}

pub fn connect_control_endpoint(
    endpoint: &Path,
    wait_budget: Duration,
) -> io::Result<ControlClientStream> {
    let name = wide(&windows_pipe_path(endpoint)?);
    let start = Instant::now();
    loop {
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            let pipe = unsafe { OwnedHandle::from_raw_handle(handle) };
            if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected a named pipe",
                ));
            }
            verify_server(handle)?;
            let event = unsafe { owned(CreateEventW(null(), 1, 0, null()))? };
            return Ok(ControlClientStream {
                pipe,
                event,
                timeout_ms: AtomicU32::new(INFINITE),
            });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
            return Err(err);
        }
        let remaining = wait_budget.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if unsafe { WaitNamedPipeW(name.as_ptr(), wait_ms(remaining)) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_SEM_TIMEOUT as i32) {
                return Err(err);
            }
        }
        if start.elapsed() >= wait_budget {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
}

enum Operation<'a> {
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

impl ControlClientStream {
    pub fn set_io_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if timeout == Some(Duration::ZERO) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.timeout_ms
            .store(timeout.map_or(INFINITE, wait_ms), Ordering::Relaxed);
        Ok(())
    }

    fn transfer(&mut self, op: Operation<'_>) -> io::Result<usize> {
        let handle = self.pipe.as_raw_handle();
        let mut state = OVERLAPPED {
            hEvent: self.event.as_raw_handle(),
            ..Default::default()
        };
        let overlapped = &raw mut state;
        let mut count = 0;
        let timeout = self.timeout_ms.load(Ordering::Relaxed);
        // Only one operation can be outstanding (&mut self). The event, stack
        // OVERLAPPED and borrowed buffer all stay alive until completion.
        unsafe {
            let started = match op {
                Operation::Read(buf) => ReadFile(
                    handle,
                    buf.as_mut_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    null_mut(),
                    overlapped,
                ),
                Operation::Write(buf) => WriteFile(
                    handle,
                    buf.as_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    null_mut(),
                    overlapped,
                ),
            };
            if started == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    return Err(err);
                }
            }
            if GetOverlappedResultEx(handle, overlapped, &mut count, timeout, 0) != 0 {
                return Ok(count as usize);
            }
            let err = io::Error::last_os_error();
            // Cancellation is asynchronous. Drain even if completion raced it,
            // returning the real byte count so callers never retry a sent write.
            CancelIoEx(handle, overlapped);
            if GetOverlappedResult(handle, overlapped, &mut count, 1) != 0 {
                return Ok(count as usize);
            }
            if err.raw_os_error() == Some(WAIT_TIMEOUT as i32) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(err)
        }
    }
}

impl Read for ControlClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.transfer(Operation::Read(buf)) {
            Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            other => other,
        }
    }
}

impl Write for ControlClientStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.transfer(Operation::Write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        // Writes are unbuffered. FlushFileBuffers would wait for the peer to read.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    };

    #[test]
    fn paths_are_always_local_pipes() {
        assert_eq!(
            windows_pipe_path(Path::new("dodo-plus-client")).unwrap(),
            DEFAULT_CONTROL_ENDPOINT
        );
        assert!(
            windows_pipe_path(Path::new(r"\\server\pipe\test"))
                .unwrap()
                .starts_with(r"\\.\pipe\")
        );
        assert!(windows_pipe_path(Path::new("name\0suffix")).is_err());
        assert!(windows_pipe_path(Path::new(r"\\.\pipe\..\file")).is_err());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ordinary-file");
        std::fs::write(&path, b"untouched").unwrap();
        assert!(connect_control_endpoint(&path, Duration::ZERO).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"untouched");
    }

    #[test]
    fn pipe_busy_timeout_and_json_lines_after_cancelled_read() {
        let name = format!(r"\\.\pipe\dodo-bridge-test-{}", std::process::id());
        let path = Path::new(&name);
        let raw = unsafe {
            CreateNamedPipeW(
                wide(&name).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                null(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
        let mut server = unsafe { File::from_raw_handle(raw) };
        let mut client = connect_control_endpoint(path, Duration::ZERO).unwrap();
        let short = Duration::from_millis(20);
        assert_eq!(
            connect_control_endpoint(path, short).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        client.set_io_timeout(Some(short)).unwrap();
        assert_eq!(
            client.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        client.set_io_timeout(Some(Duration::from_secs(2))).unwrap();
        client.write_all(b"{\"op\":\"ping\"}\n").unwrap();
        let mut line = [0; 14];
        server.read_exact(&mut line).unwrap();
        assert_eq!(
            pipe_client_sid(&server).unwrap(),
            current_user_sid().unwrap()
        );
        assert_eq!(&line, b"{\"op\":\"ping\"}\n");
        server.write_all(b"{\"op\":\"pong\"}\n").unwrap();
        client.read_exact(&mut line).unwrap();
        assert_eq!(&line, b"{\"op\":\"pong\"}\n");
        drop(server);
        assert_eq!(client.read(&mut line).unwrap(), 0);
    }
}
