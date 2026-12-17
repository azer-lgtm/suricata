// SPDX-FileCopyrightText: Copyright Open Information Security Foundation
// SPDX-License-Identifier: MIT

use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    ptr::{self, NonNull},
};

pub enum ServerIdentity {
    Service(String),
    #[cfg(feature = "windows-command-debug")]
    Debug,
}

const SC_MANAGER_CONNECT: u32 = 0x0001;
const SERVICE_QUERY_STATUS: u32 = 0x0004;
const SERVICE_RUNNING: u32 = 4;
const SC_STATUS_PROCESS_INFO: u32 = 0;

#[repr(C)]
#[derive(Default)]
struct ServiceStatusProcess {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
    process_id: u32,
    service_flags: u32,
}

type Handle = *mut c_void;

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
    fn OpenServiceW(manager: Handle, name: *const u16, access: u32) -> Handle;
    fn QueryServiceStatusEx(
        service: Handle, level: u32, buffer: *mut u8, buffer_size: u32, bytes_needed: *mut u32,
    ) -> i32;
    fn CloseServiceHandle(service: Handle) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetNamedPipeServerProcessId(pipe: Handle, process_id: *mut u32) -> i32;
}

struct ServiceHandle(NonNull<c_void>);

impl ServiceHandle {
    fn new(handle: Handle) -> io::Result<Self> {
        NonNull::new(handle)
            .map(Self)
            .ok_or_else(io::Error::last_os_error)
    }

    fn get(&self) -> Handle {
        self.0.as_ptr()
    }
}

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns an open SCM handle.
        unsafe { CloseServiceHandle(self.get()) };
    }
}

fn verify_pipe_server(pipe: &File, service: &str) -> io::Result<()> {
    if service.is_empty() || service.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid service name",
        ));
    }
    let name: Vec<u16> = service.encode_utf16().chain([0]).collect();
    // SAFETY: these calls use owned handles, a terminated service name,
    // and output buffers of the documented Windows types.
    unsafe {
        let manager =
            ServiceHandle::new(OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT))?;
        let service = ServiceHandle::new(OpenServiceW(
            manager.get(),
            name.as_ptr(),
            SERVICE_QUERY_STATUS,
        ))?;
        let mut pipe_pid = 0;
        if GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pipe_pid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut status = ServiceStatusProcess::default();
        let mut bytes_needed = 0;
        if QueryServiceStatusEx(
            service.get(),
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut ServiceStatusProcess).cast(),
            std::mem::size_of::<ServiceStatusProcess>() as u32,
            &mut bytes_needed,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        if status.current_state != SERVICE_RUNNING || pipe_pid == 0 || pipe_pid != status.process_id
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "command pipe server does not match the running Windows service",
            ));
        }
    }
    Ok(())
}

pub fn connect(endpoint: &str, identity: &ServerIdentity) -> io::Result<File> {
    const LOCAL_PIPE_PREFIX: &str = r"\\.\pipe\";
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let local = endpoint
        .get(..LOCAL_PIPE_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(LOCAL_PIPE_PREFIX));
    if !local
        || endpoint.len() == LOCAL_PIPE_PREFIX.len()
        || endpoint[LOCAL_PIPE_PREFIX.len()..].contains(['\\', '/'])
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a local named pipe",
        ));
    }
    let pipe = OpenOptions::new()
        // GENERIC_WRITE includes the right to create another pipe instance.
        .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(endpoint)?;
    match identity {
        ServerIdentity::Service(name) => verify_pipe_server(&pipe, name)?,
        #[cfg(feature = "windows-command-debug")]
        ServerIdentity::Debug => {}
    }
    Ok(pipe)
}
