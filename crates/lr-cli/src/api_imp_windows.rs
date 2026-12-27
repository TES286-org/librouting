//! Windows implementation — runtime API over a named pipe
//! (`\\.\pipe\<name>`), the Windows analogue of a Unix domain socket.
//!
//! The same line-oriented command protocol runs over the pipe:
//! `status` / `sessions` / `routes` / `reload` / `shutdown` / `help`.
//! One server thread creates pipe instances and hands live client
//! connections off to per-connection worker threads, mirroring the
//! Unix `UnixListener::accept` loop.
//!
//! ## Why named pipes (not TCP)
//!
//! Named pipes are the closest Windows analogue of Unix domain
//! sockets: they live in their own kernel namespace
//! (`\\.\pipe\<name>`), support in-process and cross-process
//! communication without a network stack, and carry a Windows
//! security descriptor that scopes the pipe to the daemon's own
//! account, `SYSTEM` and the local Administrators group (the Unix
//! `chmod 0600` parity — see [`PipeSecurity`]). TCP would require
//! port allocation, expose the management surface to the network stack,
//! and add an authentication requirement that does not exist on the
//! Unix side — named pipes are the right primitive for the
//! management channel on Windows.

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use lr_router::{DefaultRouter, RouterInstance};

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, LocalFree, DUPLICATE_SAME_ACCESS,
    ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PeekNamedPipe, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{ApiContext, DaemonInfo};

/// Named-pipe handles are safe to move between threads — the kernel
/// handles the synchronization. `HANDLE` is `*mut c_void` which is
/// not `Send` by default; we store the handle as `isize` (the same
/// bit pattern) and cast to `HANDLE` at the FFI boundary, mirroring
/// the original hand-rolled approach.
unsafe impl Send for NamedPipeStream {}

// ---------------------------------------------------------------------------
// NamedPipeStream — Read/Write wrapper over a raw pipe handle
// ---------------------------------------------------------------------------

/// One end of an established named-pipe connection. `Read` and
/// `Write` delegate to `ReadFile`/`WriteFile` on the underlying
/// handle. The handle is closed when the stream is dropped.
struct NamedPipeStream {
    handle: isize,
}

impl NamedPipeStream {
    fn new(handle: isize) -> Self {
        Self { handle }
    }

    /// Duplicate the underlying handle (the Windows analogue of
    /// `UnixStream::try_clone`). Used by `serve_connection` to give
    /// the BufReader and BufWriter independent owned handles so the
    /// borrow checker accepts the read+write loop.
    fn try_clone(&self) -> io::Result<NamedPipeStream> {
        let mut new_handle: isize = 0;
        let current = unsafe { GetCurrentProcess() };
        let rc = unsafe {
            DuplicateHandle(
                current,
                self.handle as HANDLE,
                current,
                &mut new_handle as *mut isize as *mut HANDLE,
                0,
                1, // TRUE — inherit handle
                DUPLICATE_SAME_ACCESS,
            )
        };
        if rc == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(NamedPipeStream { handle: new_handle })
        }
    }

    /// Switch the pipe between blocking and non-blocking mode.
    ///
    /// Kept as a no-op for structural parity with the Unix side's
    /// `set_nonblocking` call sites. Non-blocking behaviour lives in
    /// the `Read` impl: it probes the pipe with `PeekNamedPipe` and
    /// returns `WouldBlock` when no bytes are buffered. `PIPE_NOWAIT`
    /// fails with `ERROR_PIPE_BUSY` on some pipe handles, so a mode
    /// switch is not the mechanism.
    #[allow(dead_code)]
    fn set_nonblocking(&self, _on: bool) -> io::Result<()> {
        Ok(())
    }
}

impl Read for NamedPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Probe the pipe's input buffer without blocking — the modern
        // alternative to the legacy `PIPE_NOWAIT` mode (which fails
        // with `ERROR_PIPE_BUSY` on some pipe handles).
        // `PeekNamedPipe` returns immediately with the number of bytes
        // the next `ReadFile` would yield; 0 means the read would
        // block, which surfaces as `WouldBlock` so the caller's
        // idle-rounds loop can poll on its own cadence.
        let mut available: u32 = 0;
        let rc = unsafe {
            PeekNamedPipe(
                self.handle as HANDLE,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if rc == 0 {
            let err = io::Error::last_os_error();
            // ERROR_BROKEN_PIPE is EOF on a named pipe.
            if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                return Ok(0);
            }
            return Err(err);
        }
        if available == 0 {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        // Data is buffered — `ReadFile` returns immediately with up
        // to `buf.len()` of it.
        let mut bytes_read: u32 = 0;
        let rc = unsafe {
            ReadFile(
                self.handle as HANDLE,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut bytes_read,
                std::ptr::null_mut(),
            )
        };
        if rc == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(bytes_read as usize)
    }
}

impl Write for NamedPipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut bytes_written: u32 = 0;
        let rc = unsafe {
            WriteFile(
                self.handle as HANDLE,
                buf.as_ptr(),
                buf.len() as u32,
                &mut bytes_written,
                std::ptr::null_mut(),
            )
        };
        if rc == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(bytes_written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rc = unsafe { FlushFileBuffers(self.handle as HANDLE) };
        if rc == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for NamedPipeStream {
    fn drop(&mut self) {
        // Best-effort cleanup; the handle is going away with the
        // stream either way.
        unsafe {
            let _ = DisconnectNamedPipe(self.handle as HANDLE);
            let _ = CloseHandle(self.handle as HANDLE);
        }
    }
}

// ---------------------------------------------------------------------------
// Spawn + accept loop + per-connection serve (mirrors the Unix side)
// ---------------------------------------------------------------------------

/// Bind the named pipe and spawn the serving thread. `path` is the
/// pipe name the operator configures via `api_socket` / `--api-socket`;
/// [`crate::pipe_name::normalize_pipe_name`] maps the Unix-style
/// default (`/run/lr-daemon.api`) to a valid `\\.\pipe\<name>` so the
/// same config works on every platform.
pub fn spawn(path: &str, ctx: ApiContext) -> Result<String, String> {
    let pipe_name = crate::pipe_name::normalize_pipe_name(path);
    let name_wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();

    let info = Arc::new(ctx.info);
    let identity = ctx.identity;
    let router = Arc::clone(&ctx.router);
    let rib = ctx.rib;
    let running = Arc::clone(&ctx.running);
    let reload: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::from(ctx.reload);
    let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::from(ctx.status_lines);
    let shutdown = ctx.shutdown;
    let roa_store = ctx.roa_store;
    let peer_health_table = ctx.peer_health_table;
    let session_idents = ctx.session_idents;
    let protocol_views = ctx.protocol_views;
    let started = std::time::Instant::now();

    // Pre-create the first pipe instance so a bind failure shows up
    // at startup, not on the first client connect. No retry here by
    // design: a name that cannot be created at all is a bind error
    // the operator must see immediately. The instance carries the
    // DACL-scoped security attributes every later instance reuses —
    // a descriptor that cannot build fails the spawn rather than
    // falling back to the permissive default pipe ACL.
    let security = PipeSecurity::build()?;
    let probe = create_pipe_instance(&name_wide, &security);
    if probe == INVALID_HANDLE_VALUE as isize {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "bind {pipe_name}: CreateNamedPipeW failed (error {err})"
        ));
    }

    thread::Builder::new()
        .name("lr-api".into())
        .spawn(move || {
            accept_loop(probe, &name_wide, &running, &security, |stream| {
                let info = Arc::clone(&info);
                let identity = identity.clone();
                let router = Arc::clone(&router);
                let rib = Arc::clone(&rib);
                let running = Arc::clone(&running);
                let reload = Arc::clone(&reload);
                let status_lines = Arc::clone(&status_lines);
                let shutdown = shutdown.clone();
                let roa_store = roa_store.clone();
                let peer_health_table = peer_health_table.clone();
                let session_idents = Arc::clone(&session_idents);
                let protocol_views = Arc::clone(&protocol_views);
                thread::Builder::new()
                    .name("lr-api-conn".into())
                    .spawn(move || {
                        // A speaker-identity reload re-points the live
                        // `(local_as, router_id)` on the runtime; read
                        // them per connection so `status` never serves
                        // the pre-reload identity (the Unix side does
                        // the same overlay).
                        let mut info = (*info).clone();
                        if let Some(read) = &identity {
                            let (local_as, router_id) = read();
                            info.local_as = local_as;
                            info.router_id = router_id;
                        }
                        let deps = ConnDeps {
                            info: &info,
                            router: &router,
                            rib: &rib,
                            running: &running,
                            reload: &reload,
                            status_lines: &status_lines,
                            shutdown: shutdown.as_ref(),
                            roa_store: roa_store.as_ref(),
                            peer_health_table: peer_health_table.as_ref(),
                            session_idents: &session_idents,
                            protocol_views: &protocol_views,
                            started,
                        };
                        serve_connection(stream, &deps);
                    })
                    .ok();
            });
        })
        .map_err(|e| format!("spawn api thread: {e}"))?;
    Ok(path.to_string())
}

/// Create one listening pipe instance (same arguments at every
/// call site). Plain creation — the retry policy lives in
/// [`create_listening_instance`].
fn create_pipe_instance(name_wide: &[u16], security: &PipeSecurity) -> isize {
    unsafe {
        CreateNamedPipeW(
            name_wide.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            security.attributes_ptr(),
        ) as isize
    }
}

/// The security attributes every listening instance of the runtime
/// API's named pipe is created with: a DACL that grants connect
/// rights (generic read/write) to the daemon's own account, `SYSTEM`
/// and the local Administrators group — and, deliberately, to nobody
/// else.
///
/// A pipe created with a null `lpSecurityAttributes` carries the
/// Windows *default* pipe ACL, which grants read access to Everyone
/// and to the anonymous logon — on a duplex pipe that read grant
/// reaches the write side too, and the runtime API's command set
/// (`shutdown`, `reload`, `mrt <path>` — a file write as the daemon's
/// account) must not be reachable by every local principal. The Unix
/// side's parity is the 0600 socket mode plus the `SO_PEERCRED`
/// owner gate; the DACL is the Windows form of the same 0600 wall —
/// the kernel refuses a foreign account's `CreateFileW` before any
/// command is read, so no per-connection credential check is owed.
///
/// Built once per [`spawn`]; every instance the accept loop creates
/// reuses the same descriptor, so the gate cannot drift between
/// instances. A build failure is a startup error, never a silent
/// fall-back to the permissive default ACL.
struct PipeSecurity {
    /// The descriptor `ConvertStringSecurityDescriptorToSecurityDescriptorW`
    /// allocated; freed with `LocalFree` on drop.
    sd: PSECURITY_DESCRIPTOR,
    /// The attribute blob `CreateNamedPipeW` reads — `nLength`, a
    /// pointer at `sd`, and no handle inheritance.
    sa: SECURITY_ATTRIBUTES,
}

// SAFETY: the descriptor is allocated by the advapi conversion,
// owned solely by this value, and never touched by another thread
// while this value is alive; `LocalFree` is thread-safe. The struct
// moves from `spawn` into the accept-loop thread once.
unsafe impl Send for PipeSecurity {}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            unsafe { LocalFree(self.sd as _) };
        }
    }
}

impl PipeSecurity {
    /// Build the DACL-scoped attributes from the running account's
    /// SID: `D:P` (the descriptor carries a DACL, protected), then
    /// connect-rights grants for `SY` (the operating system), `BA`
    /// (the local Administrators group) and the account the daemon
    /// runs under. The mask is `GRGW` — generic read and write, the
    /// exact access a client's `CreateFileW(GENERIC_READ |
    /// GENERIC_WRITE)` asks for — and deliberately nothing more: a
    /// `GA` (full pipe access) grant also carries
    /// `FILE_CREATE_PIPE_INSTANCE`, which would let a compromised
    /// client process running as one of the three principals mint
    /// further listening instances of the daemon's pipe and answer
    /// other clients' connections as the server. `OICI` makes the
    /// grants object-inherit only where the kernel applies
    /// inheritance (container objects like pipes resolve it to the
    /// object grant itself).
    fn build() -> Result<Self, String> {
        let user = user_sid_sddl()?;
        let sddl = format!("D:P(A;OICI;GRGW;;;SY)(A;OICI;GRGW;;;BA)(A;OICI;GRGW;;;{user})");
        let mut wide: Vec<u16> = sddl.encode_utf16().collect();
        wide.push(0);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(format!(
                "runtime API: the pipe security descriptor did not build: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            sd,
            sa: SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            },
        })
    }

    fn attributes_ptr(&self) -> *const SECURITY_ATTRIBUTES {
        &self.sa as *const _
    }
}

/// The running account's SID as an SDDL string, read from this
/// process's own token — the same account `CreateNamedPipeW` names as
/// the pipe's owner, so the owner grant in [`PipeSecurity::build`]'s
/// SDDL always names exactly the account the daemon runs under.
fn user_sid_sddl() -> Result<String, String> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(format!(
            "runtime API: OpenProcessToken: {}",
            std::io::Error::last_os_error()
        ));
    }
    let token = OwnedHandle(token);
    // Size the TokenUser buffer first, then fill it.
    let mut needed = 0u32;
    if unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed) } == 0
        && needed == 0
    {
        return Err(format!(
            "runtime API: GetTokenInformation: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut buf = vec![0u8; needed as usize];
    let mut returned = 0u32;
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(format!(
            "runtime API: GetTokenInformation: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `buf` holds `returned` bytes the call filled; the
    // TOKEN_USER layout is `{ User: SID_AND_ATTRIBUTES { Sid, .. } }`.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let mut sid_wide = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_wide) } == 0 {
        return Err(format!(
            "runtime API: ConvertSidToStringSidW: {}",
            std::io::Error::last_os_error()
        ));
    }
    let owned = OwnedLocal(sid_wide);
    // SAFETY: `ConvertSidToStringSidW` produced a null-terminated
    // wide string the LocalFree owns.
    let mut len = 0usize;
    while unsafe { *sid_wide.add(len) } != 0 {
        len += 1;
    }
    let text = String::from_utf16(unsafe { std::slice::from_raw_parts(sid_wide, len) })
        .map_err(|e| format!("runtime API: the SID string is not UTF-16: {e}"));
    drop(owned);
    text
}

/// A token handle closed on drop.
struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// A `LocalFree`-owned string pointer.
struct OwnedLocal(windows_sys::core::PWSTR);
impl Drop for OwnedLocal {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0 as _) };
        }
    }
}

/// Create the next listening pipe instance, retrying while the
/// daemon runs. A failed `CreateNamedPipeW` (kernel nonpaged-pool
/// exhaustion on a loaded host, a transient handle-table limit)
/// must not drop the pipe name until the daemon restarts: with no
/// open instance the name vanishes and every client's `CreateFileW`
/// fails with `ERROR_FILE_NOT_FOUND` — the failure the 2 s client
/// retry window was widened for, which observed stalls longer than
/// that on the windows-latest CI runner. The retry cadence is
/// 200 ms with a one-time log naming the error; it exits (returning
/// `INVALID_HANDLE_VALUE`) as soon as `running` goes false so
/// daemon shutdown is never blocked.
fn create_listening_instance(
    name_wide: &[u16],
    running: &AtomicBool,
    security: &PipeSecurity,
) -> isize {
    let mut logged = false;
    loop {
        let handle = create_pipe_instance(name_wide, security);
        if handle != INVALID_HANDLE_VALUE as isize {
            return handle;
        }
        if !running.load(Ordering::Relaxed) {
            return handle;
        }
        if !logged {
            logged = true;
            let err = unsafe { GetLastError() };
            log_warn!(
                crate::daemon_logger::Component::Daemon,
                "runtime API: creating the next pipe instance failed (error {err}) — \
                 retrying every 200 ms while the daemon runs"
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// Poll the named pipe for new connections. Hands live client
/// connections to `on_conn`. The first pipe instance is pre-created
/// by [`spawn`]; subsequent instances are created here after each
/// accept, so the next client can connect immediately.
///
/// ## The pipe name must never vanish while the daemon is up
///
/// A client's `CreateFileW` finds the pipe *name*, not a specific
/// instance; the name exists while any instance handle (listening or
/// connected) is open. Two recycle paths can leave a window with
/// zero open instances, during which a client's `CreateFileW` fails
/// with `ERROR_FILE_NOT_FOUND` (error 2):
///
/// - closing a failed instance, sleeping 100 ms, and only then
///   creating the replacement reopens the window every cycle when a
///   scanner process opens-and-closes a pipe instance
///   (`ConnectNamedPipe` then fails with `ERROR_NO_DATA` every cycle);
/// - dropping the *accepted* stream when the next instance cannot be
///   created kills the client that had just connected.
///
/// The loop therefore creates the replacement instance BEFORE
/// the failed handle is closed (`PIPE_UNLIMITED_INSTANCES` lets both
/// coexist, so the name is held continuously), and always hands the
/// accepted stream to `on_conn`.
///
/// A failed `CreateNamedPipeW` must not park the loop on an invalid
/// handle with the name gone until the daemon restarts: on a host with
/// kernel nonpaged-pool exhaustion (the windows-latest CI runner under
/// parallel test load) creation can fail transiently for seconds.
/// Every post-startup creation goes through
/// [`create_listening_instance`], which retries every 200 ms while the
/// daemon runs (the failed handle stays open during the retry, so the
/// name never drops), and the accepted stream is handed to `on_conn`
/// before the next instance is created (a connected instance holds the
/// name too).
fn accept_loop(
    mut first_handle: isize,
    name_wide: &[u16],
    running: &AtomicBool,
    security: &PipeSecurity,
    mut on_conn: impl FnMut(NamedPipeStream),
) {
    while running.load(Ordering::Relaxed) {
        let handle = first_handle;
        // Wait for a client to connect. Blocks until a client opens
        // the pipe or the daemon stops; the latter is noticed on the
        // next loop iteration after the client disconnects.
        let connected = unsafe { ConnectNamedPipe(handle as HANDLE, std::ptr::null_mut()) };
        if connected == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_PIPE_CONNECTED {
                // Anything other than the benign "already connected"
                // race: the instance is unusable (ERROR_NO_DATA after
                // a client connected and disconnected before this
                // call, a lost handle). Create the replacement with
                // the retry policy (the failed handle stays open
                // while the retry runs, so the pipe name is held
                // continuously) and close the failed one only after
                // the replacement exists. A client may still
                // connect to the replacement during the throttle
                // sleep below — the kernel completes the connection
                // and the next ConnectNamedPipe reports
                // ERROR_PIPE_CONNECTED, which the accept path above
                // handles.
                let replacement = create_listening_instance(name_wide, running, security);
                if handle != INVALID_HANDLE_VALUE as isize {
                    unsafe { CloseHandle(handle as HANDLE) };
                }
                first_handle = replacement;
                // Throttle the recycle: a scanner process that
                // opens-and-closes pipe instances would otherwise
                // spin this loop hot. 50 ms keeps the recycle window
                // short (a live client's connect lands on the fresh
                // instance) while bounding the CPU a persistent
                // scanner can burn.
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        }
        // The client is connected: hand the stream off first — the
        // connected instance holds the pipe name, so the next
        // listening instance can be created after the handoff with
        // no zero-instance window — then create the next instance
        // with the retry policy. A client that connected between the
        // accept and the next instance's creation lands on the
        // connected instance's name and is served by the handler.
        let stream = NamedPipeStream::new(handle);
        on_conn(stream);
        first_handle = create_listening_instance(name_wide, running, security);
    }
}

/// Shared state one API connection reads. Bundled so the serve
/// function keeps a short parameter list (mirrors the Unix side's
/// `ConnDeps`, minus the `socket_path` field — Windows named pipes
/// are kernel-namespace objects that vanish when the last handle
/// closes, so there is no socket file to remove on `shutdown`).
struct ConnDeps<'a> {
    info: &'a DaemonInfo,
    router: &'a Arc<RwLock<DefaultRouter>>,
    /// The shared Loc-RIB handle — the RIB-dumping commands read
    /// through the per-family shard locks, never
    /// through the router's `RwLock` (mirrors the Unix side).
    rib: &'a Arc<lr_rib::LocRib>,
    running: &'a Arc<AtomicBool>,
    reload: &'a Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    status_lines: &'a Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Daemon-wide graceful drain controller. `None`
    /// when the daemon was started in immediate mode — the API
    /// refuses `shutdown drain` with a clear "not configured"
    /// diagnostic instead of silently accepting.
    shutdown: Option<&'a Arc<crate::shutdown::ShutdownController>>,
    /// Live ROA store for `show roa`. `None`
    /// on daemon modes without a ROA store (OSPF/Babel/BMP) — the
    /// renderer then reports `roa-total 0` instead of refusing.
    roa_store: Option<&'a Arc<lr_bgp::RoaStore>>,
    /// Peer-health table for `show peer-health`.
    /// `None` when peer-health flap suppression is off.
    peer_health_table: Option<&'a Arc<std::sync::Mutex<lr_peer_health::PeerHealthTable>>>,
    /// Session handle → configured peer label (`show protocols`).
    session_idents: &'a crate::show::SessionIdents,
    /// Daemon-published OSPF/Babel snapshots.
    protocol_views: &'a Arc<crate::proto_views::ProtoViews>,
    started: std::time::Instant,
}

/// One connection: read a command line, answer, repeat. Mirrors the
/// Unix `serve_connection` line for line.
fn serve_connection(stream: NamedPipeStream, deps: &ConnDeps<'_>) {
    // Duplicate the handle so the BufReader (read half) and
    // BufWriter (write half) own independent handles — the borrow
    // checker would reject sharing `&mut stream` between both.
    let Ok(write_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut out = BufWriter::new(write_half);
    let mut line = String::new();
    loop {
        line.clear();
        // Tolerate idle clients without blocking shutdown forever:
        // the `Read` impl returns `WouldBlock` when `PeekNamedPipe`
        // sees no bytes, so `read_line` surfaces it here. Cap the
        // command length so a slow-drip client cannot grow the line
        // unboundedly. (`PeekNamedPipe` is the non-blocking probe;
        // no `PIPE_NOWAIT` mode flip is needed.)
        const MAX_CMD: usize = 4096;
        let mut idle_rounds = 0;
        let mut n = 0usize;
        loop {
            match reader.read_line(&mut line) {
                Ok(0) => break, // EOF
                Ok(read) => {
                    n += read;
                    if line.ends_with('\n') || n >= MAX_CMD {
                        break;
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    idle_rounds += 1;
                    if idle_rounds > 40 || !deps.running.load(Ordering::Relaxed) {
                        return; // ~10 s idle timeout or shutdown
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => return,
            }
        }
        if n == 0 {
            return; // EOF
        }
        // Enforce the length cap for complete oversized lines too:
        // `read_line` assembles the whole line before returning, so a
        // client that writes a multi-megabyte command with its
        // newline grows `line` without the in-loop `n` check ever
        // running. Rejecting on the assembled length bounds the
        // buffer for both shapes; the drain handles a rejected line
        // that is still missing its newline. Mirrors the Unix
        // `api.rs` handling.
        if line.len() > MAX_CMD {
            let _ = writeln!(out, "error: command too long");
            let _ = out.flush();
            if !line.ends_with('\n') {
                let mut idle_rounds = 0;
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => return, // EOF
                        Ok(read) => {
                            let _ = read;
                            if line.ends_with('\n') {
                                break; // the oversized line is fully consumed
                            }
                            if line.len() >= MAX_CMD {
                                continue; // keep the buffer bounded
                            }
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            idle_rounds += 1;
                            if idle_rounds > 40 || !deps.running.load(Ordering::Relaxed) {
                                return; // ~10 s idle timeout or shutdown
                            }
                            thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => return,
                    }
                }
            }
            continue;
        }
        let cmd = line.trim();
        if cmd.is_empty() {
            continue;
        }
        // The MRT dump command takes a path argument.
        if let Some(path) = cmd.strip_prefix("mrt ") {
            let path = path.trim();
            if path.is_empty() {
                let _ = writeln!(out, "usage: mrt <path>");
            } else {
                let router_id = core::str::FromStr::from_str(&deps.info.router_id)
                    .unwrap_or(lr_core::addr::RouterId::from_u32(0));
                // The RIB snapshot reads through the shared Loc-RIB
                // handle (per-family shard locks); the
                // session summaries stay on the router read lock.
                let (routes, summaries) = {
                    let summaries = deps.router.read().unwrap().session_summaries();
                    (deps.rib.iter_paths().collect::<Vec<_>>(), summaries)
                };
                let records = crate::write_mrt_rib_dump(&routes, &summaries, router_id, path);
                match records {
                    Ok(n) => {
                        let _ = writeln!(
                            out,
                            "mrt-dump {} records={n}",
                            crate::display_escape::escape_display(path)
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(
                            out,
                            "mrt-dump failed: {}",
                            crate::display_escape::escape_display(&e.to_string())
                        );
                    }
                }
            }
            if out.flush().is_err() {
                return;
            }
            continue;
        }
        // `show roa` — the runtime API half of `lrctl roa list`
        // (ROADMAP "lrctl roa list"). Rendered
        // by the shared `roa_view` module so the Unix and Windows
        // paths stay byte-identical. Lives ahead of the `show …`
        // family below so it wins for `show roa` specifically —
        // the family's dispatcher does not (yet) recognise `roa`
        // as a sub-command.
        if cmd == "show roa" {
            let body = crate::roa_view::render(deps.roa_store);
            let _ = out.write_all(body.as_bytes());
            if out.flush().is_err() {
                return;
            }
            continue;
        }
        // `show roa count` — the summary line alone, matching the
        // Unix arm (the RUNBOOK's scripted-polling form).
        if cmd == "show roa count" {
            let body = crate::roa_view::render_count(deps.roa_store);
            let _ = out.write_all(body.as_bytes());
            if out.flush().is_err() {
                return;
            }
            continue;
        }
        // `show peer-health`. Same shape on Windows and
        // Unix — the renderer is shared.
        if cmd == "show peer-health" {
            let body = crate::peer_health_view::render(deps.peer_health_table);
            let _ = out.write_all(body.as_bytes());
            if out.flush().is_err() {
                return;
            }
            continue;
        }
        // BIRD-style `show …` family. Delegated to the
        // shared `show` module so the Unix and Windows surfaces
        // render identically. `show` (no sub) maps to `show status`,
        // matching BIRD's `show` shortcut.
        if cmd == "show" || cmd.starts_with("show ") {
            let cx = crate::show::ShowCtx {
                info: deps.info,
                router: deps.router,
                rib: deps.rib,
                status_lines: deps.status_lines,
                session_idents: deps.session_idents,
                protocol_views: deps.protocol_views,
                started: deps.started,
            };
            if let Some(body) = crate::show::dispatch(cmd, &cx) {
                let _ = out.write_all(body.as_bytes());
                if out.flush().is_err() {
                    return;
                }
                continue;
            }
        }
        // `session <handle> <op>` — write-side fine-grained
        // operations on one session. Mirrors
        // the Unix `handle_session_op` verbatim so the two
        // transports stay byte-identical.
        if let Some(rest) = cmd.strip_prefix("session ") {
            let reply = handle_session_op(rest, deps);
            let _ = out.write_all(reply.as_bytes());
            if out.flush().is_err() {
                return;
            }
            continue;
        }
        // `routes <prefix>` — the point form of the dump, mirroring
        // the Unix side (the Loc-RIB's exact-prefix point read).
        if let Some(arg) = cmd.strip_prefix("routes ") {
            let arg = arg.trim();
            match arg.parse::<lr_core::addr::Prefix>() {
                Ok(prefix) => super::write_routes(deps.rib, &mut out, Some(prefix)),
                Err(_) => {
                    let _ = writeln!(out, "error: cannot parse prefix '{arg}'");
                }
            }
            if out.flush().is_err() {
                return;
            }
            continue;
        }
        match cmd {
            "quit" => return,
            "help" => {
                let _ = writeln!(
                    out,
                    "commands:\n  \
                     status    daemon summary (version, identity, uptime, counters)\n  \
                     sessions  one line per configured session\n  \
                     routes    Loc-RIB dump (one route per line)\n  \
                     routes <prefix>  Loc-RIB paths of one prefix (point read)\n  \
                     mrt PATH  write the Loc-RIB as an MRT dump (RFC 6396)\n  \
                     show status            extended summary (per-protocol counts, memory)\n  \
                     show sessions [detail] per-session stats (transitions, uptime, last error)\n  \
                     show session <handle>  deep dive for one session\n  \
                     show routes count     Loc-RIB grouped by protocol\n  \
                     show route [prefix] [all] [protocol <name>]  BIRD-style Loc-RIB view\n  \
                     show protocols [name]  BGP sessions and OSPF/Babel engines\n  \
                     show ospf [name|neighbors|interface|topology|state|lsadb]  OSPF view\n  \
                     show babel [name|interfaces|neighbors|entries|routes]  Babel view\n  \
                     show memory           process RSS and virtual size\n  \
                     show roa  ROA table dump (BIRD `show roa` parity)\n  \
                     session <handle> soft-in     re-evaluate import policy (FRR `clear ip bgp * soft in`)\n  \
                     session <handle> refresh-in [family]  RFC 2918 route-refresh request\n  \
                     reload    re-apply configuration (SIGHUP equivalent)\n  \
                     shutdown           graceful shutdown (immediate)\n  \
                     shutdown drain     issue #53 graceful drain (rate-limited)\n  \
                     shutdown status    drain lifecycle (running | draining | drained)\n  \
                     shutdown abort     cancel a drain in progress (best-effort)\n  \
                     help      this text\n  \
                     quit      close this connection"
                );
            }
            "status" => {
                // The RIB count reads through the shared handle's
                // per-family shard locks; the session count needs the
                // router (the sessions table is not sharded).
                let sessions = deps.router.read().unwrap().session_summaries().len();
                let rib = deps.rib.len();
                let _ = writeln!(out, "version {}", deps.info.version);
                let _ = writeln!(out, "local-as {}", deps.info.local_as);
                let _ = writeln!(out, "peer-as {}", deps.info.peer_as);
                let _ = writeln!(out, "router-id {}", deps.info.router_id);
                let _ = writeln!(
                    out,
                    "config {}",
                    crate::display_escape::escape_display(
                        deps.info.config_path.as_deref().unwrap_or("(none)")
                    )
                );
                let _ = writeln!(out, "uptime-secs {}", deps.started.elapsed().as_secs());
                let _ = writeln!(out, "sessions {}", sessions);
                let _ = writeln!(out, "rib-entries {}", rib);
                for line in (deps.status_lines)() {
                    let _ = writeln!(out, "{line}");
                }
            }
            "sessions" => {
                let summaries = deps.router.read().unwrap().session_summaries();
                for s in summaries {
                    let _ = writeln!(
                        out,
                        "#{handle} kind={kind} local-as={la} peer-as={pa} \
                         state={state} established={est} peer-id={id} \
                         hold-time={hold} adj-rib-in={ar} \
                         updates-rx={urx} updates-tx={utx}",
                        handle = s.handle.0,
                        kind = s.kind,
                        la = s.local_as.0,
                        pa = s.peer_as.0,
                        state = s.state,
                        est = s.established,
                        id = s
                            .peer_bgp_id
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| "-".into()),
                        hold = s.negotiated_hold_time,
                        ar = s.adj_rib_in_len,
                        urx = s.updates_received,
                        utx = s.updates_sent,
                    );
                }
            }
            "routes" => {
                // The dump reads through the shared Loc-RIB handle
                // (per-family shard locks); the line shape is the
                // shared `write_routes` (byte-identical to Unix).
                super::write_routes(deps.rib, &mut out, None);
            }
            "reload" => {
                for line in (deps.reload)() {
                    let _ = writeln!(out, "{}", line);
                }
            }
            "shutdown" => {
                // `shutdown` is the immediate path: write the reply,
                // flush it, then flip `running` to false. The daemon's
                // main loop notices on its next poll and exits. The
                // `shutdown drain` and `shutdown status` sub-commands
                // are stripped off the command line first (see the
                // prefix match arm below).
                //
                // The reply is written and flushed BEFORE `running` is
                // lowered, mirroring the Unix handler's fix: once the
                // main loop sees `running == false` it may exit the
                // process before the BufWriter drains, and the client
                // would see an empty body. Flushing first puts the
                // bytes in the kernel's pipe buffer, which the OS
                // delivers even after the process exits.
                let _ = writeln!(out, "shutting down");
                let _ = out.flush();
                deps.running.store(false, Ordering::Relaxed);
                return;
            }
            other if other.starts_with("shutdown ") => {
                // daemon-wide graceful drain sub-commands.
                // Mirrors the Unix serve_connection dispatch verbatim
                // so a `lrctl shutdown drain` on Windows hits the same
                // code path as on Unix.
                let sub = other["shutdown ".len()..].trim();
                match sub {
                    "drain" => {
                        let Some(ctrl) = deps.shutdown else {
                            let _ = writeln!(
                                out,
                                "error: drain not configured \
                                 (set [shutdown] mode = \"drain\" \
                                 and restart, or use plain `shutdown` \
                                 for immediate exit)"
                            );
                            let _ = out.flush();
                            continue;
                        };
                        let started = Arc::clone(ctrl)
                            .begin_drain(Arc::clone(deps.router), Arc::clone(deps.running));
                        if started {
                            let _ = writeln!(
                                out,
                                "drain started (state=draining); \
                                 use `shutdown status` to poll"
                            );
                        } else if ctrl.state() == crate::shutdown::DrainState::Running {
                            // begin_drain reported failure while the
                            // controller is back in Running: the worker
                            // thread could not be spawned (the revert
                            // logged the reason). "already in
                            // progress" would be false here, and the
                            // operator should retry, not wait.
                            let _ = writeln!(
                                out,
                                "drain failed to start (state=running); \
                                 the drain worker could not be spawned — \
                                 see the daemon log and retry"
                            );
                        } else {
                            let _ = writeln!(
                                out,
                                "drain already in progress \
                                 (state={})",
                                ctrl.state().as_str()
                            );
                        }
                    }
                    "status" => {
                        let Some(ctrl) = deps.shutdown else {
                            let _ = writeln!(out, "drain not configured (immediate mode)");
                            let _ = out.flush();
                            continue;
                        };
                        let remaining = ctrl.routes_remaining(deps.router);
                        let _ = writeln!(
                            out,
                            "state={} remaining={}",
                            ctrl.state().as_str(),
                            remaining
                        );
                    }
                    "abort" => {
                        let Some(ctrl) = deps.shutdown else {
                            let _ = writeln!(out, "drain not configured (immediate mode)");
                            let _ = out.flush();
                            continue;
                        };
                        // Abort is best-effort: the worker notices on
                        // its next iteration and exits without further
                        // work. Returns the state at the time of the
                        // abort (Running after the call, but the
                        // before-abort state is what an operator
                        // inspecting the log wants to see).
                        let before = ctrl.state();
                        ctrl.abort();
                        let _ = writeln!(
                            out,
                            "drain aborted (was {}, now running); \
                             {} routes still queued",
                            before.as_str(),
                            ctrl.routes_remaining(deps.router)
                        );
                    }
                    other => {
                        let _ = writeln!(
                            out,
                            "error: unknown shutdown sub-command '{other}' \
                             (try 'drain', 'status' or 'abort')"
                        );
                    }
                }
            }
            other => {
                let _ = writeln!(out, "error: unknown command '{other}' (try 'help')");
            }
        }
        if out.flush().is_err() {
            return;
        }
    }
}

/// Dispatch `session <handle> <op>` — write-side fine-grained
/// operations on one session. Mirrors the Unix
/// `handle_session_op` verbatim so the two transports stay
/// byte-identical.
///
/// Supported ops:
/// - `soft-in` — re-evaluate the import policy against the
///   pre-policy Adj-RIB-In for this session (FRR `clear ip bgp *
///   soft in`). Requires `soft_reconfig_inbound` to have been
///   enabled on the session before it started.
/// - `refresh-in [family]` — send an RFC 2918 ROUTE-REFRESH
///   request to the peer for the given family (default
///   `ipv4-unicast`). Requires the session to be established and
///   the route-refresh capability to have been negotiated.
///
/// Returns the reply string (already newline-terminated). The
/// caller writes it verbatim and flushes.
fn handle_session_op(rest: &str, deps: &ConnDeps<'_>) -> String {
    // Parse `<handle> <op> [args...]`. The handle is a u64; the
    // op is the next token; the rest is op-specific.
    let mut tokens = rest.split_whitespace();
    let Some(handle_str) = tokens.next() else {
        return "error: session requires <handle> <op>\n".to_string();
    };
    let Ok(handle) = handle_str.parse::<u64>() else {
        return format!("error: invalid session handle '{handle_str}'\n");
    };
    let Some(op) = tokens.next() else {
        return format!(
            "error: session {handle} requires an op (try 'soft-in' or 'refresh-in [family]')\n"
        );
    };
    match op {
        "soft-in" => {
            // FRR `clear ip bgp * soft in`: re-evaluate the
            // import policy against the pre-policy Adj-RIB-In.
            // The router core returns Ok(count) on success,
            // Err(msg) when the session is not BGP or the
            // pre-policy RIB was not retained.
            let result = {
                let mut w = deps.router.write().unwrap();
                w.soft_reconfig_inbound(lr_router::SessionHandle(handle))
            };
            match result {
                Ok(count) => format!("session {handle} soft-in ok re-evaluated={count}\n"),
                Err(msg) => format!("error: session {handle} soft-in failed: {msg}\n"),
            }
        }
        "refresh-in" => {
            // RFC 2918 route-refresh request. Parse the optional
            // family argument (default ipv4-unicast).
            let family_str = tokens.next().unwrap_or("ipv4-unicast");
            let Some(family) = super::parse_nlri_family(family_str) else {
                return format!(
                    "error: session {handle} refresh-in: unknown family '{family_str}'\n"
                );
            };
            let requested = {
                let mut w = deps.router.write().unwrap();
                w.request_route_refresh(lr_router::SessionHandle(handle), family)
            };
            if requested {
                format!("session {handle} refresh-in ok family={family_str}\n")
            } else {
                format!(
                    "error: session {handle} refresh-in failed: not established, RFC 2918 not negotiated, or session not BGP\n"
                )
            }
        }
        other => format!(
            "error: session {handle}: unknown op '{other}' (try 'soft-in' or 'refresh-in [family]')\n"
        ),
    }
}
