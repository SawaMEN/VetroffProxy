//! Minimal synchronous ABI 2. The Go actor pins an OS thread and owns UDP,
//! deadlines, trust verification, bounded queues and the lifetime of this engine.
mod rate;
use neqo_common::{Datagram, Header, event::Provider};
use neqo_http3::{Http3Client, Http3ClientEvent, Http3Parameters, Http3State, Priority};
use neqo_transport::{
    CongestionControl, ConnectionParameters, Output, RandomConnectionIdGenerator, SlowStart,
    StreamDataLimit, StreamId, StreamType,
};
use nss::AuthenticationStatus;
use std::{
    cell::RefCell,
    ffi::{CStr, c_char},
    net::SocketAddr,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    slice, str,
    time::{Duration, Instant},
};

const MAX_META: usize = 1 << 20;
const MAX_HEADERS: usize = 64 << 10;
unsafe extern "C" {
    fn NSS_GetVersion() -> *const c_char;
}
struct Event {
    kind: u32,
    stream: u64,
    arg: u64,
    data: Vec<u8>,
}
pub struct Engine {
    client: Http3Client,
    local: SocketAddr,
    remote: SocketAddr,
    pending: Option<Event>,
    verified: bool,
    connected: bool,
    resumption: bool,
    reality: bool,
}
fn guarded(f: impl FnOnce() -> Result<i32, ()>) -> i32 {
    catch_unwind(AssertUnwindSafe(f))
        .ok()
        .and_then(Result::ok)
        .unwrap_or(-1)
}
unsafe fn bytes<'a>(p: *const u8, n: usize, max: usize) -> Result<&'a [u8], ()> {
    if n > max || (n > 0 && p.is_null()) {
        return Err(());
    };
    if n == 0 {
        Ok(&[])
    } else {
        Ok(unsafe { slice::from_raw_parts(p, n) })
    }
}
unsafe fn engine<'a>(p: *mut Engine) -> Result<&'a mut Engine, ()> {
    unsafe { p.as_mut() }.ok_or(())
}
struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn take(&mut self) -> Result<&'a [u8], ()> {
        if self.0.len() < 4 {
            return Err(());
        };
        let n = u32::from_be_bytes(self.0[..4].try_into().map_err(|_| ())?) as usize;
        self.0 = &self.0[4..];
        if n > self.0.len() {
            return Err(());
        };
        let (v, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(v)
    }
    // Optional markers are ordered. Older bridges reject trailing fields
    // instead of silently falling back to defaults or ordinary PKI.
    fn consume(&mut self, marker: &str) -> Result<bool, ()> {
        if self.0.is_empty() {
            return Ok(false);
        }
        let mut next = Fields(self.0);
        if next.text()? != marker {
            return Ok(false);
        }
        *self = next;
        Ok(true)
    }
    // Local ABI fields only. An absent marker preserves the Neqo defaults.
    fn congestion(&mut self, params: ConnectionParameters) -> Result<ConnectionParameters, ()> {
        if !self.consume("cc-v1")? {
            return Ok(params);
        }
        let id = self.text()?;
        if let Some(policy) = rate::policy(id) {
            return Ok(params.rate_controller(rate::create, policy));
        }
        let (algorithm, startup) = match id {
            "cubic" => (CongestionControl::Cubic, SlowStart::Classic),
            "cubic-hystart" => (CongestionControl::Cubic, SlowStart::HyStart),
            "cubic-search" => (CongestionControl::Cubic, SlowStart::Search),
            "newreno" => (CongestionControl::NewReno, SlowStart::Classic),
            "newreno-hystart" => (CongestionControl::NewReno, SlowStart::HyStart),
            "newreno-search" => (CongestionControl::NewReno, SlowStart::Search),
            _ => return Err(()),
        };
        Ok(params.congestion_control(algorithm).slow_start(startup))
    }
    fn reality(&mut self) -> Result<bool, ()> {
        let enabled = self.consume("reality-quic-v1")?;
        if !self.0.is_empty() {
            return Err(());
        }
        Ok(enabled)
    }
    fn text(&mut self) -> Result<&'a str, ()> {
        str::from_utf8(self.take()?).map_err(|_| ())
    }
}
fn put(out: &mut Vec<u8>, data: &[u8]) -> Result<(), ()> {
    if data.len() > MAX_META || out.len() + 4 + data.len() > MAX_META {
        return Err(());
    };
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}
#[unsafe(no_mangle)]
pub extern "C" fn ftn_abi() -> u32 {
    2
}
#[unsafe(no_mangle)]
pub extern "C" fn ftn_init() -> i32 {
    guarded(|| {
        let version = unsafe { NSS_GetVersion() };
        if version.is_null() || unsafe { CStr::from_ptr(version) }.to_bytes() != b"3.130" {
            return Err(());
        };
        nss::init().map_err(|_| ())?;
        Ok(0)
    })
}
/// Validate the named identity using exactly the pinned nss-rs server
/// constructor used by Neqo. No QUIC socket is opened.
///
/// # Safety
/// The nickname bytes must be valid during this synchronous call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_probe_server_identity(p: *const u8, n: usize) -> i32 {
    guarded(|| {
        let name = str::from_utf8(unsafe { bytes(p, n, 128)? }).map_err(|_| ())?;
        if name.is_empty() || name.contains('\0') {
            return Err(());
        }
        let _server = nss::Server::new(&[name]).map_err(|_| ())?;
        Ok(0)
    })
}
// Firefox 162.0.1 and 158 on Linux share these measured receive limits.
// Apply receive credit and the peer unidirectional stream limit only. This
// HTTP/3 client has no server-initiated bidirectional stream handler, migration
// support or HTTP datagram service. Never advertise those capabilities.
fn client_params(firefox_profile: bool) -> ConnectionParameters {
    let params = ConnectionParameters::default()
        .disable_migration(true)
        .datagram_size(0)
        .idle_timeout(Duration::from_secs(30))
        .max_streams(StreamType::BiDi, 0);
    if firefox_profile {
        params
            .max_data(24 << 20)
            .max_streams(StreamType::UniDi, 100)
            .max_stream_data(StreamDataLimit::BiDiLocal, 12 << 20)
            .max_stream_data(StreamDataLimit::BiDiRemote, 1 << 20)
            .max_stream_data(StreamDataLimit::UniDi, 1 << 20)
    } else {
        params
            .max_data(1 << 20)
            .max_streams(StreamType::UniDi, 8)
            .max_stream_data(StreamDataLimit::BiDiLocal, 128 << 10)
    }
}

/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_new(p: *const u8, n: usize) -> *mut Engine {
    catch_unwind(AssertUnwindSafe(|| -> Result<*mut Engine, ()> {
        let mut f = Fields(unsafe { bytes(p, n, 4096)? });
        let name = f.text()?.to_owned();
        let local = f.text()?.parse().map_err(|_| ())?;
        let remote = f.text()?.parse().map_err(|_| ())?;
        let firefox_profile = f.consume("firefox-162")? || f.consume("firefox-158")?;
        let params = f.congestion(client_params(firefox_profile))?;
        let reality = f.reality()?;
        if name.is_empty() {
            return Err(());
        }
        let client = Http3Client::new(
            name,
            Rc::new(RefCell::new(RandomConnectionIdGenerator::new(12))),
            local,
            remote,
            Http3Parameters::default()
                .http3_datagram(false)
                .connection_parameters(params)
                .max_table_size_decoder(65536)
                .max_table_size_encoder(65536)
                .max_blocked_streams(20),
            Instant::now(),
        )
        .map_err(|_| ())?;
        Ok(Box::into_raw(Box::new(Engine {
            client,
            local,
            remote,
            pending: None,
            verified: false,
            connected: false,
            resumption: false,
            reality,
        })))
    }))
    .ok()
    .and_then(Result::ok)
    .unwrap_or(std::ptr::null_mut())
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_free(p: *mut Engine) {
    if !p.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(p) })));
    }
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_input(p: *mut Engine, b: *const u8, n: usize) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        let data = unsafe { bytes(b, n, 65535)? };
        if data.is_empty() {
            return Err(());
        };
        e.client.process_input(
            Datagram::new(e.remote, e.local, Default::default(), data.to_vec()),
            Instant::now(),
        );
        Ok(0)
    })
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_output(p: *mut Engine, b: *mut u8, cap: usize, wait: *mut u64) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        if b.is_null() || cap < 65535 || wait.is_null() {
            return Err(());
        };
        unsafe { *wait = 1_000_000_000 };
        match e.client.process_output(Instant::now()) {
            Output::Datagram(d) => {
                if d.destination() != e.remote || d.len() > cap {
                    return Err(());
                };
                unsafe { std::ptr::copy_nonoverlapping(d.as_ptr(), b, d.len()) };
                Ok(d.len() as i32)
            }
            Output::Callback(d) => {
                unsafe { *wait = d.as_nanos().clamp(1, 1_000_000_000) as u64 };
                Ok(0)
            }
            Output::None => Ok(0),
        }
    })
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_event(
    p: *mut Engine,
    kind: *mut u32,
    stream: *mut u64,
    arg: *mut u64,
    b: *mut u8,
    cap: usize,
) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        if kind.is_null() || stream.is_null() || arg.is_null() || b.is_null() {
            return Err(());
        }
        while e.pending.is_none() {
            let Some(event) = e.client.next_event() else {
                unsafe { *kind = 0 };
                return Ok(0);
            };
            let mut out = Event {
                kind: 0,
                stream: 0,
                arg: 0,
                data: Vec::new(),
            };
            match event {
                Http3ClientEvent::AuthenticationNeeded => {
                    if e.reality {
                        return Err(());
                    }
                    out.kind = 1;
                    let certs = e.client.peer_certificate().ok_or(())?;
                    let mut count = 0;
                    for der in &certs {
                        count += 1;
                        if count > 16 {
                            return Err(());
                        };
                        put(&mut out.data, der)?;
                    }
                    if count == 0 {
                        return Err(());
                    }
                }
                Http3ClientEvent::StateChange(Http3State::Connected) => {
                    let info = e.client.tls_info().ok_or(())?;
                    if !(e.verified || e.reality || e.resumption && info.resumed())
                        || info.version() != 0x0304
                        || info.alpn() != Some("h3")
                        || (info.resumed() && !e.resumption)
                        || (info.early_data_accepted() && !info.resumed())
                    {
                        return Err(());
                    };
                    e.connected = true;
                    out.arg = u64::from(info.cipher_suite()) | (u64::from(info.resumed()) << 16);
                    out.kind = 2
                }
                Http3ClientEvent::StateChange(Http3State::Closing(_) | Http3State::Closed(_)) => {
                    out.kind = 7
                }
                Http3ClientEvent::HeaderReady {
                    stream_id,
                    headers,
                    fin,
                    interim,
                } => {
                    out.kind = 3;
                    out.stream = stream_id.as_u64();
                    out.arg = u64::from(fin) | (u64::from(interim) << 1);
                    for h in headers {
                        put(&mut out.data, h.name().as_bytes())?;
                        put(&mut out.data, h.value())?;
                    }
                    if out.data.len() > MAX_HEADERS {
                        return Err(());
                    }
                }
                Http3ClientEvent::DataReadable { stream_id } => {
                    out.kind = 4;
                    out.stream = stream_id.as_u64()
                }
                Http3ClientEvent::DataWritable { stream_id } => {
                    out.kind = 5;
                    out.stream = stream_id.as_u64()
                }
                Http3ClientEvent::Reset {
                    stream_id,
                    error,
                    local,
                } => {
                    out.kind = 6;
                    out.stream = stream_id.as_u64();
                    // Local parse errors are never remote retry signals.
                    out.arg = if local { 0 } else { error };
                }
                Http3ClientEvent::StopSending { stream_id, .. } => {
                    out.kind = 10;
                    out.stream = stream_id.as_u64()
                }
                Http3ClientEvent::GoawayReceived => out.kind = 8,
                Http3ClientEvent::ResumptionToken(token) => {
                    if e.reality || !e.verified || !e.connected || token.as_ref().len() > 64 << 10 {
                        continue;
                    }
                    out.kind = 9;
                    out.arg = token
                        .expiration_time()
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .min(24 * 60 * 60);
                    out.data.extend_from_slice(token.as_ref());
                }
                // No HTTP request is created before Connected + Go verification.
                // Neqo may send its own H3 control streams early; rejection
                // therefore never requires replaying a Vetroff request.
                Http3ClientEvent::ZeroRttRejected if e.resumption => continue,
                Http3ClientEvent::EchFallbackAuthenticationNeeded { .. }
                | Http3ClientEvent::ZeroRttRejected => return Err(()),
                _ => continue,
            };
            e.pending = Some(out)
        }
        let out = e.pending.as_ref().ok_or(())?;
        if out.data.len() > cap {
            return Ok(-2);
        };
        unsafe {
            *kind = out.kind;
            *stream = out.stream;
            *arg = out.arg;
            std::ptr::copy_nonoverlapping(out.data.as_ptr(), b, out.data.len())
        };
        let n = out.data.len();
        e.pending = None;
        Ok(n as i32)
    })
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_auth(p: *mut Engine) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        if e.reality || e.verified {
            return Err(());
        };
        e.verified = true;
        e.client
            .authenticated(AuthenticationStatus::Ok, Instant::now());
        Ok(0)
    })
}
/// # Safety
/// The caller borrows the token only for this call on the engine's owner thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_resume(p: *mut Engine, b: *const u8, n: usize) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        if e.reality || e.connected || e.verified || e.resumption || n == 0 {
            return Err(());
        }
        e.client
            .enable_resumption(Instant::now(), unsafe { bytes(b, n, 64 << 10)? })
            .map_err(|_| ())?;
        e.resumption = true;
        Ok(0)
    })
}
/// # Safety
/// Called on the owner thread only after checking the cached certificate
/// or the fresh, socket-local REALITY proof. Fetch remains gated until then.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_reverified(p: *mut Engine) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        let resumed = e.client.tls_info().ok_or(())?.resumed();
        if !e.connected || !(e.reality && !resumed || e.resumption && resumed) {
            return Err(());
        }
        e.verified = true;
        Ok(0)
    })
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_fetch(p: *mut Engine, b: *const u8, n: usize, id: *mut u64) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        if !e.verified || !e.connected || id.is_null() {
            return Err(());
        };
        let mut f = Fields(unsafe { bytes(b, n, MAX_HEADERS)? });
        let method = f.text()?;
        let scheme = f.text()?;
        let authority = f.text()?;
        let path = f.text()?;
        let mut headers = Vec::new();
        while !f.0.is_empty() {
            let name = f.text()?;
            let val = f.text()?;
            if headers.len() >= 128 {
                return Err(());
            };
            headers.push(Header::new(name, val));
        }
        let stream = if method == "CONNECT" {
            if !scheme.is_empty() || !path.is_empty() {
                return Err(());
            }
            // Use Neqo's classic CONNECT API. fetch() explicitly rejects this
            // method; connect() omits :scheme/:path and preserves duplex DATA.
            e.client
                .connect(Instant::now(), authority, &headers, Priority::default())
        } else {
            e.client.fetch(
                Instant::now(),
                method,
                (scheme, authority, path),
                &headers,
                Priority::default(),
            )
        }
        .map_err(|_| ())?;
        unsafe { *id = stream.as_u64() };
        Ok(0)
    })
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_send(p: *mut Engine, id: u64, b: *const u8, n: usize) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        let data = unsafe { bytes(b, n, 32 << 10)? };
        Ok(e.client
            .send_data(StreamId::new(id), data, Instant::now())
            .map_err(|_| ())? as i32)
    })
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_fin(p: *mut Engine, id: u64) -> i32 {
    guarded(|| {
        unsafe { engine(p)? }
            .client
            .stream_close_send(StreamId::new(id), Instant::now())
            .map_err(|_| ())?;
        Ok(0)
    })
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_read(
    p: *mut Engine,
    id: u64,
    b: *mut u8,
    cap: usize,
    fin: *mut u32,
) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        if b.is_null() || fin.is_null() || cap > 32 << 10 {
            return Err(());
        };
        let out = unsafe { slice::from_raw_parts_mut(b, cap) };
        let (n, end) = e
            .client
            .read_data(Instant::now(), StreamId::new(id), out)
            .map_err(|_| ())?;
        unsafe { *fin = u32::from(end) };
        Ok(n as i32)
    })
}
/// # Safety
/// The caller owns all valid buffers and uses a live engine exclusively on its
/// creating OS thread. Buffers may not alias mutable engine state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_reset(p: *mut Engine, id: u64) -> i32 {
    guarded(|| {
        let e = unsafe { engine(p)? };
        let _ = e.client.stream_reset_send(StreamId::new(id), 0x10c);
        let _ = e.client.stream_stop_sending(StreamId::new(id), 0x10c);
        Ok(0)
    })
}

/// # Safety
/// The engine is live and used exclusively on its creating OS thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftn_shutdown(p: *mut Engine) -> i32 {
    guarded(|| {
        unsafe { engine(p)? }
            .client
            .close(Instant::now(), 0, "closed");
        Ok(0)
    })
}

// HTTP/3 server ABI. The Go actor owns UDP and HTTP handler lifetimes.
mod server_bridge {
    use super::*;
    use neqo_http3::{Http3OrWebTransportStream, Http3Server, Http3ServerEvent};
    use neqo_transport::server::{ConnectionRef, ValidateAddress};
    use nss::{AntiReplay, ZeroRttCheckResult, ZeroRttChecker};
    use std::collections::{HashMap, VecDeque};

    const CANCELLED: u64 = 0x10c;
    const REJECTED: u64 = 0x10b;
    const MAX_CONNECTIONS: usize = 512;
    const STREAMS_PER_CONNECTION: usize = 32;

    #[derive(Debug)]
    struct RejectEarlyData;
    impl ZeroRttChecker for RejectEarlyData {
        fn check(&self, _token: &[u8]) -> ZeroRttCheckResult {
            ZeroRttCheckResult::Reject
        }
    }

    struct ServerStream {
        handle: Http3OrWebTransportStream,
        headers_sent: bool,
        recv_fin: bool,
        send_fin: bool,
    }

    pub struct ServerEngine {
        server: Http3Server,
        local: SocketAddr,
        packet: Option<Output>,
        event: Option<Event>,
        resets: VecDeque<u64>,
        connections: Vec<ConnectionRef>,
        streams: HashMap<u64, ServerStream>,
        next_stream: u64,
        max_connections: usize,
    }

    impl ServerEngine {
        fn stream_id(&self, stream: &Http3OrWebTransportStream) -> Option<u64> {
            self.streams
                .iter()
                .find_map(|(&id, s)| (&s.handle == stream).then_some(id))
        }

        fn retire(&mut self, id: u64) {
            if self
                .streams
                .get(&id)
                .is_some_and(|s| s.recv_fin && s.send_fin)
            {
                self.streams.remove(&id);
            }
        }

        fn reset(&mut self, id: u64) {
            if let Some(s) = self.streams.remove(&id) {
                let _ = s.handle.stream_reset_send(CANCELLED);
                let _ = s.handle.stream_stop_sending(CANCELLED);
            }
        }

        fn retire_connection(&mut self, conn: &ConnectionRef) {
            self.connections.retain(|c| c != conn);
            self.streams.retain(|id, stream| {
                if &stream.handle.conn == conn {
                    self.resets.push_back(*id);
                    false
                } else {
                    true
                }
            });
        }

        fn poll_event(&mut self) -> Result<Option<Event>, ()> {
            loop {
                if let Some(id) = self.resets.pop_front() {
                    return Ok(Some(Event {
                        kind: 4,
                        stream: id,
                        arg: 0,
                        data: Vec::new(),
                    }));
                }
                let Some(event) = self.server.next_event() else {
                    return Ok(None);
                };
                let mut out = Event {
                    kind: 0,
                    stream: 0,
                    arg: 0,
                    data: Vec::new(),
                };
                match event {
                    Http3ServerEvent::StateChange {
                        conn,
                        state: Http3State::Connected,
                    } => {
                        let valid = {
                            let c = conn.borrow();
                            c.tls_info().is_some_and(|info| {
                                info.version() == 0x0304
                                    && info.alpn() == Some("h3")
                                    && !info.early_data_accepted()
                            })
                        };
                        if self.connections.contains(&conn) {
                            continue;
                        }
                        if !valid || self.connections.len() >= self.max_connections {
                            conn.borrow_mut()
                                .close(Instant::now(), REJECTED, "server admission");
                        } else {
                            self.connections.push(conn);
                        }
                    }
                    Http3ServerEvent::StateChange {
                        conn,
                        state: Http3State::Closing(_) | Http3State::Closed(_),
                    } => self.retire_connection(&conn),
                    Http3ServerEvent::Headers {
                        stream,
                        headers,
                        fin,
                    } => {
                        // This ABI currently rejects request trailers rather than
                        // interpreting them as a second request.
                        if let Some(id) = self.stream_id(&stream) {
                            self.reset(id);
                            self.resets.push_back(id);
                            continue;
                        }
                        if !stream.stream_info.is_http()
                            || !self.connections.contains(&stream.conn)
                            || self.streams.len() >= self.max_connections * STREAMS_PER_CONNECTION
                            || headers.len() > 128
                        {
                            let _ = stream.cancel_fetch(REJECTED);
                            continue;
                        }
                        // Bind the stream to the selected QUIC path and the actual
                        // negotiated NSS session. UDP events can be interleaved.
                        {
                            let conn = stream.conn.borrow();
                            let info = conn.tls_info().ok_or(())?;
                            let peer = conn.primary_peer().ok_or(())?;
                            put(&mut out.data, peer.to_string().as_bytes())?;
                            out.arg = u64::from(fin)
                                | (u64::from(info.cipher_suite()) << 1)
                                | (u64::from(info.resumed()) << 17);
                        }
                        if !headers.iter().all(|h| {
                            put(&mut out.data, h.name().as_bytes()).is_ok()
                                && put(&mut out.data, h.value()).is_ok()
                                && out.data.len() <= 32 << 10
                        }) {
                            let _ = stream.cancel_fetch(REJECTED);
                            continue;
                        }
                        let id = self.next_stream;
                        self.next_stream = id.checked_add(1).ok_or(())?;
                        self.streams.insert(
                            id,
                            ServerStream {
                                handle: stream,
                                headers_sent: false,
                                recv_fin: fin,
                                send_fin: false,
                            },
                        );
                        out.kind = 1;
                        out.stream = id;
                    }
                    Http3ServerEvent::Data { stream, data, fin } => {
                        let Some(id) = self.stream_id(&stream) else {
                            continue;
                        };
                        // Pull mode never transfers a body into the event queue.
                        if !data.is_empty() || fin {
                            return Err(());
                        }
                        out.kind = 2;
                        out.stream = id;
                    }
                    Http3ServerEvent::DataWritable { stream } => {
                        let Some(id) = self.stream_id(&stream) else {
                            continue;
                        };
                        out.kind = 3;
                        out.stream = id;
                    }
                    Http3ServerEvent::StreamReset { stream, .. }
                    | Http3ServerEvent::StreamStopSending { stream, .. } => {
                        let Some(id) = self.stream_id(&stream) else {
                            continue;
                        };
                        self.reset(id);
                        out.kind = 4;
                        out.stream = id;
                    }
                    _ => {}
                }
                if out.kind != 0 {
                    return Ok(Some(out));
                }
            }
        }
    }

    unsafe fn server_engine<'a>(p: *mut ServerEngine) -> Result<&'a mut ServerEngine, ()> {
        unsafe { p.as_mut() }.ok_or(())
    }

    // Settings are bounded length-prefixed nickname and bound local UDP
    // address. The caller has registered the NSS token and retains it until
    // ftn_server_free returns. All calls are on one locked OS thread.
    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_new(
        p: *const u8,
        n: usize,
        max_connections: usize,
    ) -> *mut ServerEngine {
        catch_unwind(AssertUnwindSafe(|| -> Result<*mut ServerEngine, ()> {
            if !(1..=MAX_CONNECTIONS).contains(&max_connections) {
                return Err(());
            }
            let mut fields = Fields(unsafe { bytes(p, n, 4096)? });
            let nickname = fields.text()?;
            let local: SocketAddr = fields.text()?.parse().map_err(|_| ())?;
            let params = fields.congestion(ConnectionParameters::default())?;
            let reality = fields.reality()?;
            if reality != nickname.is_empty()
                || nickname.len() > 128
                || nickname.contains('\0')
                || local.port() == 0
            {
                return Err(());
            }
            // REALITY uses an ephemeral leaf. No PKI identity is available
            // if the raw TLS callback ever fails to attach.
            let certs = if reality {
                &[][..]
            } else {
                std::slice::from_ref(&nickname)
            };
            nss::Server::new(certs).map_err(|_| ())?;
            let now = Instant::now();
            let params = params
                .disable_migration(true)
                .datagram_size(0)
                .idle_timeout(Duration::from_secs(30))
                .max_data(1 << 20)
                .max_streams(StreamType::BiDi, STREAMS_PER_CONNECTION as u64)
                .max_streams(StreamType::UniDi, 8)
                .max_stream_data(StreamDataLimit::BiDiRemote, 128 << 10);
            let anti_replay =
                AntiReplay::new(now, Duration::from_secs(10), 1, 3).map_err(|_| ())?;
            let mut server = Http3Server::new(
                now,
                certs,
                &["h3"],
                anti_replay,
                Rc::new(RefCell::new(RandomConnectionIdGenerator::new(12))),
                Http3Parameters::default()
                    .http3_datagram(false)
                    .webtransport(false)
                    .connection_parameters(params)
                    .max_table_size_decoder(4096)
                    .max_table_size_encoder(4096)
                    .max_blocked_streams(8),
                Some(Box::new(RejectEarlyData)),
            )
            .map_err(|_| ())?;
            // Require address validation, independently of HTTP authorization.
            server.set_validation(ValidateAddress::Always);
            server.set_admission(max_connections, None);
            server.enable_request_pulls();
            Ok(Box::into_raw(Box::new(ServerEngine {
                server,
                local,
                packet: None,
                event: None,
                resets: VecDeque::new(),
                connections: Vec::new(),
                streams: HashMap::new(),
                next_stream: 1,
                max_connections,
            })))
        }))
        .ok()
        .and_then(Result::ok)
        .unwrap_or(std::ptr::null_mut())
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_free(p: *mut ServerEngine) {
        if !p.is_null() {
            let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(p) })));
        }
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_input(
        p: *mut ServerEngine,
        remote: *const u8,
        remote_len: usize,
        b: *const u8,
        n: usize,
    ) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            // Process returns an immediate response. Never overwrite or discard
            // that packet when accepting a second input.
            if e.packet.is_some() {
                return Err(());
            }
            let mut route = Fields(unsafe { bytes(remote, remote_len, 256)? });
            let addr: SocketAddr = route.text()?.parse().map_err(|_| ())?;
            let local: SocketAddr = route.text()?.parse().map_err(|_| ())?;
            if !route.0.is_empty()
                || local.ip().is_unspecified()
                || local.port() != e.local.port()
                || (!e.local.ip().is_unspecified() && local != e.local)
            {
                return Err(());
            }
            let data = unsafe { bytes(b, n, 65535)? };
            if data.is_empty() {
                return Err(());
            }
            e.packet = Some(e.server.process(
                Some(Datagram::new(
                    addr,
                    local,
                    Default::default(),
                    data.to_vec(),
                )),
                Instant::now(),
            ));
            Ok(0)
        })
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_output(
        p: *mut ServerEngine,
        b: *mut u8,
        cap: usize,
        remote: *mut u8,
        remote_cap: usize,
        remote_len: *mut usize,
        wait: *mut u64,
    ) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            if b.is_null()
                || cap < 65535
                || remote.is_null()
                || remote_cap < 256
                || remote_len.is_null()
                || wait.is_null()
            {
                return Err(());
            }
            unsafe {
                *remote_len = 0;
                *wait = 1_000_000_000
            };
            let output = e
                .packet
                .take()
                .unwrap_or_else(|| e.server.process_output(Instant::now()));
            match output {
                Output::Datagram(d) => {
                    let mut addr = Vec::new();
                    put(&mut addr, d.destination().to_string().as_bytes())?;
                    put(&mut addr, d.source().to_string().as_bytes())?;
                    if d.source().port() != e.local.port()
                        || (!e.local.ip().is_unspecified() && d.source() != e.local)
                        || d.len() > cap
                        || addr.len() > remote_cap
                    {
                        return Err(());
                    }
                    unsafe {
                        std::ptr::copy_nonoverlapping(d.as_ptr(), b, d.len());
                        std::ptr::copy_nonoverlapping(addr.as_ptr(), remote, addr.len());
                        *remote_len = addr.len();
                    }
                    Ok(d.len() as i32)
                }
                Output::Callback(delay) => {
                    unsafe { *wait = delay.as_nanos().clamp(1, 1_000_000_000) as u64 };
                    Ok(0)
                }
                Output::None => Ok(0),
            }
        })
    }

    // Server event kinds: 1=request headers, 2=readable, 3=writable,
    // 4=reset/connection closed. arg = FIN | cipher << 1 | resumed << 17.
    /// # Safety
    /// The caller owns a live, thread-confined server and nonaliasing buffers.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_read(
        p: *mut ServerEngine,
        id: u64,
        b: *mut u8,
        cap: usize,
        fin: *mut u32,
    ) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            if b.is_null() || fin.is_null() || cap == 0 || cap > 32 << 10 {
                return Err(());
            }
            let s = e.streams.get_mut(&id).ok_or(())?;
            if s.recv_fin {
                return Err(());
            }
            let out = unsafe { slice::from_raw_parts_mut(b, cap) };
            let h = &s.handle;
            let (n, end) = h
                .handler
                .borrow_mut()
                .read_data(&mut h.conn.borrow_mut(), Instant::now(), h.stream_id(), out)
                .map_err(|_| ())?;
            s.recv_fin = end;
            unsafe { *fin = u32::from(end) };
            e.retire(id);
            Ok(n as i32)
        })
    }

    /// # Safety
    /// The caller owns a live, thread-confined server and a borrowed nickname.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_identity(
        p: *mut ServerEngine,
        b: *const u8,
        n: usize,
        query: u32,
    ) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            let name = str::from_utf8(unsafe { bytes(b, n, 128)? }).map_err(|_| ())?;
            if query != 0 {
                return Ok(i32::from(e.server.uses_identity(name)));
            }
            if name.is_empty() {
                e.server.set_admission(0, None);
            } else {
                nss::Server::new(&[name]).map_err(|_| ())?;
                e.server.set_admission(e.max_connections, Some(name));
            }
            Ok(0)
        })
    }

    /// # Safety
    /// The caller owns a live, thread-confined server.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_count(p: *mut ServerEngine) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            i32::try_from(e.server.connection_count()).map_err(|_| ())
        })
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_event(
        p: *mut ServerEngine,
        kind: *mut u32,
        stream: *mut u64,
        arg: *mut u64,
        b: *mut u8,
        cap: usize,
    ) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            if kind.is_null() || stream.is_null() || arg.is_null() || b.is_null() {
                return Err(());
            }
            if e.event.is_none() {
                e.event = e.poll_event()?;
            }
            let Some(event) = e.event.as_ref() else {
                unsafe { *kind = 0 };
                return Ok(0);
            };
            if event.data.len() > cap {
                return Ok(-2);
            }
            unsafe {
                *kind = event.kind;
                *stream = event.stream;
                *arg = event.arg;
                std::ptr::copy_nonoverlapping(event.data.as_ptr(), b, event.data.len());
            }
            let n = event.data.len();
            e.event = None;
            Ok(n as i32)
        })
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_headers(
        p: *mut ServerEngine,
        id: u64,
        b: *const u8,
        n: usize,
    ) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            let stream = e.streams.get_mut(&id).ok_or(())?;
            if stream.headers_sent || stream.send_fin {
                return Err(());
            }
            let mut fields = Fields(unsafe { bytes(b, n, MAX_HEADERS)? });
            let status = fields.text()?;
            if status.len() != 3
                || !status.bytes().all(|c| c.is_ascii_digit())
                || !(200..=599).contains(&status.parse::<u16>().map_err(|_| ())?)
            {
                return Err(());
            }
            let mut headers = vec![Header::new(":status", status)];
            while !fields.0.is_empty() {
                let name = fields.text()?;
                let value = fields.text()?;
                if headers.len() >= 128 || name.is_empty() || name.starts_with(':') {
                    return Err(());
                }
                headers.push(Header::new(name, value));
            }
            stream.handle.send_headers(&headers).map_err(|_| ())?;
            stream.headers_sent = true;
            Ok(0)
        })
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_send(
        p: *mut ServerEngine,
        id: u64,
        b: *const u8,
        n: usize,
    ) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            let s = e.streams.get(&id).ok_or(())?;
            if !s.headers_sent || s.send_fin {
                return Err(());
            }
            let data = unsafe { bytes(b, n, 32 << 10)? };
            if data.is_empty() {
                return Ok(0);
            }
            Ok(s.handle.send_data(data, Instant::now()).map_err(|_| ())? as i32)
        })
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_fin(p: *mut ServerEngine, id: u64) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            let s = e.streams.get_mut(&id).ok_or(())?;
            if !s.headers_sent || s.send_fin {
                return Err(());
            }
            s.handle.stream_close_send(Instant::now()).map_err(|_| ())?;
            s.send_fin = true;
            if !s.recv_fin {
                // A final response with an unread upload is not a response reset.
                let _ = s.handle.stream_stop_sending(0x100);
                s.recv_fin = true;
            }
            e.retire(id);
            Ok(0)
        })
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_reset(p: *mut ServerEngine, id: u64) -> i32 {
        guarded(|| {
            unsafe { server_engine(p)? }.reset(id);
            Ok(0)
        })
    }

    /// # Safety
    /// The caller owns the live engine and all valid, nonaliasing buffers,
    /// uses the engine only on its creating OS thread, and retains no borrows.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ftn_server_shutdown(p: *mut ServerEngine) -> i32 {
        guarded(|| {
            let e = unsafe { server_engine(p)? };
            for conn in &e.connections {
                conn.borrow_mut()
                    .close(Instant::now(), 0x100, "server shutdown");
            }
            Ok(0)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn firefox_receive_limits_and_markers() {
        for (profile, credit, streams) in [(false, 1 << 20, 8), (true, 24 << 20, 100)] {
            let params = client_params(profile);
            assert_eq!(params.get_max_data(), credit);
            assert_eq!(params.get_max_streams(StreamType::UniDi), streams);
            assert_eq!(params.get_max_streams(StreamType::BiDi), 0);
        }
        let mut data = vec![];
        put(&mut data, b"firefox-162").unwrap();
        put(&mut data, b"reality-quic-v1").unwrap();
        let mut f = Fields(&data);
        assert_eq!(f.consume("firefox-162"), Ok(true));
        assert_eq!(f.reality(), Ok(true));
        // Server-side parser and older paths must not silently skip a client flag.
        assert!(Fields(&data).reality().is_err());
        put(&mut data, b"firefox-162").unwrap();
        let mut f = Fields(&data);
        assert_eq!(f.consume("firefox-162"), Ok(true));
        assert!(f.reality().is_err());
    }
    #[test]
    fn sender_profiles_preserve_limits_and_identity() {
        for (id, algo, startup) in [
            ("cubic", CongestionControl::Cubic, SlowStart::Classic),
            (
                "cubic-hystart",
                CongestionControl::Cubic,
                SlowStart::HyStart,
            ),
            ("cubic-search", CongestionControl::Cubic, SlowStart::Search),
            ("newreno", CongestionControl::NewReno, SlowStart::Classic),
            (
                "newreno-hystart",
                CongestionControl::NewReno,
                SlowStart::HyStart,
            ),
            (
                "newreno-search",
                CongestionControl::NewReno,
                SlowStart::Search,
            ),
        ] {
            let mut data = vec![];
            for field in ["cc-v1", id, "reality-quic-v1"] {
                put(&mut data, field.as_bytes()).unwrap();
            }
            let mut fields = Fields(&data);
            let p = fields.congestion(client_params(true)).unwrap();
            assert_eq!(p.get_congestion_control(), algo);
            assert_eq!(p.get_slow_start(), startup);
            assert_eq!(p.get_max_data(), 24 << 20);
            assert_eq!(fields.reality(), Ok(true));
        }
        let mut data = vec![];
        put(&mut data, b"cc-v1").unwrap();
        assert!(Fields(&data).congestion(client_params(false)).is_err());
        put(&mut data, b"unknown").unwrap();
        assert!(Fields(&data).congestion(client_params(false)).is_err());
    }
    #[test]
    fn bounded_fields() {
        assert!(Fields(&[0, 0, 0, 4, 1]).take().is_err());
        let mut f = Fields(&[0, 0, 0, 1, 42]);
        assert_eq!(f.take(), Ok(&[42][..]));
        assert!(f.0.is_empty());
        assert!(Fields(&[0, 0, 0, 1, 255]).text().is_err());
    }
    #[test]
    fn panic_does_not_cross_abi() {
        assert_eq!(guarded(|| panic!("contained")), -1);
    }
    #[test]
    fn metadata_bound() {
        let mut data = vec![0; MAX_META];
        assert!(put(&mut data, b"a").is_err());
    }
    #[test]
    fn null_and_oversized_buffers_are_rejected() {
        unsafe {
            assert_eq!(bytes(std::ptr::null(), 0, 1), Ok(&[][..]));
            assert!(bytes(std::ptr::null(), 1, 1).is_err());
            assert!(bytes(std::ptr::null(), 2, 1).is_err());
            assert!(ftn_new(std::ptr::null(), 1).is_null());
            assert_eq!(ftn_input(std::ptr::null_mut(), std::ptr::null(), 1), -1);
            assert_eq!(ftn_auth(std::ptr::null_mut()), -1);
            assert_eq!(ftn_shutdown(std::ptr::null_mut()), -1);
            ftn_free(std::ptr::null_mut());
        }
    }
}
