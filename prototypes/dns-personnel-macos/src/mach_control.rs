//! Mach control transport for the macOS system daemon.
//!
//! Each incoming message carries a kernel-stamped `audit_token_t` captured at
//! `mach_msg` send time. Unlike `LOCAL_PEERTOKEN` on a UNIX stream socket, the
//! audit token cannot be replaced by an `exec()` after the message is queued,
//! and replies are sent exclusively to the sender's send-once reply port.

use crate::Result;
use std::ffi::CString;

type Port = u32;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Header {
    bits: u32,
    size: u32,
    remote: Port,
    local: Port,
    voucher: Port,
    id: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AuditTrailer {
    kind: u32,
    size: u32,
    seqno: u32,
    sender: [u32; 2],
    audit: [u32; 8],
}

#[repr(C)]
struct PortLimits {
    qlimit: u32,
}

pub const REQUEST_ID: i32 = 4242;
pub const REPLY_ID: i32 = 4342;
pub const MAX_REQUEST_BYTES: usize = 65_536;
pub const MAX_REPLY_BYTES: usize = 262_144;
pub const MAX_DRAIN_PER_TICK: usize = 64;

const QUEUE_LIMIT: u32 = 64;
const REPLY_TIMEOUT_MS: u32 = 250;

const MACH_SEND_MSG: i32 = 0x1;
const MACH_RCV_MSG: i32 = 0x2;
const MACH_SEND_TIMEOUT: i32 = 0x10;
const MACH_RCV_TIMEOUT: i32 = 0x100;
const MACH_RCV_TIMED_OUT: i32 = 0x1000_4003;
const MACH_RCV_TOO_LARGE: i32 = 0x1000_4004;
const MACH_PORT_DEAD: Port = u32::MAX;
const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const MACH_MSGH_BITS_REMOTE_MASK: u32 = 0x0000_001f;
const MACH_MSG_TYPE_MOVE_SEND_ONCE: u32 = 18;
// MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT)
const AUDIT_TRAILER: i32 = 3 << 24;
const MACH_PORT_LIMITS_INFO: i32 = 1;
const MACH_PORT_LIMITS_INFO_COUNT: u32 = 1;

const HEADER_SIZE: usize = std::mem::size_of::<Header>();
const TRAILER_SIZE: usize = std::mem::size_of::<AuditTrailer>();
// Header (24) + length prefix (4) + max payload (65536) + alignment (4) + audit trailer (52) + margin
const RECEIVE_BUFFER_BYTES: usize = HEADER_SIZE + 4 + MAX_REQUEST_BYTES + 4 + TRAILER_SIZE + 64;
const RECEIVE_BUFFER_WORDS: usize = (RECEIVE_BUFFER_BYTES + 3) / 4;

/// Result of a single non-blocking poll on the Mach control queue.
/// Distinguishing `Empty` from `Discarded` lets the drain loop keep purging
/// malformed or oversized messages within the same tick without allowing a
/// local sender to stall legitimate requests.
pub enum PollOutcome {
    Empty,
    Discarded,
    Request(IncomingRequest),
}

unsafe extern "C" {
    static bootstrap_port: Port;
    fn mach_task_self() -> Port;
    fn bootstrap_check_in(bp: Port, service_name: *const libc::c_char, sp: *mut Port) -> i32;
    fn mach_msg(
        msg: *mut Header,
        option: i32,
        send_size: u32,
        rcv_size: u32,
        rcv_name: Port,
        timeout: u32,
        notify: Port,
    ) -> i32;
    fn mach_msg_destroy(msg: *mut Header);
    fn mach_port_deallocate(task: Port, name: Port) -> i32;
    fn mach_port_set_attributes(
        task: Port,
        name: Port,
        flavor: i32,
        info: *const libc::c_int,
        count: u32,
    ) -> i32;
}

/// Ensures any received Mach message and its embedded port rights are destroyed
/// on every early-return path unless ownership of the reply port is explicitly
/// transferred to an `IncomingRequest`.
struct ReceivedGuard<'a> {
    header: &'a mut Header,
    consumed: bool,
}

impl<'a> ReceivedGuard<'a> {
    fn new(header: &'a mut Header) -> Self {
        Self {
            header,
            consumed: false,
        }
    }
    fn disarm(&mut self) {
        self.consumed = true;
    }
}

impl Drop for ReceivedGuard<'_> {
    fn drop(&mut self) {
        if !self.consumed {
            unsafe { mach_msg_destroy(self.header) };
        }
    }
}

/// Owned Mach receive right registered with launchd via `bootstrap_check_in`.
pub struct MachServer {
    port: Port,
}

impl MachServer {
    pub fn check_in(service_name: &str) -> Result<Self> {
        let name = CString::new(service_name).map_err(|e| e.to_string())?;
        let mut port: Port = 0;
        let kr = unsafe { bootstrap_check_in(bootstrap_port, name.as_ptr(), &mut port) };
        if kr != 0 || port == 0 {
            return Err(format!("launchd Mach service unavailable: {kr:#x}"));
        }
        let server = Self { port };
        server.set_queue_limit(QUEUE_LIMIT);
        Ok(server)
    }

    fn set_queue_limit(&self, qlimit: u32) {
        let limits = PortLimits { qlimit };
        unsafe {
            mach_port_set_attributes(
                mach_task_self(),
                self.port,
                MACH_PORT_LIMITS_INFO,
                (&limits as *const PortLimits).cast(),
                MACH_PORT_LIMITS_INFO_COUNT,
            );
        }
    }

    /// Non-blocking single receive. Rejects and destroys complex, malformed,
    /// unknown-ID, invalid-trailer, dead-port, or non-send-once messages with
    /// zero port right leaks. Oversized messages are discarded by the kernel
    /// because `MACH_RCV_LARGE` is not set.
    pub fn poll_once(&self) -> PollOutcome {
        // Heap-allocated u32 buffer guarantees 4-byte alignment for `Header`
        // and keeps a 64 KiB receive buffer off the stack.
        let mut words = vec![0u32; RECEIVE_BUFFER_WORDS];
        let buf_bytes = words.len() * 4;
        let header_ptr = words.as_mut_ptr().cast::<Header>();
        let kr = unsafe {
            mach_msg(
                header_ptr,
                MACH_RCV_MSG | MACH_RCV_TIMEOUT | AUDIT_TRAILER,
                0,
                buf_bytes as u32,
                self.port,
                0,
                0,
            )
        };
        if kr == MACH_RCV_TOO_LARGE {
            return PollOutcome::Discarded;
        }
        if kr == MACH_RCV_TIMED_OUT || kr != 0 {
            return PollOutcome::Empty;
        }
        let header = unsafe { *header_ptr };
        let mut guard = ReceivedGuard::new(unsafe { &mut *header_ptr });

        // Reject complex messages, wrong ID, or truncated headers.
        let length = header.size as usize;
        if header.bits & MACH_MSGH_BITS_COMPLEX != 0
            || header.id != REQUEST_ID
            || length < HEADER_SIZE + 4
            || length > HEADER_SIZE + 4 + MAX_REQUEST_BYTES + 3
        {
            return PollOutcome::Discarded;
        }

        // Only accept a live send-once reply port; any send right, null port,
        // or dead name is destroyed by `guard`.
        if (header.bits & MACH_MSGH_BITS_REMOTE_MASK) != MACH_MSG_TYPE_MOVE_SEND_ONCE
            || header.remote == 0
            || header.remote == MACH_PORT_DEAD
        {
            return PollOutcome::Discarded;
        }

        // Validate and read the kernel-appended audit trailer.
        let raw = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), buf_bytes) };
        let trailer_at = (length + 3) & !3;
        if trailer_at + TRAILER_SIZE > raw.len() {
            return PollOutcome::Discarded;
        }
        let trailer: AuditTrailer =
            unsafe { std::ptr::read_unaligned(raw.as_ptr().add(trailer_at).cast()) };
        if trailer.kind != 0 || (trailer.size as usize) < TRAILER_SIZE {
            return PollOutcome::Discarded;
        }

        // Validate framed payload `[len: u32 LE][payload bytes]`.
        let Ok(len_bytes) = raw[HEADER_SIZE..HEADER_SIZE + 4].try_into() else {
            return PollOutcome::Discarded;
        };
        let payload_len = u32::from_le_bytes(len_bytes) as usize;
        if payload_len == 0
            || payload_len > MAX_REQUEST_BYTES
            || HEADER_SIZE + 4 + payload_len > length
        {
            return PollOutcome::Discarded;
        }

        // Destroy any unexpected voucher right carried on the message before
        // taking ownership of the reply port.
        if header.voucher != 0 {
            unsafe {
                mach_port_deallocate(mach_task_self(), header.voucher);
            }
        }

        let payload = raw[HEADER_SIZE + 4..HEADER_SIZE + 4 + payload_len].to_vec();
        guard.disarm();
        PollOutcome::Request(IncomingRequest {
            payload,
            audit_token: trailer.audit,
            reply_port: header.remote,
        })
    }
}

/// Authenticated-pending Mach request holding the caller's send-once reply port.
/// Dropping without calling `reply()` deallocates the send-once right cleanly.
pub struct IncomingRequest {
    payload: Vec<u8>,
    audit_token: [u32; 8],
    reply_port: Port,
}

impl IncomingRequest {
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub fn audit_token(&self) -> &[u32; 8] {
        &self.audit_token
    }

    /// Sends a framed reply to the caller's send-once right. Must only be
    /// called after `audit_token` passes owner and code-signing verification.
    pub fn reply(mut self, json: &[u8]) -> Result<()> {
        if json.len() > MAX_REPLY_BYTES {
            return Err("Réponse de contrôle trop grande.".into());
        }
        let reply_port = std::mem::replace(&mut self.reply_port, 0);
        if reply_port == 0 {
            return Ok(());
        }
        let size = (HEADER_SIZE + 4 + json.len() + 3) & !3;
        let mut words = vec![0u32; size / 4];
        let header_ptr = words.as_mut_ptr().cast::<Header>();
        let header = Header {
            bits: MACH_MSG_TYPE_MOVE_SEND_ONCE,
            size: size as u32,
            remote: reply_port,
            local: 0,
            voucher: 0,
            id: REPLY_ID,
        };
        unsafe {
            std::ptr::write(header_ptr, header);
            let bytes = std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), size);
            bytes[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&(json.len() as u32).to_le_bytes());
            bytes[HEADER_SIZE + 4..HEADER_SIZE + 4 + json.len()].copy_from_slice(json);
        }
        let kr = unsafe {
            mach_msg(
                header_ptr,
                MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                size as u32,
                0,
                0,
                REPLY_TIMEOUT_MS,
                0,
            )
        };
        if kr != 0 {
            // If `mach_msg` did not consume the send-once right (e.g. send
            // timed out or invalid dest), `mach_msg_destroy` releases it safely.
            unsafe { mach_msg_destroy(header_ptr) };
            return Err(format!("Échec d’envoi de la réponse Mach: {kr:#x}"));
        }
        Ok(())
    }
}

impl Drop for IncomingRequest {
    fn drop(&mut self) {
        if self.reply_port != 0 {
            unsafe {
                mach_port_deallocate(mach_task_self(), self.reply_port);
            }
            self.reply_port = 0;
        }
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;

    const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
    const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;
    const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
    const MACH_MSG_TYPE_MAKE_SEND_ONCE: u32 = 21;

    unsafe extern "C" {
        fn mach_port_allocate(task: Port, right: u32, name: *mut Port) -> i32;
        fn mach_port_insert_right(task: Port, name: Port, poly: Port, poly_poly: u32) -> i32;
        fn mach_port_mod_refs(task: Port, name: Port, right: u32, delta: i32) -> i32;
        fn mach_port_names(
            task: Port,
            names: *mut *mut Port,
            names_cnt: *mut u32,
            types: *mut *mut u32,
            types_cnt: *mut u32,
        ) -> i32;
        fn vm_deallocate(task: Port, address: usize, size: usize) -> i32;
    }

    pub struct TestMachServer {
        pub server: MachServer,
    }

    impl TestMachServer {
        pub fn new() -> Self {
            let mut port: Port = 0;
            unsafe {
                assert_eq!(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut port), 0);
                assert_eq!(mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND), 0);
            }
            let server = MachServer { port };
            server.set_queue_limit(QUEUE_LIMIT);
            Self { server }
        }

        pub fn port(&self) -> Port {
            self.server.port
        }

        pub fn send_request(&self, payload: &[u8]) -> Port {
            let mut reply_port: Port = 0;
            unsafe {
                assert_eq!(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut reply_port), 0);
            }
            let size = (HEADER_SIZE + 4 + payload.len() + 3) & !3;
            let mut msg = vec![0u8; size];
            let header = Header {
                bits: MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
                size: size as u32,
                remote: self.server.port,
                local: reply_port,
                voucher: 0,
                id: REQUEST_ID,
            };
            unsafe { std::ptr::write_unaligned(msg.as_mut_ptr().cast::<Header>(), header) };
            msg[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            msg[HEADER_SIZE + 4..HEADER_SIZE + 4 + payload.len()].copy_from_slice(payload);
            let kr = unsafe {
                mach_msg(
                    msg.as_mut_ptr().cast::<Header>(),
                    MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                    size as u32,
                    0,
                    0,
                    2000,
                    0,
                )
            };
            assert_eq!(kr, 0, "send_request mach_msg failed: {kr:#x}");
            reply_port
        }

        pub fn receive_reply(reply_port: Port, timeout_ms: u32) -> Option<(Vec<u8>, [u32; 8])> {
            let cap = HEADER_SIZE + 4 + MAX_REPLY_BYTES + 4 + TRAILER_SIZE + 64;
            let mut buf = vec![0u8; cap];
            let kr = unsafe {
                mach_msg(
                    buf.as_mut_ptr().cast::<Header>(),
                    MACH_RCV_MSG | MACH_RCV_TIMEOUT | AUDIT_TRAILER,
                    0,
                    cap as u32,
                    reply_port,
                    timeout_ms,
                    0,
                )
            };
            unsafe {
                mach_port_mod_refs(mach_task_self(), reply_port, MACH_PORT_RIGHT_RECEIVE, -1);
            }
            if kr != 0 {
                return None;
            }
            let header = unsafe { *buf.as_ptr().cast::<Header>() };
            let total = header.size as usize;
            if header.bits & MACH_MSGH_BITS_COMPLEX != 0
                || header.id != REPLY_ID
                || total < HEADER_SIZE + 4
            {
                unsafe { mach_msg_destroy(buf.as_mut_ptr().cast::<Header>()) };
                return None;
            }
            let trailer_at = (total + 3) & !3;
            let trailer: AuditTrailer =
                unsafe { std::ptr::read_unaligned(buf.as_ptr().add(trailer_at).cast()) };
            let len = u32::from_le_bytes(buf[HEADER_SIZE..HEADER_SIZE + 4].try_into().unwrap()) as usize;
            if len > MAX_REPLY_BYTES || HEADER_SIZE + 4 + len > total {
                return None;
            }
            Some((buf[HEADER_SIZE + 4..HEADER_SIZE + 4 + len].to_vec(), trailer.audit))
        }
    }

    impl Drop for TestMachServer {
        fn drop(&mut self) {
            unsafe {
                mach_port_deallocate(mach_task_self(), self.server.port);
                mach_port_mod_refs(mach_task_self(), self.server.port, MACH_PORT_RIGHT_RECEIVE, -1);
            }
        }
    }

    pub fn port_name_count() -> u32 {
        let mut names: *mut Port = std::ptr::null_mut();
        let mut names_cnt: u32 = 0;
        let mut types: *mut u32 = std::ptr::null_mut();
        let mut types_cnt: u32 = 0;
        unsafe {
            assert_eq!(
                mach_port_names(
                    mach_task_self(),
                    &mut names,
                    &mut names_cnt,
                    &mut types,
                    &mut types_cnt,
                ),
                0
            );
            if !names.is_null() {
                vm_deallocate(
                    mach_task_self(),
                    names as usize,
                    (names_cnt as usize) * std::mem::size_of::<Port>(),
                );
            }
            if !types.is_null() {
                vm_deallocate(
                    mach_task_self(),
                    types as usize,
                    (types_cnt as usize) * std::mem::size_of::<u32>(),
                );
            }
        }
        names_cnt
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;
    use std::ffi::CString;

    const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
    const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
    const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;
    const MACH_MSG_TYPE_MAKE_SEND_ONCE: u32 = 21;
    const MACH_MSG_PORT_DESCRIPTOR: u8 = 0;
    const TASK_BOOTSTRAP_PORT: i32 = 4;

    unsafe extern "C" {
        fn mach_port_allocate(task: Port, right: u32, name: *mut Port) -> i32;
        fn mach_port_mod_refs(task: Port, name: Port, right: u32, delta: i32) -> i32;
        fn posix_spawnattr_setspecialport_np(
            attr: *mut libc::posix_spawnattr_t,
            port: Port,
            which: i32,
        ) -> i32;
    }

    #[test]
    fn round_trip_returns_reply_only_to_sender_and_releases_all_rights() {
        let srv = TestMachServer::new();
        let before = port_name_count();
        for _ in 0..32 {
            let reply_port = srv.send_request(br#"{"op":"inspect"}"#);
            let PollOutcome::Request(req) = srv.server.poll_once() else {
                panic!("request received");
            };
            assert_eq!(req.payload(), br#"{"op":"inspect"}"#);
            assert_eq!(req.audit_token()[1], unsafe { libc::getuid() });
            assert_eq!(req.audit_token()[5], std::process::id());
            req.reply(br#"{"ok":true}"#).unwrap();
            let (body, reply_audit) = TestMachServer::receive_reply(reply_port, 2000).expect("reply");
            assert_eq!(body, br#"{"ok":true}"#);
            assert_eq!(reply_audit[5], std::process::id());
        }
        assert!(port_name_count() <= before + 16, "port leak detected");
    }

    #[test]
    fn dropping_unauthenticated_request_releases_reply_right_without_leaking() {
        let srv = TestMachServer::new();
        let before = port_name_count();
        for _ in 0..32 {
            let reply_port = srv.send_request(br#"{"op":"stop"}"#);
            {
                let PollOutcome::Request(req) = srv.server.poll_once() else {
                panic!("request received");
            };
                drop(req);
            }
            assert!(TestMachServer::receive_reply(reply_port, 50).is_none());
        }
        assert!(port_name_count() <= before + 16, "port leak detected");
    }

    #[test]
    fn non_send_once_reply_port_and_unknown_id_are_destroyed_without_port_leaks() {
        let srv = TestMachServer::new();
        let before = port_name_count();
        let payload = br#"{"op":"inspect"}"#;
        let size = (HEADER_SIZE + 4 + payload.len() + 3) & !3;

        for _ in 0..32 {
            // Case 1: attacker passes MAKE_SEND instead of MAKE_SEND_ONCE as local reply port.
            let mut fake_reply: Port = 0;
            unsafe {
                assert_eq!(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut fake_reply), 0);
            }
            let mut msg = vec![0u8; size];
            let header = Header {
                bits: MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND << 8),
                size: size as u32,
                remote: srv.port(),
                local: fake_reply,
                voucher: 0,
                id: REQUEST_ID,
            };
            unsafe { std::ptr::write_unaligned(msg.as_mut_ptr().cast::<Header>(), header) };
            msg[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            msg[HEADER_SIZE + 4..HEADER_SIZE + 4 + payload.len()].copy_from_slice(payload);
            assert_eq!(
                unsafe { mach_msg(msg.as_mut_ptr().cast(), MACH_SEND_MSG, size as u32, 0, 0, 0, 0) },
                0
            );
            assert!(matches!(srv.server.poll_once(), PollOutcome::Discarded), "send right must not be accepted as reply port");

            // Case 2: unknown msgh_id carrying a send-once right.
            let header2 = Header {
                bits: MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
                size: size as u32,
                remote: srv.port(),
                local: fake_reply,
                voucher: 0,
                id: 9999,
            };
            unsafe { std::ptr::write_unaligned(msg.as_mut_ptr().cast::<Header>(), header2) };
            assert_eq!(
                unsafe { mach_msg(msg.as_mut_ptr().cast(), MACH_SEND_MSG, size as u32, 0, 0, 0, 0) },
                0
            );
            assert!(matches!(srv.server.poll_once(), PollOutcome::Discarded), "unknown msgh_id must be rejected");

            unsafe {
                mach_port_mod_refs(mach_task_self(), fake_reply, MACH_PORT_RIGHT_RECEIVE, -1);
            }
        }
        assert!(port_name_count() <= before + 16, "port leak detected");
    }

    #[test]
    fn complex_message_with_port_descriptor_is_destroyed_without_leaking() {
        #[repr(C)]
        struct PortDescriptor {
            name: Port,
            pad1: u32,
            pad2: u16,
            disposition: u8,
            kind: u8,
        }
        #[repr(C)]
        struct ComplexMessage {
            header: Header,
            descriptor_count: u32,
            descriptor: PortDescriptor,
        }

        let srv = TestMachServer::new();
        let before = port_name_count();
        for _ in 0..32 {
            let mut extra: Port = 0;
            unsafe {
                assert_eq!(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut extra), 0);
            }
            let mut msg = ComplexMessage {
                header: Header {
                    bits: MACH_MSGH_BITS_COMPLEX
                        | MACH_MSG_TYPE_COPY_SEND
                        | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
                    size: std::mem::size_of::<ComplexMessage>() as u32,
                    remote: srv.port(),
                    local: extra,
                    voucher: 0,
                    id: REQUEST_ID,
                },
                descriptor_count: 1,
                descriptor: PortDescriptor {
                    name: extra,
                    pad1: 0,
                    pad2: 0,
                    disposition: MACH_MSG_TYPE_MAKE_SEND as u8,
                    kind: MACH_MSG_PORT_DESCRIPTOR,
                },
            };
            assert_eq!(
                unsafe {
                    mach_msg(
                        (&mut msg.header) as *mut Header,
                        MACH_SEND_MSG,
                        std::mem::size_of::<ComplexMessage>() as u32,
                        0,
                        0,
                        0,
                        0,
                    )
                },
                0
            );
            assert!(matches!(srv.server.poll_once(), PollOutcome::Discarded), "complex messages must be rejected and destroyed");
            unsafe {
                mach_port_mod_refs(mach_task_self(), extra, MACH_PORT_RIGHT_RECEIVE, -1);
            }
        }
        assert!(port_name_count() <= before + 16, "port leak detected");
    }

    #[test]
    fn oversized_message_is_discarded_by_kernel_and_queue_recovers() {
        let srv = TestMachServer::new();
        let before = port_name_count();
        let big_payload = vec![b'a'; MAX_REQUEST_BYTES + 4096];
        let size = (HEADER_SIZE + 4 + big_payload.len() + 3) & !3;
        for _ in 0..8 {
            let mut reply: Port = 0;
            unsafe {
                assert_eq!(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut reply), 0);
            }
            let mut msg = vec![0u8; size];
            let header = Header {
                bits: MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
                size: size as u32,
                remote: srv.port(),
                local: reply,
                voucher: 0,
                id: REQUEST_ID,
            };
            unsafe { std::ptr::write_unaligned(msg.as_mut_ptr().cast::<Header>(), header) };
            msg[HEADER_SIZE..HEADER_SIZE + 4]
                .copy_from_slice(&(big_payload.len() as u32).to_le_bytes());
            msg[HEADER_SIZE + 4..HEADER_SIZE + 4 + big_payload.len()].copy_from_slice(&big_payload);
            assert_eq!(
                unsafe { mach_msg(msg.as_mut_ptr().cast(), MACH_SEND_MSG, size as u32, 0, 0, 0, 0) },
                0
            );
            assert!(matches!(srv.server.poll_once(), PollOutcome::Discarded), "oversized message must be discarded");
            unsafe {
                mach_port_mod_refs(mach_task_self(), reply, MACH_PORT_RIGHT_RECEIVE, -1);
            }
        }

        // Queue still works normally for the next valid request.
        let reply2 = srv.send_request(br#"{"op":"inspect"}"#);
        let PollOutcome::Request(req) = srv.server.poll_once() else {
            panic!("valid request after oversized one");
        };
        req.reply(br#"{"ok":true}"#).unwrap();
        let (body, _) = TestMachServer::receive_reply(reply2, 2000).expect("reply");
        assert_eq!(body, br#"{"ok":true}"#);
        assert!(port_name_count() <= before + 16, "port leak detected");
    }

    #[test]
    fn write_then_exec_cannot_impersonate_post_exec_signed_binary() {
        // Replays the exact P1 attack: a helper sends a Mach request and
        // immediately execs /bin/sleep. Unlike UNIX LOCAL_PEERTOKEN, the audit
        // token stamped by the kernel at send time can never validate as
        // com.apple.sleep.
        if let Ok(mode) = std::env::var("KORBEN_DNS_MACH_EXEC_HELPER") {
            let mut reply: Port = 0;
            unsafe {
                assert_eq!(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mut reply), 0);
            }
            let payload = br#"{"op":"stop"}"#;
            let size = (HEADER_SIZE + 4 + payload.len() + 3) & !3;
            let mut msg = vec![0u8; size];
            let header = Header {
                bits: MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8),
                size: size as u32,
                remote: unsafe { bootstrap_port },
                local: reply,
                voucher: 0,
                id: REQUEST_ID,
            };
            unsafe { std::ptr::write_unaligned(msg.as_mut_ptr().cast::<Header>(), header) };
            msg[HEADER_SIZE..HEADER_SIZE + 4]
                .copy_from_slice(&(payload.len() as u32).to_le_bytes());
            msg[HEADER_SIZE + 4..HEADER_SIZE + 4 + payload.len()].copy_from_slice(payload);
            assert_eq!(
                unsafe { mach_msg(msg.as_mut_ptr().cast(), MACH_SEND_MSG, size as u32, 0, 0, 0, 0) },
                0
            );
            if mode == "exec-live" {
                std::thread::sleep(std::time::Duration::from_millis(120));
            }
            if mode == "exec-live" || mode == "exec-dead" {
                let path = CString::new("/bin/sleep").unwrap();
                let arg = CString::new("2").unwrap();
                let argv = [path.as_ptr(), arg.as_ptr(), std::ptr::null()];
                unsafe { libc::execv(path.as_ptr(), argv.as_ptr()) };
                std::process::exit(99);
            }
            std::thread::sleep(std::time::Duration::from_millis(400));
            std::process::exit(0);
        }

        let exe = std::env::current_exe().unwrap();
        let owner = unsafe { libc::getuid() };
        let srv = TestMachServer::new();
        let sleep_req = r#"identifier "com.apple.sleep" and anchor apple"#;

        for mode in ["stay", "exec-live", "exec-dead"] {
            let mut attr: libc::posix_spawnattr_t = std::ptr::null_mut();
            let mut pid: libc::pid_t = 0;
            let program = CString::new(exe.to_str().unwrap()).unwrap();
            let flag = CString::new("--exact").unwrap();
            let test_name = CString::new(
                "mach_control::tests::write_then_exec_cannot_impersonate_post_exec_signed_binary",
            )
            .unwrap();
            let nocapture = CString::new("--nocapture").unwrap();
            let argv = [
                program.as_ptr() as *mut libc::c_char,
                test_name.as_ptr() as *mut libc::c_char,
                flag.as_ptr() as *mut libc::c_char,
                nocapture.as_ptr() as *mut libc::c_char,
                std::ptr::null_mut(),
            ];
            let env_entry = CString::new(format!("KORBEN_DNS_MACH_EXEC_HELPER={mode}")).unwrap();
            let envp = [env_entry.as_ptr() as *mut libc::c_char, std::ptr::null_mut()];
            unsafe {
                assert_eq!(libc::posix_spawnattr_init(&mut attr), 0);
                assert_eq!(
                    posix_spawnattr_setspecialport_np(&mut attr, srv.port(), TASK_BOOTSTRAP_PORT),
                    0
                );
                assert_eq!(
                    libc::posix_spawn(
                        &mut pid,
                        program.as_ptr(),
                        std::ptr::null(),
                        &attr,
                        argv.as_ptr(),
                        envp.as_ptr(),
                    ),
                    0
                );
                libc::posix_spawnattr_destroy(&mut attr);
            }

            if mode == "exec-dead" {
                // Wait for exec("/bin/sleep") to destroy the child's reply port:
                // poll_once must discard the dead-port request before dispatch.
                std::thread::sleep(std::time::Duration::from_millis(250));
                let mut discarded = 0usize;
                loop {
                    match srv.server.poll_once() {
                        PollOutcome::Empty => break,
                        PollOutcome::Discarded => discarded += 1,
                        PollOutcome::Request(req) => {
                            assert_eq!(
                                crate::ipc::verify_audit_token(req.audit_token(), owner, sleep_req),
                                None,
                                "exec-dead must never impersonate /bin/sleep"
                            );
                        }
                    }
                }
                assert!(discarded >= 1, "expected dead-port exec message to be discarded");
            } else {
                let started = std::time::Instant::now();
                let req = loop {
                    if let PollOutcome::Request(found) = srv.server.poll_once() {
                        break found;
                    }
                    assert!(
                        started.elapsed() < std::time::Duration::from_secs(5),
                        "no request from child in mode={mode}"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                };
                if mode == "exec-live" {
                    // Wait until child has replaced its image with /bin/sleep.
                    std::thread::sleep(std::time::Duration::from_millis(300));
                }
                // Must NEVER satisfy the post-exec Apple /bin/sleep requirement.
                assert_eq!(
                    crate::ipc::verify_audit_token(req.audit_token(), owner, sleep_req),
                    None,
                    "mode={mode} must never impersonate /bin/sleep"
                );
                if mode == "stay" {
                    assert_eq!(
                        crate::ipc::verify_audit_token(req.audit_token(), owner, "always"),
                        Some(pid as u32)
                    );
                }
                drop(req);
            }
            if mode != "stay" {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        }
    }
}
