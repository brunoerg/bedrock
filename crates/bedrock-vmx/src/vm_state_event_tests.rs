// SPDX-License-Identifier: GPL-2.0

//! Producer-side tests for the unified event stream: `event_append` framing,
//! category filtering, and the flush-watermark / headroom / `event_clear`
//! path. The userspace reader (`bedrock_vm::events`) is tested separately;
//! these tests parse the raw bytes by hand to confirm the producer emits
//! spec-compliant TLV records.

extern crate std;

use std::vec;
use std::vec::Vec;

use crate::events::{
    align_up, EventCategories, EventKind, InjectPayload, InjectSource, IoChannelPayload,
    IoChannelPhase, RandomPayload, RandomSource, EVENT_BUFFER_FLUSH_THRESHOLD, EVENT_BUFFER_SIZE,
    EVENT_HEADER_SIZE,
};
use crate::exit_record::ExitRecord;
use crate::exits::ExitReason;
use crate::tests::MockVmContext;
use crate::traits::{VirtualMachineControlStructure, VmContext};
use crate::vm_state::{IO_CHANNEL_BUF_SIZE, SERIAL_CONSOLE_PAGE_SIZE, SERIAL_LINE_ACC_SIZE};
use crate::VmcsFieldNatural;

/// A backing buffer kept alive for the duration of a test, attached to the VM.
struct EventBuf {
    buf: Vec<u8>,
}

impl EventBuf {
    fn new() -> Self {
        Self {
            buf: vec![0u8; EVENT_BUFFER_SIZE],
        }
    }

    fn attach(&mut self, ctx: &mut MockVmContext) {
        let ptr = self.buf.as_mut_ptr();
        ctx.state_mut().set_event_buffer(ptr);
    }

    fn bytes(&self, len: usize) -> &[u8] {
        &self.buf[..len]
    }
}

/// `repr(C)` POD -> bytes (test-only).
fn pod_bytes<T: Copy>(v: &T) -> &[u8] {
    // SAFETY: `T` is a `repr(C)` POD with no padding in these tests.
    unsafe { core::slice::from_raw_parts((v as *const T).cast::<u8>(), core::mem::size_of::<T>()) }
}

/// Decode a `u64`/`u32`/`u16` from a little-endian slice at `off`.
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

/// A parsed header (mirrors `EventHeader`).
struct Hdr {
    seq: u64,
    tsc: u64,
    real_tsc: u64,
    kind: u16,
    flags: u16,
    len: u32,
}

fn parse_header(b: &[u8], off: usize) -> Hdr {
    Hdr {
        seq: rd_u64(b, off),
        tsc: rd_u64(b, off + 8),
        real_tsc: rd_u64(b, off + 16),
        kind: rd_u16(b, off + 24),
        flags: rd_u16(b, off + 26),
        len: rd_u32(b, off + 28),
    }
}

#[test]
fn append_writes_framed_record() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut()
        .set_event_categories(EventCategories::SERIAL);
    ctx.set_emulated_tsc(0xABCD);

    assert!(ctx.state_mut().event_append(EventKind::Serial, b"hi\n"));

    let len = ctx.state().event_buffer_len();
    // 32-byte header + 3-byte payload padded to 8 = 40.
    assert_eq!(len, EVENT_HEADER_SIZE + align_up(3, 8));

    let bytes = eb.bytes(len);
    let h = parse_header(bytes, 0);
    assert_eq!(h.seq, 0);
    assert_eq!(h.tsc, 0xABCD);
    assert_eq!(h.kind, EventKind::Serial.as_u16());
    assert_eq!(h.flags, 1); // EVENT_FLAG_DETERMINISTIC
    assert_eq!(h.len, 3);
    assert_eq!(&bytes[EVENT_HEADER_SIZE..EVENT_HEADER_SIZE + 3], b"hi\n");
    // Padding bytes are zeroed.
    assert_eq!(
        &bytes[EVENT_HEADER_SIZE + 3..EVENT_HEADER_SIZE + 8],
        &[0u8; 5]
    );

    // Second append: seq advances, real_tsc/tsc captured fresh.
    ctx.set_emulated_tsc(0x1111);
    assert!(ctx.state_mut().event_append(EventKind::Serial, b"x"));
    let len2 = ctx.state().event_buffer_len();
    let bytes2 = eb.bytes(len2);
    let h2 = parse_header(bytes2, 40);
    assert_eq!(h2.seq, 1);
    assert_eq!(h2.tsc, 0x1111);
    assert_eq!(h2.len, 1);
}

#[test]
fn disabled_category_is_dropped() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    // Only SERIAL enabled.
    ctx.state_mut()
        .set_event_categories(EventCategories::SERIAL);

    // INJECT is filtered: returns true (success) but writes nothing.
    let inject = InjectPayload {
        vector: 0x20,
        source: InjectSource::Timer as u8,
        _pad: [0; 6],
        target_tsc: 42,
    };
    assert!(ctx
        .state_mut()
        .event_append(EventKind::Inject, pod_bytes(&inject)));
    assert_eq!(ctx.state().event_buffer_len(), 0);

    // SERIAL is kept.
    assert!(ctx.state_mut().event_append(EventKind::Serial, b"a"));
    assert!(ctx.state().event_buffer_len() > 0);
}

#[test]
fn no_buffer_attached_drops_silently() {
    let mut ctx = MockVmContext::new();
    ctx.state_mut()
        .set_event_categories(EventCategories::SERIAL);
    // No buffer attached -> append returns true (drop), no panic.
    assert!(ctx.state_mut().event_append(EventKind::Serial, b"hi"));
    assert_eq!(ctx.state().event_buffer_len(), 0);
}

#[test]
fn typed_payloads_roundtrip() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut().set_event_categories(
        EventCategories::INJECT
            .union(EventCategories::RANDOMNESS)
            .union(EventCategories::IO_CHANNEL),
    );

    let inject = InjectPayload {
        vector: 0xEC,
        source: InjectSource::Timer as u8,
        _pad: [0; 6],
        target_tsc: 700,
    };
    assert!(ctx
        .state_mut()
        .event_append(EventKind::Inject, pod_bytes(&inject)));

    let rand = RandomPayload {
        value: 0x0123_4567_89AB_CDEF,
        source: RandomSource::Rdrand as u8,
        width: 4,
        ..RandomPayload::default()
    };
    assert!(ctx
        .state_mut()
        .event_append(EventKind::Randomness, pod_bytes(&rand)));

    let io = IoChannelPayload {
        phase: IoChannelPhase::Request as u8,
        _pad: [0; 7],
        target_tsc: 900,
    };
    assert!(ctx
        .state_mut()
        .event_append(EventKind::IoChannel, pod_bytes(&io)));

    let total = ctx.state().event_buffer_len();
    let bytes = eb.bytes(total);

    // Record 0: Inject (16-byte payload) at offset 0.
    let h0 = parse_header(bytes, 0);
    assert_eq!(h0.kind, EventKind::Inject.as_u16());
    assert_eq!(h0.len, 16);
    assert_eq!(bytes[EVENT_HEADER_SIZE], 0xEC); // vector
    assert_eq!(rd_u64(bytes, EVENT_HEADER_SIZE + 8), 700); // target_tsc

    // Record 1: Randomness at offset 48 (32 + 16).
    let off1 = 48;
    let h1 = parse_header(bytes, off1);
    assert_eq!(h1.kind, EventKind::Randomness.as_u16());
    assert_eq!(h1.len, 16);
    assert_eq!(
        rd_u64(bytes, off1 + EVENT_HEADER_SIZE),
        0x0123_4567_89AB_CDEF
    );

    // Record 2: IoChannel (16-byte payload) at offset 96.
    let off2 = 96;
    let h2 = parse_header(bytes, off2);
    assert_eq!(h2.kind, EventKind::IoChannel.as_u16());
    assert_eq!(h2.len, 16);
    assert_eq!(
        bytes[off2 + EVENT_HEADER_SIZE],
        IoChannelPhase::Request as u8
    );
    assert_eq!(rd_u64(bytes, off2 + EVENT_HEADER_SIZE + 8), 900); // target_tsc
}

#[test]
fn flush_watermark_triggers_full_and_event_clear_resets() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut()
        .set_event_categories(EventCategories::SERIAL);

    // Fill the buffer with ~4 KB records until the flush watermark is reached.
    let payload = vec![0xABu8; 4000];
    let one_record = EVENT_HEADER_SIZE + align_up(4000, 8);
    let mut appended = 0u64;
    while !ctx.state().event_buffer_full() {
        assert!(ctx.state_mut().event_append(EventKind::Serial, &payload));
        appended += 1;
        assert!(
            appended < 1000,
            "buffer should hit watermark well before 1000 records"
        );
    }

    // The record that crossed the watermark is already in the buffer (not
    // staged elsewhere), with headroom still available before EVENT_BUFFER_SIZE.
    let len_before_clear = ctx.state().event_buffer_len();
    assert!(len_before_clear >= EVENT_BUFFER_FLUSH_THRESHOLD);
    assert!(len_before_clear < EVENT_BUFFER_SIZE);
    assert_eq!(len_before_clear, appended as usize * one_record);
    assert_eq!(ctx.state().event_seq, appended);

    // Userspace drains, then event_clear resets the cursor while keeping seq
    // monotonic across drains.
    ctx.state_mut().event_clear();
    assert_eq!(ctx.state().event_buffer_len(), 0);
    assert!(!ctx.state().event_buffer_full());
    assert_eq!(ctx.state().event_seq, appended);

    // Next record starts at offset 0 with the next sequence number.
    assert!(ctx.state_mut().event_append(EventKind::Serial, &payload));
    let bytes = eb.bytes(one_record);
    let h = parse_header(bytes, 0);
    assert_eq!(h.seq, appended);
    assert_eq!(h.len, 4000);
    assert_eq!(ctx.state().event_seq, appended + 1);
}

#[test]
fn serial_line_accumulator_emits_one_event_per_line() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut()
        .set_event_categories(EventCategories::SERIAL);
    ctx.set_emulated_tsc(0x5000);

    // Feed "ab\n" byte-by-byte: no event until the newline, then one event.
    assert!(ctx.state_mut().event_serial_byte(b'a'));
    assert_eq!(ctx.state().event_buffer_len(), 0);
    // Advance TSC mid-line; the emitted event must keep the line-START tsc.
    ctx.set_emulated_tsc(0x6000);
    assert!(ctx.state_mut().event_serial_byte(b'b'));
    assert_eq!(ctx.state().event_buffer_len(), 0);
    ctx.set_emulated_tsc(0x7000);
    assert!(ctx.state_mut().event_serial_byte(b'\n'));

    let len = ctx.state().event_buffer_len();
    assert_eq!(len, EVENT_HEADER_SIZE + align_up(3, 8));
    let bytes = eb.bytes(len);
    let h = parse_header(bytes, 0);
    assert_eq!(h.kind, EventKind::Serial.as_u16());
    assert_eq!(h.len, 3);
    assert_eq!(h.tsc, 0x5000); // line-start TSC, not the newline's 0x7000
    assert_eq!(&bytes[EVENT_HEADER_SIZE..EVENT_HEADER_SIZE + 3], b"ab\n");
    assert_eq!(h.real_tsc, 0); // rdtsc() is 0 in cargo builds
}

#[test]
fn serial_line_accumulator_disabled_is_noop() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    // SERIAL category disabled: accumulator does nothing.
    ctx.state_mut()
        .set_event_categories(EventCategories::empty());
    for &b in b"hello\n" {
        assert!(ctx.state_mut().event_serial_byte(b));
    }
    assert_eq!(ctx.state().event_buffer_len(), 0);
    assert_eq!(ctx.state().serial_line_len, 0);
}

#[test]
fn serial_line_flush_tail_on_shutdown() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut()
        .set_event_categories(EventCategories::SERIAL);

    // Partial line with no trailing newline.
    assert!(ctx.state_mut().event_serial_byte(b'p'));
    assert!(ctx.state_mut().event_serial_byte(b'q'));
    assert_eq!(ctx.state().event_buffer_len(), 0);

    // Explicit tail flush (what the shutdown path calls).
    assert!(ctx.state_mut().event_flush_serial_line());
    let len = ctx.state().event_buffer_len();
    let bytes = eb.bytes(len);
    let h = parse_header(bytes, 0);
    assert_eq!(h.len, 2);
    assert_eq!(&bytes[EVENT_HEADER_SIZE..EVENT_HEADER_SIZE + 2], b"pq");

    // A second flush is a no-op (accumulator already empty).
    assert!(ctx.state_mut().event_flush_serial_line());
    assert_eq!(ctx.state().event_buffer_len(), len);
}

/// The guest's live RSP is the VMCS `GuestRsp` field; `gprs.rsp` is only
/// written by `set_registers` and goes stale as soon as the guest runs. The
/// exit record must report the live value, or determinism comparisons are
/// blind to stack-pointer divergence.
#[test]
fn exit_record_reports_live_vmcs_guest_rsp() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut().set_event_categories(EventCategories::EXIT);
    ctx.state_mut().enable_exit_capture();

    let stale_rsp = 0x1111_2222;
    let live_rsp = 0xffff_c900_0001_3f58;
    ctx.state_mut().gprs.rsp = stale_rsp;
    ctx.state()
        .vmcs
        .write_natural(VmcsFieldNatural::GuestRsp, live_rsp)
        .unwrap();

    ctx.state_mut().capture_exit(ExitReason::Cpuid, 0, true);

    let len = ctx.state().event_buffer_len();
    assert_eq!(
        len,
        EVENT_HEADER_SIZE + align_up(core::mem::size_of::<ExitRecord>(), 8)
    );
    let bytes = eb.bytes(len);
    let h = parse_header(bytes, 0);
    assert_eq!(h.kind, EventKind::Exit.as_u16());
    let rsp_off = EVENT_HEADER_SIZE + core::mem::offset_of!(ExitRecord, rsp);
    assert_eq!(rd_u64(bytes, rsp_off), live_rsp);
}

/// Crossing the flush watermark during a multi-event exit cycle must keep
/// every event in order without dropping or truncating anything — even for the
/// worst-case iteration: `Inject` + full 4 KB `IoChannel` Request (4,112 B
/// payload) + early-boot `Serial` flush (256 B) + paravirtual `Serial` console
/// write (4,096 B) + finalized `Exit` record (512 B).
#[test]
fn headroom_preserves_worst_case_exit_cycle_in_order() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut().set_event_categories(
        EventCategories::INJECT
            .union(EventCategories::IO_CHANNEL)
            .union(EventCategories::SERIAL)
            .union(EventCategories::EXIT),
    );
    ctx.state_mut().enable_exit_capture();

    // Start just below the flush watermark so the very first record crosses it.
    let start_off = EVENT_BUFFER_FLUSH_THRESHOLD - 8;
    ctx.state_mut().event_len = start_off;
    assert!(!ctx.state().event_buffer_full());

    // 1. Inject (48 B) -> crosses watermark.
    let inject = InjectPayload {
        vector: 0xEC,
        source: InjectSource::Timer as u8,
        _pad: [0; 6],
        target_tsc: 1000,
    };
    assert!(ctx
        .state_mut()
        .event_append(EventKind::Inject, pod_bytes(&inject)));
    assert!(ctx.state().event_buffer_full());

    // 2. Full-size IoChannel Request (16 B header + 4,096 B data = 4,112 B).
    let io_req: Vec<u8> = (0..IO_CHANNEL_BUF_SIZE)
        .map(|i| (i.wrapping_mul(31) ^ 0x5A) as u8)
        .collect();
    ctx.state_mut().io_channel.request_buf[..IO_CHANNEL_BUF_SIZE].copy_from_slice(&io_req);
    ctx.state_mut().io_channel.request_len = IO_CHANNEL_BUF_SIZE;
    let io_payload = IoChannelPayload {
        phase: IoChannelPhase::Request as u8,
        _pad: [0; 7],
        target_tsc: 2000,
    };
    assert!(ctx.state_mut().event_emit_io_channel(&io_payload));

    // 3. Full early-boot serial line flush (256 B).
    let early_line = [b'S'; SERIAL_LINE_ACC_SIZE];
    ctx.state_mut().serial_line_buf[..SERIAL_LINE_ACC_SIZE].copy_from_slice(&early_line);
    ctx.state_mut().serial_line_len = SERIAL_LINE_ACC_SIZE;
    assert!(ctx.state_mut().event_flush_serial_line());

    // 4. Full paravirtual console write (4,096 B).
    let console_data = [b'C'; SERIAL_CONSOLE_PAGE_SIZE];
    ctx.state_mut().serial_console.pending_buf[..SERIAL_CONSOLE_PAGE_SIZE]
        .copy_from_slice(&console_data);
    assert!(ctx.state_mut().event_emit_console(SERIAL_CONSOLE_PAGE_SIZE));

    // 5. Exit record + deferred memory hash finalization.
    ctx.state_mut().capture_exit(ExitReason::Vmcall, 0, true);
    ctx.state_mut()
        .finalize_exit_memory_hash(0x0123_4567_89AB_CDEF, 42);

    let end_off = ctx.state().event_buffer_len();
    assert!(end_off <= EVENT_BUFFER_SIZE);
    assert_eq!(ctx.state().event_seq, 5);

    // Parse all 5 records sequentially and verify order, seq, and intact data.
    let bytes = eb.bytes(end_off);
    let mut off = start_off;

    // Record 0: Inject
    let h0 = parse_header(bytes, off);
    assert_eq!(h0.seq, 0);
    assert_eq!(h0.kind, EventKind::Inject.as_u16());
    assert_eq!(h0.len as usize, core::mem::size_of::<InjectPayload>());
    off += EVENT_HEADER_SIZE + align_up(h0.len as usize, 8);

    // Record 1: IoChannel Request (full 4,112 B, no truncation of tail bytes)
    let h1 = parse_header(bytes, off);
    assert_eq!(h1.seq, 1);
    assert_eq!(h1.kind, EventKind::IoChannel.as_u16());
    let io_hdr_len = core::mem::size_of::<IoChannelPayload>();
    assert_eq!(h1.len as usize, io_hdr_len + IO_CHANNEL_BUF_SIZE);
    assert_eq!(
        &bytes[off + EVENT_HEADER_SIZE + io_hdr_len
            ..off + EVENT_HEADER_SIZE + io_hdr_len + IO_CHANNEL_BUF_SIZE],
        io_req.as_slice()
    );
    off += EVENT_HEADER_SIZE + align_up(h1.len as usize, 8);

    // Record 2: Early-boot Serial flush
    let h2 = parse_header(bytes, off);
    assert_eq!(h2.seq, 2);
    assert_eq!(h2.kind, EventKind::Serial.as_u16());
    assert_eq!(h2.len as usize, SERIAL_LINE_ACC_SIZE);
    assert_eq!(
        &bytes[off + EVENT_HEADER_SIZE..off + EVENT_HEADER_SIZE + SERIAL_LINE_ACC_SIZE],
        &early_line[..]
    );
    off += EVENT_HEADER_SIZE + align_up(h2.len as usize, 8);

    // Record 3: Paravirtual Serial console write
    let h3 = parse_header(bytes, off);
    assert_eq!(h3.seq, 3);
    assert_eq!(h3.kind, EventKind::Serial.as_u16());
    assert_eq!(h3.len as usize, SERIAL_CONSOLE_PAGE_SIZE);
    assert_eq!(
        &bytes[off + EVENT_HEADER_SIZE..off + EVENT_HEADER_SIZE + SERIAL_CONSOLE_PAGE_SIZE],
        &console_data[..]
    );
    off += EVENT_HEADER_SIZE + align_up(h3.len as usize, 8);

    // Record 4: Exit with finalized memory_hash and cow_page_count
    let h4 = parse_header(bytes, off);
    assert_eq!(h4.seq, 4);
    assert_eq!(h4.kind, EventKind::Exit.as_u16());
    assert_eq!(h4.len as usize, core::mem::size_of::<ExitRecord>());
    let mh_off = off + EVENT_HEADER_SIZE + core::mem::offset_of!(ExitRecord, memory_hash);
    let cc_off = off + EVENT_HEADER_SIZE + core::mem::offset_of!(ExitRecord, cow_page_count);
    assert_eq!(rd_u64(bytes, mh_off), 0x0123_4567_89AB_CDEF);
    assert_eq!(rd_u32(bytes, cc_off), 42);
    off += EVENT_HEADER_SIZE + align_up(h4.len as usize, 8);

    assert_eq!(off, end_off);
}

/// A large record A that crosses the flush watermark followed by a smaller
/// record B and an Exit record must all land in the buffer in strict emission
/// order `[A, B, Exit]` (never B before A), with `finalize_exit_memory_hash`
/// patching only the Exit record.
#[test]
fn records_stay_in_order_across_flush_watermark() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut().set_event_categories(
        EventCategories::SERIAL
            .union(EventCategories::RANDOMNESS)
            .union(EventCategories::EXIT),
    );
    ctx.state_mut().enable_exit_capture();

    let start_off = EVENT_BUFFER_FLUSH_THRESHOLD - 128;
    ctx.state_mut().event_len = start_off;

    // Record A: 1,000-byte Serial record crosses the flush watermark.
    let payload_a = [b'A'; 1000];
    ctx.set_emulated_tsc(100);
    assert!(ctx.state_mut().event_append(EventKind::Serial, &payload_a));
    assert!(ctx.state().event_buffer_full());

    // Record B: small 16-byte Randomness record arrives before drain.
    let rand_b = RandomPayload {
        value: 0xCAFE_BABE_1234_5678,
        source: RandomSource::Rdrand as u8,
        width: 8,
        ..RandomPayload::default()
    };
    ctx.set_emulated_tsc(200);
    assert!(ctx
        .state_mut()
        .event_append(EventKind::Randomness, pod_bytes(&rand_b)));

    // Record C: Exit record finalized with memory_hash.
    ctx.set_emulated_tsc(300);
    ctx.state_mut().capture_exit(ExitReason::Rdrand, 0, true);
    ctx.state_mut()
        .finalize_exit_memory_hash(0xDEAD_BEEF_DEAD_BEEF, 7);

    let end_off = ctx.state().event_buffer_len();
    let bytes = eb.bytes(end_off);
    let mut off = start_off;

    let ha = parse_header(bytes, off);
    assert_eq!(ha.seq, 0);
    assert_eq!(ha.tsc, 100);
    assert_eq!(ha.kind, EventKind::Serial.as_u16());
    assert_eq!(
        &bytes[off + EVENT_HEADER_SIZE..off + EVENT_HEADER_SIZE + payload_a.len()],
        &payload_a[..]
    );
    off += EVENT_HEADER_SIZE + align_up(ha.len as usize, 8);

    let hb = parse_header(bytes, off);
    assert_eq!(hb.seq, 1);
    assert_eq!(hb.tsc, 200);
    assert_eq!(hb.kind, EventKind::Randomness.as_u16());
    assert_eq!(
        rd_u64(bytes, off + EVENT_HEADER_SIZE),
        0xCAFE_BABE_1234_5678
    );
    off += EVENT_HEADER_SIZE + align_up(hb.len as usize, 8);

    let hc = parse_header(bytes, off);
    assert_eq!(hc.seq, 2);
    assert_eq!(hc.tsc, 300);
    assert_eq!(hc.kind, EventKind::Exit.as_u16());
    let mh_off = off + EVENT_HEADER_SIZE + core::mem::offset_of!(ExitRecord, memory_hash);
    let cc_off = off + EVENT_HEADER_SIZE + core::mem::offset_of!(ExitRecord, cow_page_count);
    assert_eq!(rd_u64(bytes, mh_off), 0xDEAD_BEEF_DEAD_BEEF);
    assert_eq!(rd_u32(bytes, cc_off), 7);
    off += EVENT_HEADER_SIZE + align_up(hc.len as usize, 8);

    assert_eq!(off, end_off);
}

/// Defensive fallback: if a caller ever exceeds the hard `EVENT_BUFFER_SIZE`
/// ceiling without draining, the write is refused without corrupting existing
/// bytes, `finalize_exit_memory_hash` is a no-op, and `event_seq` advances so
/// consumers see a sequence gap rather than a silent drop.
#[test]
fn hard_overflow_drops_safely_and_advances_seq() {
    let mut ctx = MockVmContext::new();
    let mut eb = EventBuf::new();
    eb.attach(&mut ctx);
    ctx.state_mut()
        .set_event_categories(EventCategories::SERIAL.union(EventCategories::EXIT));
    ctx.state_mut().enable_exit_capture();

    // Write one valid Serial record right near the hard end of the buffer.
    let prior_payload = [b'X'; 400];
    let prior_rec_len = EVENT_HEADER_SIZE + align_up(prior_payload.len(), 8);
    let prior_off = EVENT_BUFFER_SIZE - prior_rec_len - 16;
    ctx.state_mut().event_len = prior_off;
    assert!(ctx
        .state_mut()
        .event_append(EventKind::Serial, &prior_payload));
    assert_eq!(ctx.state().event_len, EVENT_BUFFER_SIZE - 16);
    assert_eq!(ctx.state().event_seq, 1);

    // Neither a Serial nor an Exit record fits in the remaining 16 bytes.
    assert!(!ctx.state_mut().event_append(EventKind::Serial, b"overflow"));
    assert_eq!(ctx.state().event_len, EVENT_BUFFER_SIZE - 16);
    assert_eq!(ctx.state().event_seq, 2);

    ctx.state_mut().capture_exit(ExitReason::Cpuid, 0, true);
    assert_eq!(ctx.state().pending_exit_loc, None);
    assert_eq!(ctx.state().event_len, EVENT_BUFFER_SIZE - 16);
    assert_eq!(ctx.state().event_seq, 3);

    // Finalizing after a dropped Exit must not touch the buffer.
    ctx.state_mut()
        .finalize_exit_memory_hash(0xDEAD_BEEF_DEAD_BEEF, 0x7777_7777);

    // The earlier Serial record is completely untouched.
    let bytes = eb.bytes(ctx.state().event_buffer_len());
    let h = parse_header(bytes, prior_off);
    assert_eq!(h.seq, 0);
    assert_eq!(h.kind, EventKind::Serial.as_u16());
    assert_eq!(
        &bytes[prior_off + EVENT_HEADER_SIZE..prior_off + EVENT_HEADER_SIZE + prior_payload.len()],
        &prior_payload[..]
    );
}
