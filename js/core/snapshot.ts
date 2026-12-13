// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Machine snapshots: what Kernel.snapshot() returns and KernelConfig.restore
// takes, and a compact byte encoding of it.
//
// The kernel parks every task at a point where all of its state is in
// memory (arch/wasm/kernel/park.c), so a snapshot is the memory plus a few
// host values. Disks are not copied: the snapshot records each disk's
// identity and write generation (BlockDevice.snapshotState, core/block.ts),
// and a restore refuses disks that changed since. Forkable snapshots carry
// writable CowDisk overlays and check the base images. The other devices keep
// their host side's state (DeviceSnapshots): what the kernel told the host
// once (an attachment, an open mask, a stream state), which a restored
// kernel does not tell again. Connections do not survive: the kernel
// resets its vsock connections after a restore (kwvsock), and the network
// stack answers TCP segments of flows it does not know with RST. Detachable
// terminal and pipe sessions (tty.ts) do: the guest keeps them through that reset,
// and the snapshot lists them (`ttys`) for attach().

import { CowDisk, decodeOverlay, encodedOverlayBytes, encodeOverlayParts, isReadOnlyDisk, ZERO_BLOCK, type BlockDevice, type DiskSnapshotState } from "./block.ts";
import type { CameraSnapshot } from "./camera.ts";
import { MAX_CPUS } from "./cpu.ts";
import type { DisplaySnapshot } from "./display.ts";
import type { InputSnapshot } from "./input.ts";
import type { ShmSnapshot } from "./shm.ts";
import type { SerialSnapshot } from "./serial.ts";
import type { BluetoothSnapshot } from "./bluetooth.ts";
import type { UsbSnapshot } from "./usb.ts";
import type { SoundSnapshot } from "./sound.ts";
import type { TtySessionSnapshot } from "./tty.ts";
import type { VirtioTransportSnapshot } from "./virtio.ts";
import type { VsockSnapshot } from "./vsock.ts";
import { hasSimd } from "./simd.ts";
import { isZeroBytes } from "./zero-scan.ts";

/**
 * The host side of each device the machine had. A key is present when the
 * device was configured; its value is null if the kernel had not started
 * its driver yet (it then starts it after the restore, as at boot).
 */
export interface DeviceSnapshots {
	display?: DisplaySnapshot | null;
	input?: InputSnapshot | null;
	sound?: SoundSnapshot | null;
	/** The sound card's capture stream (the soundIn option). */
	soundIn?: SoundSnapshot | null;
	/** kwcam: the stream that was running (the camera option). */
	camera?: CameraSnapshot | null;
	vsock?: VsockSnapshot | null;
	shm?: ShmSnapshot | null;
	/** The MAC the guest's kwnet got. */
	network?: { mac: number[] } | null;
	/**
	 * virtio-gpu (kwvirtio): the transport's state. A snapshot is refused
	 * while the device holds resources or commands (virtio-gpu.ts), so the
	 * model itself has nothing to keep.
	 */
	gpu?: { transport: VirtioTransportSnapshot[] } | null;
	/**
	 * kwserial: the port count and the ports the guest had open, which a
	 * restore hangs up. No port state. Not checked against the restoring
	 * machine (not one of DeviceKind): without the serial option its opens
	 * get ENODEV, and a machine saved without it never registered a port.
	 */
	serial?: SerialSnapshot | null;
	/**
	 * kwbt: the last controller id handed out. No controller state: the
	 * restored kernel drops its hci0, and whatever the restoring machine
	 * attaches comes as a new id. Not checked (not one of DeviceKind):
	 * restored without the option, the guest has no adapter.
	 */
	bluetooth?: BluetoothSnapshot | null;
	/**
	 * kwusb: the port count and the slots that had a device, which a
	 * restored guest sees disconnected. No device state; not checked against
	 * the restoring machine (not one of DeviceKind).
	 */
	usb?: UsbSnapshot | null;
}

/** The devices of DeviceSnapshots that a restore must find configured, or not, as saved. */
export type DeviceKind = "display" | "sound" | "soundIn" | "camera" | "vsock" | "shm" | "network" | "gpu";
const DEVICE_KINDS: readonly DeviceKind[] = ["display", "sound", "soundIn", "camera", "vsock", "shm", "network", "gpu"];

/** A saved machine (Kernel.snapshot()). */
export interface KernelSnapshot {
	version: 1;
	/** The kernel build it came from (Kernel.fingerprint); restore refuses another. */
	fingerprint: string;
	/**
	 * CPUs the machine had (absent: 1, as in snapshots from before SMP
	 * ones). A restore needs the same number: each task is held on its CPU.
	 */
	cpus?: number;
	memory64: boolean;
	/**
	 * All of the kernel's memory; the pages it reported free are zero. One of
	 * 2 GiB or more is on a SharedArrayBuffer where there is one.
	 */
	memory: Uint8Array;
	/** Bytes of free pages left out of `memory` (0 if the kernel reported none). */
	freeBytes?: number;
	/** The guest's monotonic clock at the snapshot, in ms; a restore continues from it. */
	monotonicMs: number;
	/** rows << 16 | cols, 0 = unknown. */
	consoleSize: number;
	/** Console input the guest had not read yet. */
	input: Uint8Array;
	/** The disks, in order (/dev/wda, wdb, ...); a fork needs the same base images. */
	disks: DiskSnapshotState[];
	/** The other devices (empty in snapshots from before devices were saved). */
	devices: DeviceSnapshots;
	/**
	 * The detachable terminal and pipe sessions the host had
	 * open at the snapshot point; attach() each in the restored machine
	 * within its detachTimeout. Absent when there were none (and in
	 * snapshots from before them).
	 */
	ttys?: TtySessionSnapshot[];
}

/**
 * Options of snapshot() (Kernel, KernelInstance, WorkerKernel).
 *
 * `commit` saves a machine without the risk of `stop: true`, whose stop
 * comes before the caller has stored the snapshot (a failed store then loses
 * the machine). The kernel waits at its consistent point (every task parked,
 * on SMP every other CPU held) while the host makes the disks durable and
 * then runs `commit(snapshot, signal)`, which stores the snapshot. Resolved:
 * the kernel stops there (exit kind "stopped", as with `stop`), and
 * snapshot() resolves. Rejected, or still pending after `commitTimeoutMs` of
 * awake time (awakeTimeout(): a frozen page does not count), or a disk that
 * did not become durable: the kernel goes on as after a snapshot without
 * `stop`, and snapshot() rejects with a SnapshotCommitError. `signal` aborts
 * when the snapshot is given up (the timeout, or the kernel ended); a commit
 * that stored something should then remove it, since the machine runs on
 * past it. Implies `stop`. In worker mode `commit` and `hold` run on the
 * owner's thread with the memory transferred there.
 *
 * `hold` (with `commit`) decides after a successful commit instead of the
 * stop: the kernel stays at its consistent point, the snapshot stored,
 * until the value `hold(snapshot, signal)` returns settles. "continue": the
 * kernel goes on as after a snapshot without `stop` (the stored snapshot is
 * then stale when the guest writes again, unless `forkDisks` saved its
 * overlays); "stop" (or anything else, a rejection too):
 * it stops there, as without `hold`. No timeout applies: the caller bounds
 * the hold. snapshot() resolves with the snapshot once it ends, also when
 * the kernel ended meanwhile (stop(), a worker that died: `signal` aborts
 * then; the snapshot was stored and the kernel never ran past it).
 *
 * Time: nothing runs in the guest while it waits, and when it goes on (a
 * failed commit, or a hold's "continue") its clocks have advanced by the
 * wait, as for a virtual machine paused by its hypervisor: its monotonic
 * clock (the host's) jumps by it, timers that expired meanwhile fire, and
 * its wall clock stays the host's. Should the host's monotonic clock have
 * fallen behind its wall clock over the wait (it may stop while a device
 * sleeps), the guest's monotonic clock is advanced by the difference, so
 * its wall clock stays right. A restore instead continues the monotonic
 * clock from the saved value and steps the wall clock (kernel/parking.md).
 */
export interface SnapshotOptions {
	/** Stop the kernel right after the copy (no task runs after it). */
	stop?: boolean;
	/** Store the snapshot before the kernel is given up (above). */
	commit?: (snapshot: KernelSnapshot, signal: AbortSignal) => unknown;
	/** How long `commit` may take, in ms of awake time (default SNAPSHOT_COMMIT_TIMEOUT_MS). */
	commitTimeoutMs?: number;
	/** After a successful commit: keep the kernel at its consistent point until this decides (above). */
	hold?: (snapshot: KernelSnapshot, signal: AbortSignal) => SnapshotHoldDecision | PromiseLike<SnapshotHoldDecision>;
	/**
	 * Have the guest write back its dirty file data and drop its clean file
	 * cache (page cache, unused dentries and inodes) on the way to the
	 * snapshot, so that the cache is not saved: the pages are free then and
	 * left out. The guest reads the files again when it next needs them.
	 * Default: true with `stop` or `commit` (a snapshot the machine stops
	 * at), false for one it runs on from. A kernel that cannot ignores it.
	 */
	dropCaches?: boolean;
	/** Capture writable in-memory CowDisk overlays so the snapshot can be restored more than once. */
	forkDisks?: boolean;
}

/** How a snapshot({ commit, hold }) hold ends: the kernel goes on, or stops at the snapshot. */
export type SnapshotHoldDecision = "stop" | "continue";

/**
 * The host's wall clock ran ahead of its monotonic clock by this much over
 * a hold (ms) before the guest's monotonic clock is advanced to match (a
 * device that slept; smaller differences are clock noise and NTP slewing).
 */
export const HOLD_CLOCK_LAG_MS = 1000;

/** snapshot({ commit })'s default commitTimeoutMs. */
export const SNAPSHOT_COMMIT_TIMEOUT_MS = 30000;

/**
 * snapshot({ commit }) gave the snapshot up after the copy (the commit
 * rejected or timed out, or a disk did not become durable): the kernel runs
 * on, unless it ended meanwhile for another reason.
 */
export class SnapshotCommitError extends Error {
	/** The commit took longer than commitTimeoutMs. */
	readonly timedOut: boolean;
	constructor(message: string, opts: { timedOut?: boolean; cause?: unknown } = {}) {
		super(message, opts.cause === undefined ? undefined : { cause: opts.cause });
		this.name = "SnapshotCommitError";
		this.timedOut = !!opts.timedOut;
	}
}

/**
 * Call `fn` once `ms` of awake time has passed: counted in steps of `step`
 * ms, each adding at most two steps however late its timer fired, so a page
 * or worker frozen in the background (iOS, a discarded tab) does not use the
 * time up while it sleeps, and the timers that fire late and all at once
 * when it wakes do not beat the I/O it was waiting for. Returns a cancel
 * function.
 */
export function awakeTimeout(fn: () => void, ms: number, step = 1000): () => void {
	let left = ms, last = performance.now(), timer: ReturnType<typeof setTimeout> | undefined;
	const tick = () => {
		const now = performance.now();
		left -= Math.min(now - last, 2 * step);
		last = now;
		if (left <= 0) fn();
		else timer = setTimeout(tick, Math.min(step, left));
	};
	timer = setTimeout(tick, Math.min(step, ms));
	return () => clearTimeout(timer);
}

/**
 * Why a machine with the devices `present` (and the network MAC `mac`, if
 * set) cannot resume `saved`, or null if it can: the restored kernel has
 * exactly the drivers it had, so each device must be configured, or not,
 * as it was.
 */
export function snapshotDeviceMismatch(saved: DeviceSnapshots, present: Record<DeviceKind, boolean>, mac?: Uint8Array): string | null {
	for (const kind of DEVICE_KINDS) {
		const had = kind in saved && saved[kind] !== undefined;
		if (had && !present[kind]) return `the snapshot has a ${kind} device, which this machine is not given`;
		if (!had && present[kind]) return `the snapshot has no ${kind} device, but this machine is given one`;
	}
	const m = saved.network?.mac;
	if (m && mac && (m.length !== mac.length || m.some((b, i) => b !== mac[i])))
		return "the network device has another MAC than in the snapshot";
	return null;
}

/**
 * Why a machine with `cpus` CPUs cannot resume `saved`, or null if it can:
 * a task stays on the CPU it ran on (kernel/smp.md), so a restore needs
 * every CPU the snapshot had, and no more (an SMP kernel never starts CPUs
 * after its boot). Both counts are taken at most MAX_CPUS, as the kernel
 * runs on.
 */
export function snapshotCpuMismatch(saved: KernelSnapshot, cpus: number): string | null {
	const had = Math.min(saved.cpus ?? 1, MAX_CPUS);
	cpus = Math.min(cpus, MAX_CPUS);
	if (had === cpus) return null;
	return `the snapshot has ${had} CPU${had === 1 ? "" : "s"}, this machine has ${cpus}`;
}

const diskName = (i: number) => `wd${String.fromCharCode(97 + i)}`;

/**
 * Why `disks` cannot resume `saved` (a snapshot's disks), or null if they
 * can: the same number of disks, each with the same identity, write
 * generation and stamp. A captured overlay instead needs a CowDisk over the
 * same base image. Mismatched disk contents could corrupt the guest filesystem.
 */
export function snapshotDiskMismatch(saved: DiskSnapshotState[], disks: BlockDevice[]): string | null {
	const fork = saved.some((s) => s.overlay !== undefined);
	for (let i = 0; i < Math.max(saved.length, disks.length); i++) {
		const s = saved[i], d = disks[i];
		if (!d) return `disk ${diskName(i)} (${s!.name}) is missing: the snapshot has ${saved.length} disk(s), ${disks.length} given`;
		if (!s) return `disk ${diskName(i)} was not in the snapshot: it has ${saved.length} disk(s), ${disks.length} given`;
		if (typeof d.snapshotState !== "function") return `disk ${diskName(i)} cannot be checked against the snapshot (no snapshotState)`;
		const writable = !isReadOnlyDisk(d);
		if (s.overlay !== undefined && (!(d instanceof CowDisk) || !writable))
			return `disk ${diskName(i)} (${s.name}) needs a writable in-memory CowDisk to restore its overlay`;
		if (fork && s.overlay === undefined && writable)
			return `disk ${diskName(i)} (${s.name}) must be read-only to restore this snapshot`;
		let now: DiskSnapshotState;
		try {
			now = s.overlay !== undefined && d instanceof CowDisk ? d.forkSnapshotState() : d.snapshotState();
		} catch (e) {
			return `disk ${diskName(i)}: ${(e as Error).message}`;
		}
		if (now.identity !== s.identity)
			return `disk ${diskName(i)} (${now.name}) is not the disk of the snapshot (${s.name})`;
		if (now.gen !== s.gen)
			return `disk ${diskName(i)} (${now.name}) was written after the snapshot (generation ${now.gen}, the snapshot has ${s.gen})`;
		if ((now.stamp ?? "") !== (s.stamp ?? "")) return stampMismatch(`disk ${diskName(i)} (${now.name})`, s, now);
	}
	return null;
}

/**
 * Why a disk with the snapshot's identity and generation has another
 * stamp. A distro image's stamp is its SHA-256 when the caller gave one
 * (DistroDisk), else the underlying disk's, which differs between a file
 * and a URL of the same image: the message says which case it is.
 */
function stampMismatch(disk: string, s: DiskSnapshotState, now: DiskSnapshotState): string {
	const was = /^sha256=(.*)$/.exec(s.stamp ?? "")?.[1], is = /^sha256=(.*)$/.exec(now.stamp ?? "")?.[1];
	if (was && is) return `${disk} was given the SHA-256 ${is}, the snapshot's image has ${was}`;
	if (was) return `${disk}: the snapshot knows this image by its SHA-256 (${was}): give that as the distro's sha256`;
	if (is) return `${disk} was given a SHA-256, but the snapshot knows this image by its source (${s.stamp ?? "-"}): restore without sha256`;
	const changed = `${disk} was changed by another program after the snapshot (${s.stamp ?? "-"}, now ${now.stamp ?? "-"})`;
	return s.identity.startsWith("distro ") ? `${changed}, or it is the same image from another file or URL (a snapshot taken with the image's sha256 restores from any copy)` : changed;
}

const PAGE = 4096;
const CHUNK = 65536;

/**
 * For a snapshot memory this module filled (copySnapshotMemory,
 * decodeSnapshot, a copy for a worker): one byte per 64 KiB chunk, 0 where
 * the chunk is known to be zero. Encoding and restoring then look at the
 * used chunks only instead of scanning the machine's whole size (about
 * 250 ms per scan of 2 GiB, Node 24, 2026-11-22). Snapshot memories are
 * not written after they are made.
 */
const usedChunks = new WeakMap<Uint8Array, Uint8Array>();

function usedOf(mem: Uint8Array): Uint8Array | undefined {
	const used = usedChunks.get(mem);
	return used && used.length === Math.ceil(mem.byteLength / CHUNK) ? used : undefined;
}

/** @internal The snapshot module's zero-chunk index for memory it made, copied so callers cannot mutate it. */
export function snapshotMemoryUsedChunks(memory: Uint8Array): Uint8Array | undefined {
	return usedOf(memory)?.slice();
}

/** @internal Mark memory assembled by a snapshot decoder/backend with its nonzero 64 KiB chunks. */
export function markSnapshotMemoryUsedChunks(memory: Uint8Array, used: Uint8Array): void {
	if (used.length !== Math.ceil(memory.byteLength / CHUNK)) throw new Error("snapshot used-chunk index has the wrong length");
	usedChunks.set(memory, used.slice());
}

/** Snapshot memories this large or larger are shared (newSnapshotMemory). */
export const SHARED_SNAPSHOT_BYTES = 2 ** 31;

/**
 * A zeroed buffer for a snapshot memory of `bytes`. One of
 * SHARED_SNAPSHOT_BYTES or more is on a SharedArrayBuffer where there is
 * one (Node, a cross-origin isolated page): Chrome neither allocates a plain
 * ArrayBuffer of 2 GiB nor posts one ("The ArrayBuffer/ArrayBufferView size
 * exceeds the supported range"), but allocates a growable
 * SharedArrayBuffer of up to 4 GiB (a fixed-size one of 2 GiB fails too) and
 * posts it, shared rather than copied (Chrome 151, 2026-11-22). A shared
 * memory crosses threads as it is: snapshot memories are not written after
 * they are made.
 */
export function newSnapshotMemory(bytes: number): Uint8Array {
	if (bytes >= SHARED_SNAPSHOT_BYTES && typeof SharedArrayBuffer === "function")
		return new Uint8Array(new SharedArrayBuffer(bytes, { maxByteLength: bytes }), 0, bytes);
	return new Uint8Array(bytes);
}

/** What to transfer when posting snapshot memory `m`: its buffer, or nothing for a shared one. */
export function snapshotTransfer(m: Uint8Array): ArrayBuffer[] {
	return m.buffer instanceof ArrayBuffer ? [m.buffer] : [];
}

/** A snapshot to post to another thread: with its used chunks, which receivedSnapshot() takes back. */
export function sentSnapshot(s: KernelSnapshot): KernelSnapshot {
	const used = usedOf(s.memory);
	return used ? { ...s, usedChunks: used } as KernelSnapshot : s;
}

/**
 * Copy the kernel's memory for a snapshot, leaving out the pages the kernel
 * reported free (`free`: one bit per 4 KiB page, least significant bit
 * first, for the first `bits` pages): they stay zero in the copy, which
 * is what a restore gives them. Without `free` it is a plain copy.
 * Returns the copy and the bytes left out.
 */
export function copySnapshotMemory(mem: Uint8Array, free: Uint8Array | null, bits: number): { memory: Uint8Array; freeBytes: number } {
	const out = newSnapshotMemory(mem.byteLength); // zero, and untouched pages cost nothing
	if (!free || !bits) {
		out.set(mem);
		return { memory: out, freeBytes: 0 };
	}
	const used = new Uint8Array(Math.ceil(mem.byteLength / CHUNK));
	const pages = Math.min(bits, Math.floor(mem.byteLength / PAGE), free.length * 8);
	let runStart = -1, skipped = 0;
	const flush = (end: number) => {
		if (runStart >= 0) {
			out.set(mem.subarray(runStart * PAGE, end * PAGE), runStart * PAGE);
			used.fill(1, Math.floor((runStart * PAGE) / CHUNK), Math.ceil((end * PAGE) / CHUNK));
		}
		runStart = -1;
	};
	for (let p = 0; p < pages;) {
		const b = free[p >> 3]!;
		if ((p & 7) === 0 && p + 8 <= pages && (b === 0 || b === 0xff)) {
			if (b === 0) { if (runStart < 0) runStart = p; } else { flush(p); skipped += 8; }
			p += 8;
			continue;
		}
		if (b & (1 << (p & 7))) { flush(p); skipped++; } else if (runStart < 0) runStart = p;
		p++;
	}
	flush(pages);
	if (pages * PAGE < mem.byteLength) {
		out.set(mem.subarray(pages * PAGE), pages * PAGE);
		used.fill(1, Math.floor((pages * PAGE) / CHUNK));
	}
	usedChunks.set(out, used);
	return { memory: out, freeBytes: skipped * PAGE };
}

const MAGIC = "KWSNAP1\n";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function isZeroChunk(mem: Uint8Array, off: number): boolean {
	const words = new Int32Array(mem.buffer, mem.byteOffset + off, CHUNK / 4);
	for (let i = 0; i < words.length; i += 8)
		if (words[i]! | words[i + 1]! | words[i + 2]! | words[i + 3]! | words[i + 4]! | words[i + 5]! | words[i + 6]! | words[i + 7]!) return false;
	return true;
}

function isZeroUnindexedChunk(mem: Uint8Array, off: number): boolean {
	return isZeroBytes(mem, off, CHUNK);
}

/**
 * A snapshot as it arrived from another thread. Node 24's structured clone
 * gives a view of exactly 4 GiB a length of 0 (its buffer arrives whole,
 * 2026-11-22): take the buffer's length then.
 */
export function receivedSnapshot(s: KernelSnapshot): KernelSnapshot {
	const { usedChunks: used, ...rest } = s as KernelSnapshot & { usedChunks?: Uint8Array };
	const m = s.memory;
	const memory = m.byteLength === 0 && m.buffer.byteLength > 0 ? new Uint8Array(m.buffer) : m;
	if (used instanceof Uint8Array) usedChunks.set(memory, used);
	return memory === m && used === undefined ? s : { ...rest, memory };
}

/**
 * Copy a snapshot's memory over a fresh instance's (the same size), leaving
 * alone every 64 KiB chunk that is zero on both sides: an untouched page of
 * either buffer stays uncommitted, so a restore costs the host the
 * snapshot's used memory, not the machine's size. A chunk that is zero in
 * the snapshot and not in `dst` (a data segment instantiation applied) is
 * cleared; `dstUsedEnd` is the end of what `dst` may hold (the kernel
 * image's `_end`; 0 for a new buffer), everything above it being zero.
 * `dst` gets the snapshot's used chunks, as a snapshot memory of its own.
 */
export function restoreSnapshotMemory(dst: Uint8Array, src: Uint8Array, dstUsedEnd = dst.byteLength): void {
	if (dst.byteLength !== src.byteLength || src.byteLength % CHUNK || src.byteOffset % 4 || dst.byteOffset % 4) {
		dst.set(src);
		return;
	}
	const known = usedOf(src);
	// With a chunk map, scan just the marked pages and keep the cheap JS exit.
	const isZero = !known && hasSimd() ? isZeroUnindexedChunk : isZeroChunk;
	const used = new Uint8Array(src.byteLength / CHUNK);
	let runStart = -1;
	const flush = (end: number) => {
		if (runStart >= 0) dst.set(src.subarray(runStart, end), runStart);
		runStart = -1;
	};
	for (let off = 0, c = 0; off < src.byteLength; off += CHUNK, c++) {
		if ((!known || known[c]) && !isZero(src, off)) {
			if (runStart < 0) runStart = off;
			used[c] = 1;
			continue;
		}
		flush(off);
		if (off < dstUsedEnd && !isZeroChunk(dst, off)) dst.fill(0, off, off + CHUNK);
	}
	flush(src.byteLength);
	usedChunks.set(dst, used);
}

/**
 * The memory chunks a snapshot encoding stores: the non-zero 64 KiB chunks,
 * using the snapshot's used-chunk map when copySnapshotMemory() made one.
 */
function snapshotMemoryChunks(mem: Uint8Array): number[] {
	if (mem.byteLength % CHUNK || mem.byteOffset % 4) throw new Error("snapshot memory must be whole 64 KiB pages");
	const chunks: number[] = [];
	const known = usedOf(mem);
	const isZero = !known && hasSimd() ? isZeroUnindexedChunk : isZeroChunk;
	for (let off = 0, c = 0; off < mem.byteLength; off += CHUNK, c++) if ((!known || known[c]) && !isZero(mem, off)) chunks.push(c);
	return chunks;
}

function snapshotEncoding(s: KernelSnapshot): { header: Uint8Array; chunks: number[]; overlays: Array<ReadonlyMap<number, Uint8Array> | undefined> } {
	const chunks = snapshotMemoryChunks(s.memory);
	// The overlays are serialized here, not when the snapshot was taken.
	const overlays = s.disks.map(({ overlay }) => overlay);
	let overlayBytes = 0;
	const disks = s.disks.map(({ overlay: _, ...state }, i) => {
		const overlay = overlays[i];
		if (!overlay) return state;
		const bytes = encodedOverlayBytes(overlay);
		overlayBytes += bytes;
		return { ...state, overlayBytes: bytes };
	});
	const header = encoder.encode(JSON.stringify({
		version: overlayBytes ? 2 : s.version, fingerprint: s.fingerprint, cpus: s.cpus ?? 1, memory64: s.memory64, memoryBytes: s.memory.byteLength,
		freeBytes: s.freeBytes ?? 0, monotonicMs: s.monotonicMs, consoleSize: s.consoleSize, inputBytes: s.input.length, chunks: chunks.length,
		disks, devices: s.devices, ...(s.ttys?.length ? { ttys: s.ttys } : {}),
	}));
	return { header, chunks, overlays };
}

/**
 * Encode a snapshot as ordered byte parts: MAGIC, a u32 header length, the
 * JSON header (everything but the memory, input and overlays), the input,
 * each non-zero 64 KiB chunk of the memory as a u32 chunk index and its
 * bytes, then any CowDisk overlays. Little-endian. Version 2 files append the
 * overlays (encodeOverlay) in disk order, with their lengths in the header.
 * Concatenating the parts is exactly encodeSnapshot()'s bytes. Memory and
 * overlay data parts are zero-copy subarrays of the snapshot; snapshot
 * memories and overlay blocks are not written after they are made. Console
 * input is copied because callers may reuse that buffer.
 */
export function* encodeSnapshotParts(s: KernelSnapshot): Generator<Uint8Array, void, undefined> {
	const mem = s.memory;
	const { header, chunks, overlays } = snapshotEncoding(s);
	const head = new Uint8Array(MAGIC.length + 4 + header.length);
	const dv = new DataView(head.buffer);
	head.set(encoder.encode(MAGIC), 0);
	dv.setUint32(MAGIC.length, header.length, true);
	head.set(header, MAGIC.length + 4);
	yield head;
	if (s.input.length) yield s.input.slice();
	for (const c of chunks) {
		const index = new Uint8Array(4);
		new DataView(index.buffer).setUint32(0, c, true);
		yield index;
		yield mem.subarray(c * CHUNK, (c + 1) * CHUNK);
	}
	for (const overlay of overlays) if (overlay) yield* encodeOverlayParts(overlay);
}

/**
 * Encode a snapshot into one contiguous array (encodeSnapshotParts()
 * concatenated). Prefer encodeSnapshotParts() when writing to a file, OPFS,
 * IndexedDB or a socket: the contiguous form needs a second output allocation
 * as large as the encoded snapshot.
 */
export function encodeSnapshot(s: KernelSnapshot): Uint8Array {
	const parts = [...encodeSnapshotParts(s)];
	let bytes = 0;
	for (const part of parts) bytes += part.length;
	const out = new Uint8Array(bytes);
	let p = 0;
	for (const part of parts) {
		out.set(part, p);
		p += part.length;
	}
	return out;
}

export const SNAPSHOT_DIGEST_ALGORITHM = "sha256-structural-v1" as const;

const SNAPSHOT_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const DIGEST_PREFIX = encoder.encode("unkernel.snapshot.sha256-structural.v1\0");

export class SnapshotIntegrityError extends Error {
	readonly code = "SNAPSHOT_INTEGRITY";
	readonly expected: string;
	readonly actual: string;
	constructor(expected: string, actual: string) {
		super(`unkernel snapshot digest mismatch: expected ${expected}, got ${actual}`);
		this.name = "SnapshotIntegrityError";
		this.expected = expected;
		this.actual = actual;
	}
}

export interface SnapshotDecodeOptions {
	/** Trusted SHA-256 structural digest required before the decoded snapshot is returned. */
	digest?: string;
}

export function validSnapshotDigest(digest: string): boolean {
	return SNAPSHOT_DIGEST_RE.test(digest);
}

function assertSnapshotDigest(digest: string): string {
	if (!validSnapshotDigest(digest)) throw new Error(`invalid unkernel snapshot digest ${JSON.stringify(digest)}`);
	return digest;
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
	if (!globalThis.crypto?.subtle) throw new Error("SHA-256 snapshot digests need WebCrypto crypto.subtle");
	return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", data as Uint8Array<ArrayBuffer>));
}

const OVERLAY_PARTS_DIGEST_PREFIX = encoder.encode("unkernel.snapshot.overlay-parts.v1\0");

/**
 * Hash one overlay's deterministic logical encoding parts without making a
 * contiguous overlay copy: part count, then each part length and part hash.
 * The logical parts are fixed by encodeOverlayParts() (4-byte count, 8-byte
 * record header, optional 4096-byte block), independent of transport chunking.
 */
async function overlayPartsHash(parts: Uint8Array[]): Promise<Uint8Array> {
	const hashes = await Promise.all(parts.map((part) => sha256Bytes(part)));
	const root = new Uint8Array(OVERLAY_PARTS_DIGEST_PREFIX.length + 4 + parts.length * (4 + 32));
	root.set(OVERLAY_PARTS_DIGEST_PREFIX, 0);
	const dv = new DataView(root.buffer);
	let at = OVERLAY_PARTS_DIGEST_PREFIX.length;
	dv.setUint32(at, parts.length, true);
	at += 4;
	for (let i = 0; i < parts.length; i++) {
		dv.setUint32(at, parts[i]!.byteLength, true);
		at += 4;
		root.set(hashes[i]!, at);
		at += 32;
	}
	return sha256Bytes(root);
}

/** Split a contiguous encoded overlay into the same logical parts encodeOverlayParts() yields, validating structure without copying block data. */
function encodedOverlayDigestParts(bytes: Uint8Array): Uint8Array[] {
	if (bytes.byteLength < 4) throw new Error("invalid snapshot disk overlay");
	const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	const count = view.getUint32(0, true);
	if (count > Math.floor((bytes.byteLength - 4) / 8)) throw new Error("invalid snapshot disk overlay");
	const parts = [bytes.subarray(0, 4)];
	let off = 4, previous = -1;
	for (let i = 0; i < count; i++) {
		if (off + 8 > bytes.byteLength) throw new Error("truncated snapshot disk overlay");
		const head = bytes.subarray(off, off + 8);
		parts.push(head);
		const record = view.getBigUint64(off, true);
		const blockIndex = Number(record >> 1n);
		const zero = (record & 1n) === 1n;
		const end = off + 8 + (zero ? 0 : 4096);
		if (!Number.isSafeInteger(blockIndex) || blockIndex <= previous || end > bytes.byteLength) throw new Error("invalid block in snapshot disk overlay");
		if (!zero) parts.push(bytes.subarray(off + 8, end));
		previous = blockIndex;
		off = end;
	}
	if (off !== bytes.byteLength) throw new Error("invalid snapshot disk overlay length");
	return parts;
}

function hex(bytes: Uint8Array): string {
	let out = "";
	for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
	return out;
}

type StructuralDigestPart = { index: number; data?: Uint8Array; hash?: Promise<Uint8Array> };

/**
 * Digest the exact structural content of one encoding without needing an
 * incremental host hash primitive: SHA-256 over a domain-separated root made
 * from the header hash, input hash, chunk count, each chunk index plus
 * chunk-content hash, and any ordered disk-overlay hashes. Chunk indexes are
 * bound, so reordering or renumbering chunks changes the digest even when
 * their bytes do not. Overlay entries use their ordinal in the encoding;
 * the header binds that ordinal to its disk.
 */
async function structuralDigest(header: Uint8Array, input: Uint8Array, chunks: StructuralDigestPart[], overlays: StructuralDigestPart[] = []): Promise<string> {
	const [headerHash, inputHash, chunkHashes, overlayHashes] = await Promise.all([
		sha256Bytes(header),
		sha256Bytes(input),
		Promise.all(chunks.map((chunk) => chunk.hash ?? sha256Bytes(chunk.data!))),
		Promise.all(overlays.map((overlay) => overlay.hash ?? sha256Bytes(overlay.data!))),
	]);
	const overlayBytes = overlays.length ? 4 + overlays.length * (4 + 32) : 0;
	const root = new Uint8Array(DIGEST_PREFIX.length + 32 + 32 + 4 + chunks.length * (4 + 32) + overlayBytes);
	root.set(DIGEST_PREFIX, 0);
	let at = DIGEST_PREFIX.length;
	root.set(headerHash, at);
	at += 32;
	root.set(inputHash, at);
	at += 32;
	const dv = new DataView(root.buffer);
	dv.setUint32(at, chunks.length, true);
	at += 4;
	for (let i = 0; i < chunks.length; i++) {
		dv.setUint32(at, chunks[i]!.index, true);
		at += 4;
		root.set(chunkHashes[i]!, at);
		at += 32;
	}
	if (overlays.length) {
		dv.setUint32(at, overlays.length, true);
		at += 4;
		for (let i = 0; i < overlays.length; i++) {
			dv.setUint32(at, overlays[i]!.index, true);
			at += 4;
			root.set(overlayHashes[i]!, at);
			at += 32;
		}
	}
	return `sha256:${hex(await sha256Bytes(root))}`;
}

/** Trusted-input digest of the exact byte stream encodeSnapshotParts(s) would produce. */
export async function snapshotDigest(s: KernelSnapshot): Promise<string> {
	const { header, chunks, overlays } = snapshotEncoding(s);
	const overlayParts: StructuralDigestPart[] = [];
	for (const overlay of overlays) {
		if (!overlay) continue;
		const logicalParts = [...encodeOverlayParts(overlay)];
		overlayParts.push({ index: overlayParts.length, hash: overlayPartsHash(logicalParts) });
	}
	return structuralDigest(header, s.input, chunks.map((index) => ({ index, data: s.memory.subarray(index * CHUNK, (index + 1) * CHUNK) })), overlayParts);
}

async function digestEncodedSnapshot(bytes: Uint8Array): Promise<string> {
	if (bytes.byteLength < MAGIC.length + 4) throw badSnapshot("truncated header");
	if (decoder.decode(bytes.subarray(0, MAGIC.length)) !== MAGIC) throw new Error("not an unkernel snapshot");
	const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	let p = MAGIC.length;
	const hlen = dv.getUint32(p, true);
	p += 4;
	if (!hlen || hlen > SNAPSHOT_HEADER_MAX) throw badSnapshot("header length is not valid");
	if (p + hlen > bytes.byteLength) throw badSnapshot("truncated JSON header");
	const header = bytes.subarray(p, p + hlen);
	const h = parseSnapshotHeader(header);
	p += hlen;
	if (p + h.inputBytes > bytes.byteLength) throw badSnapshot("truncated console input");
	const input = bytes.subarray(p, p + h.inputBytes);
	p += h.inputBytes;
	const chunks: Array<{ index: number; data: Uint8Array }> = [];
	for (let i = 0; i < h.chunks; i++) {
		if (p + 4 + CHUNK > bytes.byteLength) throw badSnapshot("truncated memory chunk");
		chunks.push({ index: dv.getUint32(p, true), data: bytes.subarray(p + 4, p + 4 + CHUNK) });
		p += 4 + CHUNK;
	}
	const overlays: StructuralDigestPart[] = [];
	if (h.version === 1) {
		if (p !== bytes.byteLength) throw badSnapshot("trailing bytes");
	} else {
		for (const disk of h.disks) {
			const n = disk.overlayBytes;
			if (n === undefined) continue;
			if (!Number.isSafeInteger(n) || n <= 0 || n > bytes.byteLength - p) throw new Error("snapshot: invalid disk overlay length");
			const overlayBytes = bytes.subarray(p, p + n);
			overlays.push({ index: overlays.length, hash: overlayPartsHash(encodedOverlayDigestParts(overlayBytes)) });
			p += n;
		}
		if (p !== bytes.length || !overlays.length) throw new Error("snapshot: invalid disk overlay data");
	}
	return structuralDigest(header, input, chunks, overlays);
}

/** Decode a contiguous encoding after verifying its trusted digest. Prefer streaming verification for large snapshots. */
export async function decodeSnapshotVerified(bytes: Uint8Array, opts: SnapshotDecodeOptions = {}): Promise<KernelSnapshot> {
	if (opts.digest !== undefined) {
		const expected = assertSnapshotDigest(opts.digest);
		const actual = await digestEncodedSnapshot(bytes);
		if (actual !== expected) throw new SnapshotIntegrityError(expected, actual);
	}
	return decodeSnapshot(bytes);
}

const SNAPSHOT_HEADER_MAX = 4 * 1024 * 1024;
const OVERLAY_BLOCK_BYTES = 4096;

type SnapshotDiskHeader = DiskSnapshotState & { overlayBytes?: number };

interface SnapshotHeader {
	version: number;
	fingerprint: string;
	cpus: number;
	memory64: boolean;
	memoryBytes: number;
	freeBytes: number;
	monotonicMs: number;
	consoleSize: number;
	inputBytes: number;
	chunks: number;
	disks: SnapshotDiskHeader[];
	devices: DeviceSnapshots;
	ttys?: TtySessionSnapshot[];
}

function badSnapshot(msg: string): Error {
	return new Error(`invalid unkernel snapshot: ${msg}`);
}

function safeInt(v: unknown): v is number {
	return typeof v === "number" && Number.isSafeInteger(v);
}

function parseSnapshotHeader(bytes: Uint8Array): SnapshotHeader {
	let h: unknown;
	try {
		h = JSON.parse(decoder.decode(bytes));
	} catch {
		throw badSnapshot("the header is not valid JSON");
	}
	if (!h || typeof h !== "object" || Array.isArray(h)) throw badSnapshot("the header is not an object");
	const o = h as Record<string, unknown>;
	if (o.version !== 1 && o.version !== 2) throw new Error(`unsupported snapshot version ${typeof o.version === "number" ? o.version : "unknown"}`);
	if (typeof o.fingerprint !== "string") throw badSnapshot("fingerprint is not a string");
	if (typeof o.memory64 !== "boolean") throw badSnapshot("memory64 is not a boolean");
	if (!safeInt(o.memoryBytes) || o.memoryBytes <= 0 || o.memoryBytes % CHUNK) throw badSnapshot("memoryBytes is not a positive whole number of 64 KiB chunks");
	if (!safeInt(o.inputBytes) || o.inputBytes < 0) throw badSnapshot("inputBytes is not a non-negative integer");
	const memoryChunks = o.memoryBytes / CHUNK;
	if (!safeInt(o.chunks) || o.chunks < 0 || o.chunks > memoryChunks) throw badSnapshot("chunks is not a valid memory chunk count");
	if (o.cpus !== undefined && (!safeInt(o.cpus) || o.cpus < 1)) throw badSnapshot("cpus is not a positive integer");
	if (o.freeBytes !== undefined && (!safeInt(o.freeBytes) || o.freeBytes < 0 || o.freeBytes > o.memoryBytes)) throw badSnapshot("freeBytes is not valid");
	if (typeof o.monotonicMs !== "number" || !Number.isFinite(o.monotonicMs) || o.monotonicMs < 0) throw badSnapshot("monotonicMs is not valid");
	if (!safeInt(o.consoleSize) || o.consoleSize < 0) throw badSnapshot("consoleSize is not valid");
	if (o.disks !== undefined && !Array.isArray(o.disks)) throw badSnapshot("disks is not an array");
	if (o.devices !== undefined && (!o.devices || typeof o.devices !== "object" || Array.isArray(o.devices))) throw badSnapshot("devices is not an object");
	if (o.ttys !== undefined && !Array.isArray(o.ttys)) throw badSnapshot("ttys is not an array");
	const ttys = Array.isArray(o.ttys) ? (o.ttys as TtySessionSnapshot[]).filter((t) => t && typeof t.id === "string") : [];
	return {
		version: o.version,
		fingerprint: o.fingerprint,
		cpus: safeInt(o.cpus) && o.cpus > 1 ? o.cpus : 1,
		memory64: o.memory64,
		memoryBytes: o.memoryBytes,
		freeBytes: safeInt(o.freeBytes) ? o.freeBytes : 0,
		monotonicMs: o.monotonicMs,
		consoleSize: o.consoleSize,
		inputBytes: o.inputBytes,
		chunks: o.chunks,
		disks: (o.disks ?? []) as SnapshotDiskHeader[],
		devices: (o.devices ?? {}) as DeviceSnapshots,
		...(ttys.length ? { ttys } : {}),
	};
}

function snapshotFromParts(h: SnapshotHeader, memory: Uint8Array, used: Uint8Array, input: Uint8Array, disks: DiskSnapshotState[]): KernelSnapshot {
	usedChunks.set(memory, used);
	return { version: 1, fingerprint: h.fingerprint, cpus: h.cpus, memory64: h.memory64, memory, freeBytes: h.freeBytes, monotonicMs: h.monotonicMs, consoleSize: h.consoleSize, input,
		disks, devices: h.devices, ...(h.ttys?.length ? { ttys: h.ttys } : {}) };
}

function readChunkIndex(dv: DataView, bytes: Uint8Array, p: number, totalChunks: number, previous: number): number {
	const c = dv.getUint32(p, true);
	if (c >= totalChunks) throw badSnapshot(`memory chunk index ${c} is outside the memory`);
	if (c <= previous) throw badSnapshot("memory chunks are not strictly ascending");
	if (p + 4 + CHUNK > bytes.byteLength) throw badSnapshot("truncated memory chunk");
	return c;
}

function decodeSnapshotOverlays(disks: SnapshotDiskHeader[], readOverlay: (bytes: number) => Uint8Array, finish: () => void): DiskSnapshotState[] {
	let overlays = 0;
	const out = disks.map(({ overlayBytes, ...state }) => {
		if (overlayBytes === undefined) return state;
		if (!Number.isSafeInteger(overlayBytes) || overlayBytes <= 0) throw new Error("snapshot: invalid disk overlay length");
		const overlay = decodeOverlay(readOverlay(overlayBytes));
		overlays++;
		return { ...state, overlay };
	});
	finish();
	if (!overlays) throw new Error("snapshot: invalid disk overlay data");
	return out;
}

/**
 * Decode a contiguous snapshot encoding, strictly rejecting malformed,
 * truncated or trailing bytes. A header without `cpus` (files from before
 * SMP snapshots) decodes as one CPU; without `devices`, as no devices.
 */
export function decodeSnapshot(bytes: Uint8Array): KernelSnapshot {
	if (bytes.byteLength < MAGIC.length + 4) throw badSnapshot("truncated header");
	if (decoder.decode(bytes.subarray(0, MAGIC.length)) !== MAGIC) throw new Error("not an unkernel snapshot");
	const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	let p = MAGIC.length;
	const hlen = dv.getUint32(p, true);
	p += 4;
	if (!hlen || hlen > SNAPSHOT_HEADER_MAX) throw badSnapshot("header length is not valid");
	if (p + hlen > bytes.byteLength) throw badSnapshot("truncated JSON header");
	const h = parseSnapshotHeader(bytes.subarray(p, p + hlen));
	p += hlen;
	if (p + h.inputBytes > bytes.byteLength) throw badSnapshot("truncated console input");
	const input = bytes.slice(p, p + h.inputBytes);
	p += h.inputBytes;
	const need = h.chunks * (4 + CHUNK);
	if (bytes.byteLength - p < need) throw badSnapshot("truncated memory chunks");
	if (h.version === 1 && bytes.byteLength - p > need) throw badSnapshot("trailing bytes");
	const memory = newSnapshotMemory(h.memoryBytes);
	const used = new Uint8Array(Math.ceil(h.memoryBytes / CHUNK));
	let previous = -1;
	for (let i = 0; i < h.chunks; i++) {
		const c = readChunkIndex(dv, bytes, p, h.memoryBytes / CHUNK, previous);
		memory.set(bytes.subarray(p + 4, p + 4 + CHUNK), c * CHUNK);
		used[c] = 1;
		previous = c;
		p += 4 + CHUNK;
	}
	let disks = h.disks as DiskSnapshotState[];
	if (h.version === 2) {
		disks = decodeSnapshotOverlays(h.disks, (n) => {
			if (n > bytes.byteLength - p) throw new Error("snapshot: invalid disk overlay length");
			const out = bytes.subarray(p, p + n);
			p += n;
			return out;
		}, () => {
			if (p !== bytes.length) throw new Error("snapshot: invalid disk overlay data");
		});
	}
	return snapshotFromParts(h, memory, used, input, disks);
}

/** A byte part source for decodeSnapshotParts(): sync or async iteration or a web ReadableStream, with arbitrary part boundaries. */
export type SnapshotPartSource = Iterable<Uint8Array> | AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>;

class PartQueue {
	parts: Uint8Array[] = [];
	head = 0;
	offset = 0;
	bytes = 0;

	push(part: Uint8Array): void {
		if (!part.length) return;
		this.parts.push(part);
		this.bytes += part.length;
	}

	#first(): Uint8Array {
		return this.parts[this.head]!;
	}

	#consume(n: number): void {
		this.bytes -= n;
		while (n) {
			const first = this.#first();
			const use = Math.min(n, first.length - this.offset);
			this.offset += use;
			n -= use;
			if (this.offset === first.length) {
				this.head++;
				this.offset = 0;
			}
		}
		if (this.head === this.parts.length) {
			this.parts = [];
			this.head = 0;
		} else if (this.head >= 64) {
			this.parts = this.parts.slice(this.head);
			this.head = 0;
		}
	}

	take(n: number): Uint8Array {
		if (!n) return new Uint8Array(0);
		const first = this.#first();
		if (first.length - this.offset >= n) {
			const out = first.subarray(this.offset, this.offset + n);
			this.#consume(n);
			return out;
		}
		const out = new Uint8Array(n);
		let at = 0;
		while (at < n) {
			const part = this.#first();
			const use = Math.min(n - at, part.length - this.offset);
			out.set(part.subarray(this.offset, this.offset + use), at);
			at += use;
			this.#consume(use);
		}
		return out;
	}
}

function partIterator(parts: SnapshotPartSource): AsyncIterator<Uint8Array> {
	const stream = parts as ReadableStream<Uint8Array>;
	if (typeof stream.getReader === "function") {
		const reader = stream.getReader();
		let released = false;
		const release = async (cancel: boolean): Promise<void> => {
			if (released) return;
			released = true;
			try {
				if (cancel) await reader.cancel().catch(() => {});
			} finally {
				reader.releaseLock();
			}
		};
		return {
			next: async () => {
				if (released) return { done: true, value: undefined };
				const next = await reader.read();
				if (next.done) await release(false);
				return next;
			},
			return: async () => {
				await release(true);
				return { done: true, value: undefined };
			},
		};
	}
	const asyncIterable = parts as AsyncIterable<Uint8Array>;
	if (typeof asyncIterable[Symbol.asyncIterator] === "function") return asyncIterable[Symbol.asyncIterator]();
	const sync = (parts as Iterable<Uint8Array>)[Symbol.iterator]();
	return {
		next: async () => sync.next(),
		...(sync.return ? { return: async () => sync.return!() } : {}),
	};
}

async function decodeOverlayPart(overlayBytes: number, take: (n: number, what: string) => Promise<Uint8Array>): Promise<{ overlay: Map<number, Uint8Array>; digestParts: Uint8Array[] }> {
	let left = overlayBytes;
	const digestParts: Uint8Array[] = [];
	const takeOverlay = async (n: number, what: string): Promise<Uint8Array> => {
		if (n > left) throw new Error("snapshot: invalid disk overlay length");
		const out = await take(n, what);
		left -= n;
		return out;
	};
	if (overlayBytes < 4) throw new Error("snapshot: invalid disk overlay length");
	const countBytes = await takeOverlay(4, "disk overlays");
	digestParts.push(countBytes);
	const count = new DataView(countBytes.buffer, countBytes.byteOffset, countBytes.byteLength).getUint32(0, true);
	if (count > Math.floor((overlayBytes - 4) / 8)) throw new Error("invalid snapshot disk overlay");
	const out = new Map<number, Uint8Array>();
	let previous = -1;
	for (let i = 0; i < count; i++) {
		const head = await takeOverlay(8, "disk overlays");
		digestParts.push(head);
		const record = new DataView(head.buffer, head.byteOffset, head.byteLength).getBigUint64(0, true);
		const blockIndex = Number(record >> 1n);
		if (!Number.isSafeInteger(blockIndex) || blockIndex <= previous) throw new Error("invalid block in snapshot disk overlay");
		if ((record & 1n) === 1n) {
			out.set(blockIndex, ZERO_BLOCK);
		} else {
			const raw = await takeOverlay(OVERLAY_BLOCK_BYTES, "disk overlays");
			digestParts.push(raw);
			const block = new Uint8Array(OVERLAY_BLOCK_BYTES);
			block.set(raw);
			out.set(blockIndex, block);
		}
		previous = blockIndex;
	}
	if (left !== 0) throw new Error("invalid snapshot disk overlay length");
	return { overlay: out, digestParts };
}

/**
 * Decode a snapshot from ordered byte parts without first concatenating them.
 * Part boundaries are arbitrary (one-byte parts included); malformed,
 * truncated, out-of-order, duplicate or trailing input is rejected strictly.
 */
export async function decodeSnapshotParts(parts: SnapshotPartSource, opts: SnapshotDecodeOptions = {}): Promise<KernelSnapshot> {
	const it = partIterator(parts);
	let finished = false;
	try {
		const queue = new PartQueue();
		const fill = async (n: number, what: string): Promise<void> => {
			while (queue.bytes < n) {
				const next = await it.next();
				if (next.done) throw badSnapshot(`truncated ${what}`);
				if (!(next.value instanceof Uint8Array)) throw badSnapshot("a byte part is not a Uint8Array");
				queue.push(next.value);
			}
		};
		const take = async (n: number, what: string): Promise<Uint8Array> => {
			await fill(n, what);
			return queue.take(n);
		};
		const magic = await take(MAGIC.length, "header");
		if (decoder.decode(magic) !== MAGIC) throw new Error("not an unkernel snapshot");
		const hlenBytes = await take(4, "header length");
		const hlen = new DataView(hlenBytes.buffer, hlenBytes.byteOffset, hlenBytes.byteLength).getUint32(0, true);
		if (!hlen || hlen > SNAPSHOT_HEADER_MAX) throw badSnapshot("header length is not valid");
		const headerBytes = await take(hlen, "JSON header");
		const h = parseSnapshotHeader(headerBytes);
		const inputPart = await take(h.inputBytes, "console input");
		const input = new Uint8Array(inputPart.byteLength);
		input.set(inputPart);
		const memory = newSnapshotMemory(h.memoryBytes);
		const used = new Uint8Array(Math.ceil(h.memoryBytes / CHUNK));
		let previous = -1;
		const digestChunks: Array<{ index: number; hash: Promise<Uint8Array> }> = [];
		for (let i = 0; i < h.chunks; i++) {
			const raw = await take(4 + CHUNK, "memory chunks");
			const c = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(0, true);
			if (c >= h.memoryBytes / CHUNK) throw badSnapshot(`memory chunk index ${c} is outside the memory`);
			if (c <= previous) throw badSnapshot("memory chunks are not strictly ascending");
			memory.set(raw.subarray(4), c * CHUNK);
			if (opts.digest !== undefined) digestChunks.push({ index: c, hash: sha256Bytes(raw.subarray(4)) });
			used[c] = 1;
			previous = c;
		}
		let disks = h.disks as DiskSnapshotState[];
		const digestOverlays: Array<{ index: number; hash: Promise<Uint8Array> }> = [];
		if (h.version === 2) {
			let overlays = 0;
			const decoded: DiskSnapshotState[] = [];
			for (const diskHeader of h.disks) {
				const { overlayBytes, ...state } = diskHeader;
				if (overlayBytes === undefined) {
					decoded.push(state);
					continue;
				}
				if (!Number.isSafeInteger(overlayBytes) || overlayBytes <= 0) throw new Error("snapshot: invalid disk overlay length");
				const decodedOverlay = await decodeOverlayPart(overlayBytes, take);
				if (opts.digest !== undefined) digestOverlays.push({ index: digestOverlays.length, hash: overlayPartsHash(decodedOverlay.digestParts) });
				const overlay = decodedOverlay.overlay;
				overlays++;
				decoded.push({ ...state, overlay });
			}
			if (!overlays) throw new Error("snapshot: invalid disk overlay data");
			disks = decoded;
		}
		if (queue.bytes) throw badSnapshot(h.version === 2 ? "invalid disk overlay data" : "trailing bytes");
		for (;;) {
			const end = await it.next();
			if (end.done) {
				finished = true;
				break;
			}
			if (end.value instanceof Uint8Array && !end.value.length) continue;
			throw badSnapshot(h.version === 2 ? "invalid disk overlay data" : "trailing byte parts");
		}
		if (opts.digest !== undefined) {
			const expected = assertSnapshotDigest(opts.digest);
			const actual = await structuralDigest(headerBytes, input, digestChunks, digestOverlays);
			if (actual !== expected) throw new SnapshotIntegrityError(expected, actual);
		}
		return snapshotFromParts(h, memory, used, input, disks);
	} finally {
		if (!finished) await it.return?.();

	}
}
