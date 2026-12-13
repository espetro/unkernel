// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// kwblk backends that need Node (see core/block.ts for the protocol).
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import { BaseDisk, CowDisk, F_FLUSH, FlushTracker, HttpBase, type BlockDevice, type DirectReadSpec, type DiskBase, type DiskSnapshotState } from "../core/block.ts";
import { DistroDisk } from "../core/distro.ts";
import { readKwsparse } from "../core/kwsparse.ts";
import { readFd } from "./fd-read.ts";

/** Size rounded down to whole sectors (not `& ~511`: that is 32-bit and breaks at 2 GiB and above). */
const sectors = (n: number) => Math.floor(n / 512) * 512;

/** Fill a view from the file, returning the byte count if EOF comes first. */
export function readAt(fd: number, view: Uint8Array, off: number): number {
	let done = 0;
	while (done < view.length) {
		const n = fs.readSync(fd, view, done, view.length - done, off + done);
		if (!n) break;
		done += n;
	}
	return done;
}

function writeAt(fd: number, view: Uint8Array, off: number): void {
	let done = 0;
	while (done < view.length) {
		const n = fs.writeSync(fd, view, done, view.length - done, off + done);
		if (!n) throw new Error(`disk write made no progress at ${off + done}`);
		done += n;
	}
}

/** Size and modification time (ns) of an open file: changes when anything writes it. */
function fileStamp(fd: number): string {
	const st = fs.fstatSync(fd, { bigint: true });
	return `size=${st.size} mtime=${st.mtimeNs}`;
}

/**
 * A disk image file, read and written in place (synchronous pread/pwrite).
 * Flushes use Node's thread pool and complete asynchronously, so a slow
 * fdatasync does not hold the vCPU thread that submitted it.
 *
 * Snapshots: a writable image's write generation lives in a sidecar file,
 * `<image>.kwsnap` ({"uid", "gen"}), created by the first snapshot that
 * includes the image. Once it exists, the first write after opening the
 * image or after a snapshot stores the next generation there (synced)
 * before the data is written, in every process that opens the image. The
 * image's size and mtime (the stamp) catch writes by other programs.
 */
export class FileDisk implements BlockDevice {
	path: string;
	readOnly: boolean;
	fd: number;
	size: number;
	flags: number;
	/** Writable: flushes reach the file (Kernel.requestSync waits for them). */
	readonly persistent: boolean;
	flushes: FlushTracker = new FlushTracker();
	/** Write generation (snapshotState), and the sidecar's id once a snapshot created it. */
	gen = 0;
	uid?: string;
	#sealed = true;
	#pendingFlushes = new Set<Promise<void>>();

	constructor(path: string, { readOnly = false }: { readOnly?: boolean } = {}) {
		this.path = path;
		this.readOnly = readOnly;
		this.fd = fs.openSync(path, readOnly ? "r" : "r+");
		this.size = sectors(fs.fstatSync(this.fd).size);
		this.flags = F_FLUSH;
		this.persistent = !readOnly;
		if (!readOnly) {
			try {
				const j = JSON.parse(fs.readFileSync(this.sidecar, "utf8")) as { uid?: unknown; gen?: unknown };
				if (typeof j?.uid === "string" && Number.isSafeInteger(j.gen)) {
					this.uid = j.uid;
					this.gen = j.gen as number;
				}
			} catch {} // none (never in a snapshot), or unreadable: a new uid at the next snapshot
		}
	}

	/** The sidecar file with the write generation. */
	get sidecar(): string {
		return `${this.path}.kwsnap`;
	}

	#writeSidecar(gen: number): void {
		const fd = fs.openSync(this.sidecar, "w");
		try {
			fs.writeFileSync(fd, JSON.stringify({ uid: this.uid, gen }) + "\n");
			fs.fdatasyncSync(fd);
		} finally {
			fs.closeSync(fd);
		}
	}

	snapshotState(): DiskSnapshotState {
		const stamp = fileStamp(this.fd);
		if (this.readOnly) return { name: this.path, identity: `file-ro size=${this.size}`, gen: 0, stamp };
		return { name: this.path, identity: `file uid=${this.uid ?? "-"} size=${this.size}`, gen: this.gen, stamp };
	}

	/** Sync the image, then store the generation in the sidecar (created now if needed). */
	snapshotSeal(): { state: DiskSnapshotState; done: Promise<void> } {
		let done: Promise<void> = Promise.resolve();
		if (!this.readOnly) {
			this.uid ??= randomBytes(16).toString("hex");
			const gen = this.gen;
			done = this.flush().then(() => {
				// The kernel may have resumed and written meanwhile. That write has
				// already stored its newer generation; never overwrite it backwards.
				if (this.gen === gen) this.#writeSidecar(gen);
			});
			this.#sealed = true;
		}
		return { state: this.snapshotState(), done };
	}

	get flushSeq(): number {
		return this.flushes.flushSeq;
	}

	whenFlushed(after: number): Promise<void> {
		return this.flushes.whenFlushed(after);
	}

	/**
	 * A read-only image: other CPUs' hosts read it through the same
	 * descriptor (worker threads share them), bypassing read(). So a subclass
	 * that overrides read() gets no spec unless it overrides this too.
	 */
	directRead(): DirectReadSpec | undefined {
		if (!this.readOnly || this.read !== FileDisk.prototype.read) return undefined;
		return { kind: "fd", fd: this.fd };
	}

	/** Flush operations in flight, for KernelInstance.settled(). */
	get saving(): Promise<void> | null {
		if (!this.#pendingFlushes.size) return null;
		return Promise.all([...this.#pendingFlushes]).then(() => undefined);
	}

	read(off: number, views: Uint8Array[]): void {
		readFd(this.fd, off, views);
	}

	write(off: number, views: Uint8Array[]): void {
		if (this.#sealed) {
			// A new generation, durable before the data it covers.
			if (this.uid !== undefined) this.#writeSidecar(this.gen + 1);
			this.gen++;
			this.#sealed = false;
		}
		for (const v of views) {
			writeAt(this.fd, v, off);
			off += v.length;
		}
	}

	flush(): Promise<void> {
		const seq = this.flushes.begin();
		const pending = new Promise<void>((resolve, reject) => {
			fs.fdatasync(this.fd, (err) => err ? reject(err) : resolve());
		});
		// The block host consumes this promise first and reports the flush
		// completion to the kernel. Its writeback can still issue further block
		// requests while it handles that completion, so the durable-flush mark
		// trails the event-loop turn that lets the kernel consume it; otherwise
		// requestSync() can return before ksys_sync()'s last writes reach us.
		void pending.then(() => {
			setTimeout(() => {
				this.flushes.done(seq);
			}, 0);
		}, () => {});
		this.#pendingFlushes.add(pending);
		const clear = () => { this.#pendingFlushes.delete(pending); };
		pending.then(clear, clear);
		return pending;
	}

	close(): void {
		fs.closeSync(this.fd);
	}
}

/** Read-only file as the base of a CowDisk (`--snapshot`). */
export class FileBase implements DiskBase {
	fd: number;
	size: number;
	/** The path, size and mtime: a snapshot of an unwritten CowDisk over it checks them. */
	identity: string;
	#stamp: string;

	constructor(path: string) {
		this.fd = fs.openSync(path, "r");
		this.size = sectors(fs.fstatSync(this.fd).size);
		this.#stamp = fileStamp(this.fd);
		this.identity = `${path} ${this.#stamp}`;
	}

	snapshotIdentity(): string {
		if (fileStamp(this.fd) !== this.#stamp) throw new Error(`${this.identity}: the base image changed after it was opened`);
		return this.identity;
	}

	read(off: number, len: number): Uint8Array {
		const buf = new Uint8Array(len);
		readAt(this.fd, buf, off);
		return buf;
	}

	readInto(off: number, views: Uint8Array[]): void {
		readFd(this.fd, off, views);
	}

	close(): void {
		fs.closeSync(this.fd);
	}
}

/** A file-backed overlay owns the read-only file it opened. */
export class FileCowDisk extends CowDisk {
	constructor(path: string, log?: (msg: string) => void) {
		super(new FileBase(path), { log });
	}

	close(): void {
		(this.base as FileBase).close();
	}
}

export interface OpenDiskOptions {
	/** Writes go to an in-memory overlay and are lost at exit. */
	snapshot?: boolean;
	/** The guest's writes fail (EROFS); takes precedence over snapshot. */
	readOnly?: boolean;
}

/**
 * Open a disk: a file path, or an http(s) URL served with Range support
 * (lazily fetched, overlay in memory; read-only: no overlay).
 */
export async function openDisk(spec: string, { snapshot = false, readOnly = false }: OpenDiskOptions = {}): Promise<BlockDevice> {
	if (/^https?:\/\//.test(spec)) return readOnly ? new BaseDisk(await HttpBase.open(spec, { strict: true })) : new CowDisk(await HttpBase.open(spec));
	if (snapshot && !readOnly) return new FileCowDisk(spec);
	return new FileDisk(spec, { readOnly });
}

/**
 * A distro image (a path, or an http(s) URL served with Range support,
 * prefetched/background-warmed as its distro header or `prefetch` and
 * `background` say, read ahead up to `readAhead`, its ranges checked as
 * `ignoreValidator` says; a file ignores those controls) as
 * the read-only disk createKernel({ distro }) takes, for a caller that
 * needs the disk before booting (snapshotDiskMismatch(); the distro is the
 * snapshot's first disk). createKernel({ distro: path }) opens it the same way.
 * `sha256` (the image's, hex) is the stamp a snapshot records (distro.ts).
 */
export async function openDistroDisk(src: string, { prefetch, background, readAhead, ignoreValidator, log, sha256 }: { prefetch?: number | false; background?: number | false; readAhead?: number | false; ignoreValidator?: boolean; log?: (msg: string) => void; sha256?: string } = {}): Promise<DistroDisk> {
	const dev = /^https?:\/\//.test(src) ? new BaseDisk(await HttpBase.open(src, { strict: true, prefetch, background, readAhead, ignoreValidator, log })) : new FileDisk(src, { readOnly: true });
	try {
		return await DistroDisk.open(dev, { name: src, log, sha256 });
	} catch (e) {
		if (dev instanceof FileDisk) dev.close();
		throw e;
	}
}

/** Parse a byte size: bytes, or K/M/G/T (optionally with a B suffix) as powers of 1024. */
export function parseByteSize(text: string): number {
	const m = /^([0-9]+(?:\.[0-9]+)?)(b|[kmgt]b?)?$/i.exec(text.trim());
	if (!m) throw new Error(`invalid byte size "${text}" (examples: 512M, 20G, 1073741824)`);
	const unit = (m[2] ?? "").toLowerCase();
	const power = unit.startsWith("k") ? 1 : unit.startsWith("m") ? 2 : unit.startsWith("g") ? 3 : unit.startsWith("t") ? 4 : 0;
	const size = Number(m[1]) * 1024 ** power;
	if (!Number.isSafeInteger(size) || size <= 0) throw new Error(`invalid byte size "${text}": not a positive whole number of bytes`);
	return size;
}

/**
 * Create a disk image file from a kwsparse image (gzipped or not), sparse:
 * only the stored blocks are written. `size` makes the logical device larger
 * than the template (the guest grows the file system to it), never smaller.
 * Fails if `path` exists, so it never replaces a data disk.
 */
export async function createImageFromKwsparse(path: string, bytes: Uint8Array | ArrayBuffer, opts: { size?: number } = {}): Promise<{ size: number; blocks: number }> {
	const img = await readKwsparse(bytes);
	const size = opts.size ?? img.size;
	if (!Number.isSafeInteger(size) || size <= 0) throw new Error(`invalid disk image size ${size}`);
	if (size < img.size) throw new Error(`disk image size ${size} is smaller than the template's ${img.size}`);
	if (size % 512) throw new Error(`disk image size ${size} is not a multiple of 512 bytes`);
	const tmp = `${path}.tmp-${process.pid}`;
	const fd = fs.openSync(tmp, "wx");
	try {
		fs.ftruncateSync(fd, size);
		img.indices.forEach((b, i) => writeAt(fd, img.block(i), b * img.blockSize));
		fs.fsyncSync(fd);
		fs.closeSync(fd);
	} catch (e) {
		try { fs.closeSync(fd); } catch {}
		fs.rmSync(tmp, { force: true });
		throw e;
	}
	try {
		fs.linkSync(tmp, path); // fails if path exists
	} finally {
		fs.rmSync(tmp, { force: true });
	}
	return { size, blocks: img.indices.length };
}
