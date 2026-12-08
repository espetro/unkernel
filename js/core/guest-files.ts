// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// File transfers through the guest's byte streams, which already carry
// binary data: neither direction needs a text encoding or another vsock
// protocol. The small writeGuestFile()/readGuestFile() helpers buffer one
// file in memory (readGuestFile() inherits exec()'s maxBuffer bound). The
// streaming helpers move a file chunk by chunk with backpressure, write an
// upload to a temporary sibling and rename it once complete, and give a
// download to the caller's sink.

import { PtyError, type ExecOptions, type ExecResult, type PipeOptions, type SpawnOptions, type Subprocess } from "./tty.ts";

/** The part of KernelHandle the guest-file helpers need. */
export interface GuestFileExecutor {
	exec(file: string, args?: readonly string[], opts?: ExecOptions & { encoding?: "utf8" }): Promise<ExecResult<string>>;
	exec(file: string, args: readonly string[] | undefined, opts: ExecOptions & { encoding: "buffer" }): Promise<ExecResult<Uint8Array>>;
}

/** The part of KernelHandle the streaming guest-file helpers need. */
export interface GuestFileSpawner {
	spawn(file: string, args: readonly string[] | undefined, opts: PipeOptions): Promise<Subprocess>;
}

/** A byte input for a streaming upload: a web ReadableStream or an async iterable (a Node file stream is one). */
export type GuestFileByteSource = AsyncIterable<Uint8Array> | ReadableStream<Uint8Array>;

/** Where streaming download bytes go. Awaited per chunk, so the sink applies backpressure. */
export type GuestFileChunkSink = (chunk: Uint8Array) => void | Promise<void>;

export type GuestFileWriteOptions = Omit<ExecOptions, "input" | "encoding"> & {
	/** Create the file's parent directory first (default true). */
	mkdirs?: boolean;
	/** chmod mode after a successful write, as a number such as 0o600. */
	mode?: number;
};

export type GuestFileReadOptions = Omit<ExecOptions, "input" | "encoding">;

export type GuestFileStreamWriteOptions = Omit<SpawnOptions, "signal"> & {
	/** Create the file's parent directory first (default true). */
	mkdirs?: boolean;
	/** chmod mode after a successful write, as a number such as 0o600. */
	mode?: number;
	/** Aborts spawning and kills the guest command once running. A blocked input still has to settle or cancel itself. */
	signal?: AbortSignal;
};

export type GuestFileStreamReadOptions = Omit<SpawnOptions, "signal"> & {
	/** Aborts spawning and kills the guest command once running. A blocked sink still has to settle. */
	signal?: AbortSignal;
};

/** A guest command transferring a file ended unsuccessfully. */
export class GuestFileError extends Error {
	readonly code = "EGUESTFILE";
	readonly path: string;
	readonly exitCode: number | null;
	readonly signal: number | null;
	readonly stderr: string;
	constructor(action: string, path: string, result: ExecResult<string | Uint8Array>) {
		const stderr = typeof result.stderr === "string" ? result.stderr : new TextDecoder().decode(result.stderr);
		const end = result.exitCode === null ? `signal ${result.signal}` : `exit code ${result.exitCode}`;
		super(`cannot ${action} guest file ${path}: command ended with ${end}${stderr ? `: ${stderr.trim()}` : ""}`);
		this.name = "GuestFileError";
		this.path = path;
		this.exitCode = result.exitCode;
		this.signal = result.signal;
		this.stderr = stderr;
	}
}

function filePath(path: string): string {
	if (!path.startsWith("/")) throw new RangeError(`guest file path ${JSON.stringify(path)} is not absolute`);
	if (path.includes("\0")) throw new RangeError("guest file path contains NUL");
	if (path.length > 1 && path.endsWith("/")) throw new RangeError(`guest file path ${JSON.stringify(path)} names a directory`);
	if (path === "/") throw new RangeError("guest file path names the root directory");
	return path;
}

function parentDir(path: string): string {
	const slash = path.lastIndexOf("/");
	return slash <= 0 ? "/" : path.slice(0, slash);
}

function checkResult(action: string, path: string, result: ExecResult<string | Uint8Array>): void {
	if (result.exitCode !== 0) throw new GuestFileError(action, path, result);
}

/**
 * Write `data` to an absolute file path in the guest, truncating an
 * existing file. Strings are UTF-8. The data is passed unchanged on the
 * subprocess's stdin (no base64 or other transfer encoding). Resolves with
 * the byte count written. Uses sh, mkdir, cat and optionally chmod in the
 * guest; a non-zero exit rejects with GuestFileError.
 */
export async function writeGuestFile(vm: GuestFileExecutor, path: string, data: Uint8Array | string, opts: GuestFileWriteOptions = {}): Promise<number> {
	path = filePath(path);
	const input = typeof data === "string" ? new TextEncoder().encode(data) : data;
	const { mkdirs = true, mode, ...execOpts } = opts;
	checkMode(mode);
	const chmod = mode !== undefined;
	const script = `${mkdirs ? 'mkdir -p "$1" && ' : ""}cat > "$2"${chmod ? ' && chmod "$3" "$2"' : ""}`;
	const args = ["-c", script, "unkernel-write-file", parentDir(path), path];
	if (chmod) args.push((mode as number).toString(8));
	const result = await vm.exec("sh", args, { ...execOpts, input });
	checkResult("write", path, result);
	return input.byteLength;
}

/**
 * Read an absolute file path in the guest as bytes. The data arrives
 * unchanged on the subprocess's stdout (no base64 or other transfer
 * encoding), then is held in memory subject to exec()'s maxBuffer. Uses cat
 * in the guest; a non-zero exit rejects with GuestFileError.
 */
export async function readGuestFile(vm: GuestFileExecutor, path: string, opts: GuestFileReadOptions = {}): Promise<Uint8Array> {
	path = filePath(path);
	const result = await vm.exec("cat", [path], { ...opts, encoding: "buffer" });
	checkResult("read", path, result);
	return result.stdout;
}

function byteIterator(input: GuestFileByteSource): AsyncIterator<Uint8Array> {
	if (typeof (input as ReadableStream<Uint8Array>).getReader === "function") {
		const reader = (input as ReadableStream<Uint8Array>).getReader();
		return {
			next: () => reader.read(),
			return: async () => {
				await reader.cancel().catch(() => {});
				reader.releaseLock();
				return { done: true, value: undefined };
			},
		};
	}
	return (input as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
}

async function collectStderr(stream: ReadableStream<Uint8Array>): Promise<string> {
	const reader = stream.getReader();
	const chunks: Uint8Array[] = [];
	let n = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		if (n < 65536) {
			const take = Math.min(value.length, 65536 - n);
			chunks.push(value.subarray(0, take));
			n += take;
		}
	}
	let at = 0;
	const out = new Uint8Array(n);
	for (const chunk of chunks) {
		out.set(chunk, at);
		at += chunk.length;
	}
	return new TextDecoder().decode(out);
}

function abortTransfer(signal: AbortSignal | undefined, p: Subprocess): () => void {
	if (!signal) return () => {};
	const onAbort = () => p.kill("KILL");
	if (signal.aborted) onAbort();
	else signal.addEventListener("abort", onAbort);
	return () => signal.removeEventListener("abort", onAbort);
}

async function finishTransfer(action: string, path: string, p: Subprocess, stderrPromise: Promise<string>): Promise<void> {
	const [stderr, end] = await Promise.all([stderrPromise, p.ended]);
	if (end.type !== "exit" && end.type !== "signal")
		throw new PtyError("ECONNRESET", `cannot ${action} guest file ${path}: the session was lost before the command ended`);
	const result: ExecResult<string> = {
		stdout: "",
		stderr,
		exitCode: end.type === "exit" ? end.code : null,
		signal: end.type === "signal" ? end.signal : null,
	};
	checkResult(action, path, result);
}

function transferAborted(action: string, path: string): PtyError {
	return new PtyError("ABORTED", `cannot ${action} guest file ${path}: the transfer was aborted`);
}

function checkMode(mode: number | undefined): void {
	if (mode !== undefined && (!Number.isInteger(mode) || mode < 0 || mode > 0o7777)) throw new RangeError("guest file mode must be an integer from 0 to 0o7777");
}

/**
 * Stream bytes to an absolute file path in the guest without holding the
 * file in memory. The guest writes a temporary sibling and renames it over
 * `path` only after the whole input and any chmod succeed, so a failed or
 * aborted transfer does not truncate the target. `input` may be a web
 * ReadableStream or an async iterable such as a Node ReadStream. Resolves
 * with the byte count written.
 */
export async function writeGuestFileStream(vm: GuestFileSpawner, path: string, input: GuestFileByteSource, opts: GuestFileStreamWriteOptions = {}): Promise<number> {
	path = filePath(path);
	const { mkdirs = true, mode, ...spawnOpts } = opts;
	checkMode(mode);
	const chmod = mode !== undefined;
	const script = `${mkdirs ? 'mkdir -p "$1" && ' : ""}tmp="$1/.unkernel-upload-$$" && trap 'rm -f "$tmp"' EXIT && cat > "$tmp"${chmod ? ' && chmod "$3" "$tmp"' : ""} && mv -f "$tmp" "$2"`;
	const args = ["-c", script, "unkernel-stream-write-file", parentDir(path), path];
	if (chmod) args.push((mode as number).toString(8));
	const p = await vm.spawn("sh", args, { ...spawnOpts, pty: false });
	const stderr = collectStderr(p.stderr);
	void p.stdout.cancel().catch(() => {});
	const unwatch = abortTransfer(opts.signal, p);
	const writer = p.stdin.getWriter();
	const iterator = byteIterator(input);
	let bytes = 0, inputDone = false, inputFailure: unknown, incomplete = false;
	try {
		for (;;) {
			const next = await iterator.next();
			if (next.done) {
				inputDone = true;
				break;
			}
			const chunk = next.value;
			if (!(chunk instanceof Uint8Array)) throw new TypeError("guest file stream chunks must be Uint8Array");
			bytes += chunk.length;
			if (!chunk.length) continue;
			try {
				await writer.write(chunk);
			} catch (e) {
				if ((e as { code?: unknown })?.code !== "EPIPE") throw e;
				incomplete = true;
				break;
			}
			if (opts.signal?.aborted) throw transferAborted("write", path);
		}
		if (opts.signal?.aborted) throw transferAborted("write", path);
		await writer.close().catch(() => {});
	} catch (e) {
		inputFailure = e;
		p.kill("KILL");
	} finally {
		if (!inputDone) await iterator.return?.().catch(() => {});
		writer.releaseLock();
		unwatch();
	}
	if (inputFailure) {
		await Promise.allSettled([stderr, p.ended, p.close()]);
		throw inputFailure;
	}
	await finishTransfer("write", path, p, stderr);
	if (incomplete) throw new PtyError("EPIPE", `cannot write guest file ${path}: the guest stopped taking input before it ended`);
	return bytes;
}

/**
 * Stream an absolute guest file to `sink` without holding the file in
 * memory. Awaiting the sink applies backpressure to the guest stream.
 * Resolves with the byte count read; a non-zero cat exit rejects with
 * GuestFileError after every preceding byte was delivered.
 */
export async function readGuestFileStream(vm: GuestFileSpawner, path: string, sink: GuestFileChunkSink, opts: GuestFileStreamReadOptions = {}): Promise<number> {
	path = filePath(path);
	const p = await vm.spawn("cat", [path], { ...opts, pty: false });
	const stderr = collectStderr(p.stderr);
	void p.stdin.close().catch(() => {});
	const unwatch = abortTransfer(opts.signal, p);
	const reader = p.stdout.getReader();
	let bytes = 0, sinkFailure: unknown;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			bytes += value.length;
			await sink(value);
			if (opts.signal?.aborted) throw transferAborted("read", path);
		}
		if (opts.signal?.aborted) throw transferAborted("read", path);
	} catch (e) {
		sinkFailure = e;
		p.kill("KILL");
	} finally {
		reader.releaseLock();
		unwatch();
	}
	if (sinkFailure) {
		await Promise.allSettled([stderr, p.ended, p.close()]);
		throw sinkFailure;
	}
	await finishTransfer("read", path, p, stderr);
	return bytes;
}
