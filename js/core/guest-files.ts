// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Small file transfers through exec(): the guest's byte streams already
// carry binary data, so neither direction needs a text encoding or another
// vsock protocol. These helpers are for ordinary files (configuration,
// artifacts, logs); readGuestFile() holds the file in memory and inherits
// exec()'s maxBuffer bound.

import type { ExecOptions, ExecResult } from "./tty.ts";

/** The part of KernelHandle the guest-file helpers need. */
export interface GuestFileExecutor {
	exec(file: string, args?: readonly string[], opts?: ExecOptions & { encoding?: "utf8" }): Promise<ExecResult<string>>;
	exec(file: string, args: readonly string[] | undefined, opts: ExecOptions & { encoding: "buffer" }): Promise<ExecResult<Uint8Array>>;
}

export type GuestFileWriteOptions = Omit<ExecOptions, "input" | "encoding"> & {
	/** Create the file's parent directory first (default true). */
	mkdirs?: boolean;
	/** chmod mode after a successful write, as a number such as 0o600. */
	mode?: number;
};

export type GuestFileReadOptions = Omit<ExecOptions, "input" | "encoding">;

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
	if (mode !== undefined && (!Number.isInteger(mode) || mode < 0 || mode > 0o7777)) throw new RangeError("guest file mode must be an integer from 0 to 0o7777");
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
