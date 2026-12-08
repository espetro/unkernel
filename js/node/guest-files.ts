// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node file conveniences over the universal guest-file helpers: one local
// file into the guest, or one guest file back to the host. The small
// uploadGuestFile()/downloadGuestFile() helpers hold the file in memory (the
// universal read helper also inherits exec()'s maxBuffer bound); the
// streaming helpers move it chunk by chunk and rename a temporary output
// into place once complete.

import { createReadStream } from "node:fs";
import { mkdir, open, readFile, rename, rm, writeFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readGuestFile, readGuestFileStream, writeGuestFile, writeGuestFileStream, type GuestFileExecutor, type GuestFileReadOptions, type GuestFileSpawner, type GuestFileStreamReadOptions, type GuestFileStreamWriteOptions, type GuestFileWriteOptions } from "../core/guest-files.ts";

export interface GuestFileDownloadOptions extends GuestFileReadOptions {
	/** Create the local file's parent directory first (default true). */
	mkdirs?: boolean;
}

export interface GuestFileStreamDownloadOptions extends GuestFileStreamReadOptions {
	/** Create the local file's parent directory first (default true). */
	mkdirs?: boolean;
}

/** Upload one local file to an absolute guest path. Resolves with its byte count. */
export async function uploadGuestFile(vm: GuestFileExecutor, localPath: string | URL, guestPath: string, opts: GuestFileWriteOptions = {}): Promise<number> {
	return writeGuestFile(vm, guestPath, await readFile(localPath), opts);
}

/** Download one absolute guest path to a local file, replacing it. Resolves with its byte count. */
export async function downloadGuestFile(vm: GuestFileExecutor, guestPath: string, localPath: string | URL, opts: GuestFileDownloadOptions = {}): Promise<number> {
	const data = await readGuestFile(vm, guestPath, opts);
	if (opts.mkdirs !== false) await mkdir(path.dirname(typeof localPath === "string" ? localPath : fileURLToPath(localPath)), { recursive: true });
	await writeFile(localPath, data);
	return data.byteLength;
}

function localFile(file: string | URL): string {
	return typeof file === "string" ? file : fileURLToPath(file);
}

/**
 * Stream one local file to an absolute guest path without holding it in
 * memory. The guest write is atomic as writeGuestFileStream() describes.
 */
export async function uploadGuestFileStream(vm: GuestFileSpawner, localPath: string | URL, guestPath: string, opts: GuestFileStreamWriteOptions = {}): Promise<number> {
	const input = createReadStream(localFile(localPath));
	try {
		return await writeGuestFileStream(vm, guestPath, input, opts);
	} finally {
		input.destroy();
	}
}

/**
 * Stream one absolute guest path to a local file without holding it in
 * memory. The local file is written under a temporary sibling and renamed
 * into place only after the whole transfer succeeds.
 */
export async function downloadGuestFileStream(vm: GuestFileSpawner, guestPath: string, localPath: string | URL, opts: GuestFileStreamDownloadOptions = {}): Promise<number> {
	const file = localFile(localPath);
	if (opts.mkdirs !== false) await mkdir(path.dirname(file), { recursive: true });
	const tmp = `${file}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
	const out = await open(tmp, "w");
	let closed = false, renamed = false;
	try {
		const bytes = await readGuestFileStream(vm, guestPath, async (chunk) => {
			let at = 0;
			while (at < chunk.length) {
				const { bytesWritten } = await out.write(chunk, at, chunk.length - at);
				if (!bytesWritten) throw new Error(`writing ${tmp} made no progress`);
				at += bytesWritten;
			}
		}, opts);
		await out.close();
		closed = true;
		await rename(tmp, file);
		renamed = true;
		return bytes;
	} finally {
		if (!closed) await out.close().catch(() => {});
		if (!renamed) await rm(tmp, { force: true }).catch(() => {});
	}
}
