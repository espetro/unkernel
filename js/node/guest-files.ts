// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node file conveniences over the universal guest-file helpers: one local
// file into the guest, or one guest file back to the host. Both directions
// hold the file in memory (the universal read helper also inherits exec()'s
// maxBuffer bound), so they are for ordinary workspace/configuration files
// rather than disk images.

import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readGuestFile, writeGuestFile, type GuestFileExecutor, type GuestFileReadOptions, type GuestFileWriteOptions } from "../core/guest-files.ts";

export interface GuestFileDownloadOptions extends GuestFileReadOptions {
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
