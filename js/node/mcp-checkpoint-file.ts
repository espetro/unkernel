// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Node file storage for the MCP server's owner-configured VM checkpoint.
// The format is the ordinary snapshot encoding; latest.kwsnap is
// replaced only after the complete temporary file is durable.

import { mkdir, open, readFile, rename, rm, stat } from "node:fs/promises";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import type { KernelSnapshot } from "../core/snapshot.ts";
import { decodeSnapshot, encodeSnapshot } from "../core/snapshot.ts";
import type { McpCheckpointSave, McpCheckpointStore } from "./mcp.ts";

const CHECKPOINT_FILE = "latest.kwsnap";

async function syncDirectory(dir: string): Promise<void> {
	const handle = await open(dir, "r");
	try {
		await handle.sync();
	} finally {
		await handle.close();
	}
}


/** Store one MCP VM checkpoint in DIR, replacing the previous checkpoint atomically. */
export function createMcpCheckpointFileStore(dir: string): McpCheckpointStore {
	const file = join(dir, CHECKPOINT_FILE);
	return {
		async save(snapshot: KernelSnapshot, signal: AbortSignal): Promise<McpCheckpointSave> {
			await mkdir(dir, { recursive: true, mode: 0o700 });
			const encoded = encodeSnapshot(snapshot);
			const tmp = `${file}.${randomUUID()}.tmp`;
			const bytes = encoded.byteLength;
			let out: Awaited<ReturnType<typeof open>> | undefined;
			try {
				out = await open(tmp, "w", 0o600);
				let written = 0;
				while (written < encoded.length) {
					signal.throwIfAborted();
					const { bytesWritten } = await out.write(encoded, written, encoded.length - written);
					if (!bytesWritten) throw new Error(`checkpoint write made no progress at ${written}`);
					written += bytesWritten;
				}
				await out.sync();
				await out.close();
				out = undefined;
				signal.throwIfAborted();
				await rename(tmp, file);
				await syncDirectory(dir);
				try {
					signal.throwIfAborted();
				} catch (error) {
					await rm(file, { force: true }).catch(() => {});
					await syncDirectory(dir).catch(() => {});
					throw error;
				}
			} catch (error) {
				if (out) await out.close().catch(() => {});
				await rm(tmp, { force: true }).catch(() => {});
				throw error;
			}
			return { bytes };
		},
		async load(): Promise<KernelSnapshot | undefined> {
			try {
				await stat(file);
			} catch (error) {
				if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
				throw error;
			}
			return decodeSnapshot(await readFile(file));
		},
	};
}
