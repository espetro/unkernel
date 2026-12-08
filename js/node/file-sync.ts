// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Small file durability helpers shared by Node storage adapters. They are
// synchronous durability primitives, not a substitute for a database journal:
// callers still own atomic rename/link ordering and multi-file consistency.

import { open } from "node:fs/promises";

export async function writeFileSyncing(path: string, data: Uint8Array | string, sync: boolean): Promise<void> {
	const handle = await open(path, "w");
	try {
		if (typeof data === "string") await handle.write(data);
		else await handle.write(data);
		if (sync) await handle.sync();
	} finally {
		await handle.close();
	}
}

export async function syncDirectory(dir: string): Promise<void> {
	const handle = await open(dir, "r");
	try {
		await handle.sync();
	} finally {
		await handle.close();
	}
}
