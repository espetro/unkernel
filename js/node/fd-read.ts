// SPDX-License-Identifier: MIT
// Copyright (C) 2026 hELLO,tHIS'S jOSHUA <40054262+joshuawm@users.noreply.github.com>
// Synchronous reads of a file descriptor into kernel memory views: FileDisk
// on CPU 0's thread, and the other CPUs' hosts (cpu-entry.ts) for a disk
// whose directRead() names its descriptor (worker threads share them).

import fs from "node:fs";

/** Fill `views` from byte offset `off` of `fd` (pread/preadv); past the end reads as zeros. */
export function readFd(fd: number, off: number, views: Uint8Array[]): void {
	let skip = 0;
	if (views.length > 1 && views.length <= 1024) {
		let total = 0;
		for (const v of views) total += v.length;
		if (!total) return;
		const got = fs.readvSync(fd, views, off);
		if (got === total) return;
		skip = got;
	}
	for (const v of views) {
		if (skip >= v.length) {
			skip -= v.length;
			off += v.length;
			continue;
		}
		let done = skip;
		skip = 0;
		while (done < v.length) {
			const n = fs.readSync(fd, v, done, v.length - done, off + done);
			if (n <= 0) { v.fill(0, done); break; }
			done += n;
		}
		off += v.length;
	}
}
