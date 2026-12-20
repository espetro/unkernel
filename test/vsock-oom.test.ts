// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Regression test for kwvsock's receive allocation under memory pressure
// (slow, and tied to the guest's OOM timing; not part of the default test
// run): a program served back through 9p grows until memory is gone, a manual
// OOM kill follows while the guest is still out of memory, and the vsock must
// answer afterwards. Opt in with `pnpm test:vsock-oom`.
import test from "node:test";
import assert from "node:assert/strict";
import { createKernel, MemoryFs } from "../js/node.ts";

const GROW = 'BEGIN { s = "x"; for (i = 0; i < 20; i++) s = s s; while (1) a[n++] = s "" }';

test("vsock survives a guest that sat out of memory", async () => {
	const files = new MemoryFs();
	files.writeFile("/f", new Uint8Array(54600).fill(1), { mode: 0o644 });
	const kernel = await createKernel({ memoryMiB: 96, cpus: Number(process.env.UNKERNEL_TEST_CPUS ?? 1), mounts: { "/u": { fs: files, readOnly: true } }, log: () => {} });
	try {
		await kernel.exec("/bin/sh", ["-c", "cp /u/f /run/f; echo 4096 > /proc/sys/vm/min_free_kbytes; for p in $(pidof kwtty); do echo -1000 > /proc/$p/oom_score_adj; done"], { user: "root" });
		// The growing program is served back through 9p, so its exit needs this
		// vsock too; that is the circular wait this regression exercises.
		const bb = new MemoryFs();
		bb.writeFile("/busybox", (await kernel.exec("/bin/cat", ["/bin/busybox"], { user: "root", encoding: "buffer" })).stdout, { mode: 0o755 });
		await kernel.mount("/bb", bb, { readOnly: true });
		kernel.write("while :; do echo b > /run/beat; sleep 1; done &\n");
		await new Promise((r) => setTimeout(r, 1500));
		const opts = { pty: false as false, user: "root" };
		const sleeper = await kernel.spawn("/bin/sh", ["-c", "echo 1 > /proc/self/oom_score_adj; exec /bb/busybox sh -c 'sleep 3; kill -9 $$'"], opts);
		const grow = await kernel.spawn("/bin/sh", ["-c", `echo 2 > /proc/self/oom_score_adj; exec /bb/busybox awk '${GROW}'`], opts);
		for (const p of [sleeper, grow]) for (const s of [p.stdout, p.stderr]) void s.cancel();
		setTimeout(() => kernel.write("echo f > /proc/sysrq-trigger\n"), 1000);
		const ended = await Promise.race([Promise.all([grow.ended, sleeper.ended]), new Promise<undefined>((r) => setTimeout(r, 20000))]);
		if (!ended) throw new Error("the OOM-killed programs did not exit");
		assert.deepEqual(ended.map((e) => (e.type === "signal" ? e.signal : null)), [9, 9]);
		const answer = await kernel.exec("/bin/echo", ["ok"], { user: "root", signal: AbortSignal.timeout(8000) });
		assert.equal(answer.stdout, "ok\n");
	} finally {
		await kernel.stop().catch(() => {});
	}
});
