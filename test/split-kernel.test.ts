// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Booting a wasmshake-split kernel (wasmshake shake --on-cold=split) through
// createKernel({ coldKernel }): the primary's cold trampolines call the
// host's __ws_split.load once, on the first contact with code the shake's
// profile did not cover, and execution continues transparently.
//
// The artifacts are a local build product (wasmshake is not part of the
// toolchain), so the suite skips unless pointed at them:
//
//   UNKERNEL_TEST_SPLIT_PRIMARY=path/to/unkernel.shaken.wasm \
//   UNKERNEL_TEST_SPLIT_COLD=path/to/unkernel.cold.wasm \
//   node --test test/split-kernel.test.ts
//
// The split shake strips the bundle's custom sections, so the initramfs and
// command line go explicitly: UNKERNEL_TEST_INITRD=path and the default
// "console=hvc0 rdinit=/init".
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createKernel } from "../js/node.ts";

const primary = process.env.UNKERNEL_TEST_SPLIT_PRIMARY;
const cold = process.env.UNKERNEL_TEST_SPLIT_COLD;
const initrdPath = process.env.UNKERNEL_TEST_INITRD;
const distro = process.env.UNKERNEL_TEST_DISTRO;
const skip = !primary || !cold || !existsSync(primary) || !existsSync(cold);

test("split kernel boots and serves execs across the cold load", { skip, timeout: 120_000 }, async () => {
	const vm = await createKernel({
		kernel: primary!,
		coldKernel: cold!,
		initrd: initrdPath ? readFileSync(initrdPath) : null,
		cmdline: "console=hvc0 rdinit=/init",
		memoryMiB: 256,
		distro,
		log: () => {},
	});
	try {
		for (const cmd of ["uname -a", "ls /bin | head -5", "echo x > /tmp/f && cat /tmp/f"]) {
			const r = await vm.exec("sh", ["-c", cmd], { timeout: 30_000, user: "root" });
			assert.equal(r.exitCode, 0, cmd);
		}
	} finally {
		await vm.stop({ reason: "test cleanup" });
	}
});

