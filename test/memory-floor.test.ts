// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { bundledKernelUrl, createKernel } from "../js/node.ts";

const kernel = process.env.UNKERNEL_TEST_KERNEL ? path.resolve(process.env.UNKERNEL_TEST_KERNEL) : fileURLToPath(bundledKernelUrl);
const boot = (memoryMiB: number) => createKernel({ kernel, memoryMiB, vsock: false, log: () => {} });

test("the boot memory refusal reports a tight whole-MiB minimum", async (t) => {
	const first = await boot(32).then(() => undefined, (error) => error);
	const message = String(first?.message ?? first);
	const minimum = Number(/need at least (\d+) MiB/.exec(message)?.[1]);
	assert.ok(minimum > 32, `expected a memory minimum above 32 MiB, got: ${message}`);

	const below = await boot(minimum - 1).then(() => undefined, (error) => error);
	assert.match(String(below?.message ?? below), new RegExp(`need at least ${minimum} MiB`));

	const vm = await boot(minimum);
	t.after(() => vm.stop({ reason: "test cleanup" }).catch(() => {}));
	assert.equal(vm.memoryMiB, minimum);
	await vm.stop({ reason: "test done" });
});
