// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import { planAgentChecks } from "../scripts/agent-check.ts";

test("network files route to typecheck and the network suite once", () => {
	const plan = planAgentChecks(["js/core/net.ts", "test/net.test.ts", "js/core/net.ts"]);
	assert.deepEqual(plan.checks.map((c) => c.command), ["pnpm test:net", "pnpm typecheck"]);
	assert.equal(plan.unrouted.length, 0);
});

test("a test-only change runs that test directly while still typechecking the SDK", () => {
	const plan = planAgentChecks(["test/net.test.ts"]);
	assert.deepEqual(plan.checks.map((c) => [c.id, c.command]), [
		["net", "node --test test/net.test.ts"],
		["sdk", "pnpm typecheck"],
	]);
});


test("kernel-dependent tests are not treated as host-side smoke tests merely because their prefix matches", () => {
	const plan = planAgentChecks(["test/bluetooth.test.ts"]);
	assert.equal(plan.checks.find((c) => c.id === "bluetooth")?.command, "pnpm test:bluetooth-host");
	assert.equal(plan.checks.some((c) => c.command === "node --test test/bluetooth.test.ts"), false);
});

test("kernel inputs are explicit manual validation gaps rather than fake passes", () => {
	const plan = planAgentChecks(["kernel/build.sh", "src/a64/jit.zig"]);
	assert.equal(plan.checks.length, 0);
	assert.equal(plan.manual[0]?.id, "kernel");
	assert.match(plan.manual[0]?.manual ?? "", /toolchain matrix/);
});

test("documentation-only changes do not trigger code suites", () => {
	const plan = planAgentChecks(["README.md", ".agents/testing.md"]);
	assert.deepEqual(plan.checks, []);
	assert.deepEqual(plan.manual, []);
});

test("mixed sdk and network files keep focused checks ordered and unrouted files visible", () => {
	const plan = planAgentChecks(["js/core/net-policy.ts", "package.json", "some/unknown.rs"]);
	assert.deepEqual(plan.checks.map((c) => c.id), ["net", "sdk"]);
	assert.deepEqual(plan.unrouted, ["some/unknown.rs"]);
	assert.equal(plan.manual.some((m) => m.id === "sdk"), true);
});

test("snapshot and host-job routes keep kernel validation manual and activate focused tests only when present", () => {
	const missing = planAgentChecks(["js/core/snapshot.ts", "js/core/host-jobs.ts"], { exists: () => false });
	assert.equal(missing.checks.some((c) => c.id === "snapshot"), false);
	assert.equal(missing.checks.some((c) => c.id === "host-jobs"), false);
	assert.equal(missing.manual.some((m) => m.id === "snapshot" && /real-kernel/.test(m.manual ?? "")), true);
	assert.equal(missing.manual.some((m) => m.id === "host-jobs" && /kernel-enabled/.test(m.manual ?? "")), true);

	const present = planAgentChecks(["js/core/snapshot.ts", "js/core/host-jobs.ts"], {
		exists: (file) => file === "test/snapshot-stream.test.ts" || file === "test/host-jobs.test.ts",
	});
	assert.deepEqual(present.checks.filter((c) => c.id === "snapshot" || c.id === "host-jobs").map((c) => [c.id, c.command]), [
		["snapshot", "node --test test/snapshot-stream.test.ts"],
		["host-jobs", "node --test test/host-jobs.test.ts"],
	]);
});

test("storage and migration routes use focused test files without losing manual kernel gaps", () => {
	const plan = planAgentChecks(["js/node/file-overlay-store.ts", "js/node/scan.ts", "js/core/sandbox.ts"], { exists: () => true });
	const commands = new Map(plan.checks.map((c) => [c.id, c.command]));
	assert.match(commands.get("overlay-generations") ?? "", /^node --test test\/overlay-generations\.test\.ts/);
	assert.equal(commands.get("scan"), "node --test test/scan.test.ts");
	assert.equal(commands.get("sandbox"), "node --test test/sandbox.test.ts");
	assert.equal(plan.manual.some((m) => m.id === "overlay-generations" && /data-disk persistence/.test(m.manual ?? "")), true);
});

test("kernel patch and cli changes keep their validation boundaries explicit", () => {
	const plan = planAgentChecks(["js/core/kpatch.ts", "js/cli.ts"]);
	assert.equal(plan.checks.find((c) => c.id === "kpatch")?.command, "pnpm test:kpatch");
	assert.equal(plan.manual.some((m) => m.id === "cli" && /real-kernel CLI smoke/.test(m.manual ?? "")), true);
});

test("host acceleration, snapshot services, shims and workerd probes keep their trust and kernel boundaries explicit", () => {
	const plan = planAgentChecks([
		"js/core/host-fetch.ts",
		"js/core/vsock-services.ts",
		"guest/base/rootfs/usr/lib/kw/shim/fetch",
		"test/workerd-probe.ts",
	], { exists: () => true });
	const commands = new Map(plan.checks.map((c) => [c.id, c.command]));
	assert.equal(commands.get("host-fetch"), "node --test test/host-fetch-command.test.ts test/shim-host-fetch.test.ts");
	assert.equal(commands.get("vsock-services"), "node --test test/vsock-services.test.ts");
	assert.equal(commands.get("guest-shims"), "node --test test/shim-download-retry.test.ts test/shim-mirror-fallback.test.ts");
	assert.equal(plan.manual.some((m) => m.id === "host-fetch" && /trusted escape hatch/.test(m.manual ?? "")), true);
	assert.equal(plan.manual.some((m) => m.id === "vsock-services" && /snapshot\/restore/.test(m.manual ?? "")), true);
	assert.equal(plan.manual.some((m) => m.id === "workerd" && /not part of PR smoke/.test(m.manual ?? "")), true);
});

test("opt-in benchmark harnesses stay measurement-only while focused host checks still run", () => {
	const plan = planAgentChecks(["test/jit-restore-bench.ts", "test/host-fetch-bench.ts", "test/mm-switch-bench.ts"], { exists: () => true });
	const measurement = plan.manual.filter((m) => m.id === "measurement-harness");
	assert.deepEqual(measurement.flatMap((m) => m.files), ["test/host-fetch-bench.ts", "test/mm-switch-bench.ts"]);
	assert.equal(plan.manual.some((m) => m.id === "jit-restore-bench" && /--bench wide/.test(m.manual ?? "")), true);
	assert.equal(plan.checks.find((c) => c.id === "host-fetch")?.command, "node --test test/host-fetch-command.test.ts test/shim-host-fetch.test.ts");
	assert.equal(plan.checks.some((c) => c.command === "node --test test/host-fetch-bench.ts"), false);
});
