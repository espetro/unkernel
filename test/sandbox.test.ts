// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Contract tests for the sandbox fallback SPI: explicit placement, no hidden
// remote fallback, capability failures, audit shape and the local unkernel
// adapter's argument/close mapping.
//
//   node --test test/sandbox.test.ts

import assert from "node:assert/strict";
import test from "node:test";
import {
	ManualSandboxProvider,
	MemorySandboxInstance,
	SANDBOX_CAPABILITY,
	SandboxClosedError,
	SandboxPlacementError,
	SandboxRouter,
	SandboxUnsupportedError,
	UnkernelSandboxProvider,
	type SandboxAuditEvent,
	type SandboxInstance,
} from "../js/core/sandbox.ts";

function memoryProvider(name: string, remote: boolean, capabilities: readonly string[], instances: MemorySandboxInstance[] = []) {
	return new ManualSandboxProvider({
		name,
		remote,
		capabilities,
		start: () => {
			const instance = new MemorySandboxInstance(`${name}-${instances.length + 1}`, capabilities, { stdout: "ok\n" });
			instances.push(instance);
			return instance;
		},
	});
}

const execCaps = [SANDBOX_CAPABILITY.Exec, SANDBOX_CAPABILITY.LinuxAarch64];

test("auto placement uses the first capable local provider and audits evidence", async () => {
	const localInstances: MemorySandboxInstance[] = [];
	const remoteInstances: MemorySandboxInstance[] = [];
	const events: SandboxAuditEvent[] = [];
	const router = new SandboxRouter({
		providers: [
			memoryProvider("local", false, execCaps, localInstances),
			memoryProvider("remote", true, [SANDBOX_CAPABILITY.Exec, SANDBOX_CAPABILITY.LinuxX86_64], remoteInstances),
		],
		onEvent: (event) => events.push(event),
	});
	const sandbox = await router.start({ requiredCapabilities: [SANDBOX_CAPABILITY.Exec], evidence: ["UKSCAN002"], reason: "fixture" });
	assert.equal(sandbox.placement.backend, "local");
	assert.equal(sandbox.placement.remote, false);
	assert.equal(localInstances.length, 1);
	assert.equal(remoteInstances.length, 0);
	const result = await sandbox.exec({ file: "/bin/echo", args: ["ok"] });
	assert.equal(result.backend, "local");
	assert.equal(result.stdout, "ok\n");
	assert.equal(result.exitCode, 0);
	assert.equal(events[0]?.type, "placement");
	assert.deepEqual(events[0]?.evidence, ["UKSCAN002"]);
	const execEvent = events.find((event) => event.operation === "exec");
	assert.equal(execEvent?.status, "ok");
	assert.equal(execEvent?.outputBytes, 3);
	assert.ok(!("file" in (execEvent ?? {})), "audit must not carry command text");
});

test("automatic remote fallback is refused unless explicitly allowed", async () => {
	const events: SandboxAuditEvent[] = [];
	const router = new SandboxRouter({
		providers: [memoryProvider("remote", true, [SANDBOX_CAPABILITY.Exec, SANDBOX_CAPABILITY.LinuxX86_64])],
		onEvent: (event) => events.push(event),
	});
	await assert.rejects(
		router.start({ requiredCapabilities: [SANDBOX_CAPABILITY.Exec], architecture: "x86_64", evidence: ["UKSCAN001"] }),
		(error: unknown) => {
			assert.ok(error instanceof SandboxPlacementError);
			assert.equal(error.attempts[0]?.skipped, "remote fallback requires allowRemoteFallback");
			return true;
		},
	);
	assert.equal(events.at(-1)?.type, "placement_failed");
	const sandbox = await router.start({ requiredCapabilities: [SANDBOX_CAPABILITY.Exec], architecture: "x86_64", allowRemoteFallback: true, evidence: ["UKSCAN001"] });
	assert.equal(sandbox.placement.backend, "remote");
	assert.equal(sandbox.placement.remote, true);
	assert.equal(sandbox.placement.reason, "automatic remote fallback");
});

test("explicit remote and exact backend placement do not need fallback permission", async () => {
	const router = new SandboxRouter({
		providers: [
			memoryProvider("local", false, execCaps),
			memoryProvider("remote", true, [SANDBOX_CAPABILITY.Exec, SANDBOX_CAPABILITY.LinuxX86_64]),
		],
	});
	const remote = await router.start({ placement: "remote", requiredCapabilities: [SANDBOX_CAPABILITY.Exec] });
	assert.equal(remote.placement.backend, "remote");
	const exact = await router.start({ backend: "local", requiredCapabilities: [SANDBOX_CAPABILITY.Exec] });
	assert.equal(exact.placement.backend, "local");
	assert.equal(exact.placement.reason, "explicit backend");
});

test("missing capabilities produce deterministic placement attempts", async () => {
	const router = new SandboxRouter({ providers: [memoryProvider("local", false, execCaps)] });
	await assert.rejects(
		router.start({ requiredCapabilities: [SANDBOX_CAPABILITY.NetworkInbound], placement: "local" }),
		(error: unknown) => {
			assert.ok(error instanceof SandboxPlacementError);
			assert.deepEqual(error.attempts[0]?.missingCapabilities, [SANDBOX_CAPABILITY.NetworkInbound]);
			return true;
		},
	);
});

test("unsupported operations fail before dispatch and are audited without contents", async () => {
	const events: SandboxAuditEvent[] = [];
	const router = new SandboxRouter({ providers: [memoryProvider("local", false, execCaps)], onEvent: (event) => events.push(event) });
	const sandbox = await router.start();
	await assert.rejects(sandbox.readFile("/secret"), SandboxUnsupportedError);
	const event = events.find((x) => x.operation === "file.read");
	assert.equal(event?.status, "unsupported");
	assert.equal(event?.code, "SANDBOX_UNSUPPORTED");
	assert.ok(!event?.message?.includes("/secret"), "audit must not carry paths");
});

test("file and snapshot capabilities round-trip through the same facade", async () => {
	const caps = [...execCaps, SANDBOX_CAPABILITY.ReadFile, SANDBOX_CAPABILITY.WriteFile, SANDBOX_CAPABILITY.Snapshot];
	const router = new SandboxRouter({ providers: [memoryProvider("local", false, caps)] });
	const sandbox = await router.start({ requiredCapabilities: caps });
	await sandbox.writeFile("/tmp/a", "hello");
	assert.equal(new TextDecoder().decode(await sandbox.readFile("/tmp/a")), "hello");
	const snap = await sandbox.snapshot();
	assert.equal(snap.schemaVersion, 1);
	assert.equal(snap.backend, "local");
	assert.equal(snap.sandboxId, sandbox.id);
	assert.equal(snap.bytes, 5);
});

test("closed sandboxes reject later operations deterministically and close is idempotent", async () => {
	const router = new SandboxRouter({ providers: [memoryProvider("local", false, execCaps)] });
	const sandbox = await router.start();
	await sandbox.close();
	await sandbox.close();
	await assert.rejects(sandbox.exec({ file: "/bin/true" }), SandboxClosedError);
});

test("the unkernel provider maps exec arguments and closes the kernel", async () => {
	const calls: Array<{ file: string; args?: readonly string[]; opts?: Record<string, unknown> }> = [];
	const stops: Array<{ code?: number; reason?: string } | undefined> = [];
	const kernel = {
		exec: async (file: string, args?: readonly string[], opts?: Record<string, unknown>) => {
			calls.push({ file, args, opts });
			return { exitCode: 7, signal: null, stdout: "out", stderr: "err" };
		},
		stop: async (res?: { code?: number; reason?: string }) => {
			stops.push(res);
		},
	};
	const router = new SandboxRouter({ providers: [new UnkernelSandboxProvider({ startKernel: () => kernel })] });
	const sandbox = await router.start({ requiredCapabilities: [SANDBOX_CAPABILITY.Exec], architecture: "aarch64" });
	const result = await sandbox.exec({ file: "/bin/tool", args: ["x"], cwd: "/tmp", env: { A: "1" }, user: "root", input: "in", maxOutputBytes: 128 });
	assert.deepEqual(calls, [{ file: "/bin/tool", args: ["x"], opts: { cwd: "/tmp", env: { A: "1" }, user: "root", input: "in", maxBuffer: 128 } }]);
	assert.equal(result.exitCode, 7);
	assert.equal(result.stdout, "out");
	await sandbox.close();
	assert.deepEqual(stops, [{ code: 0, reason: "sandbox closed" }]);
});


test("a provider that overstates its instance capabilities fails placement deterministically", async () => {
	const lying = new ManualSandboxProvider({
		name: "lying",
		capabilities: [SANDBOX_CAPABILITY.Exec, SANDBOX_CAPABILITY.ReadFile],
		start: () => new MemorySandboxInstance("lying-1", [SANDBOX_CAPABILITY.Exec]),
	});
	const router = new SandboxRouter({ providers: [lying] });
	await assert.rejects(
		router.start({ requiredCapabilities: [SANDBOX_CAPABILITY.ReadFile] }),
		(error: unknown) => {
			assert.ok(error instanceof SandboxPlacementError);
			assert.match(String(error.attempts[0]?.message), /missing file\.read/);
			return true;
		},
	);
});

test("provider metadata is validated", () => {
	assert.throws(() => new SandboxRouter({ providers: [memoryProvider("x", false, ["bad capability space"])] }), TypeError);
	assert.throws(() => new SandboxRouter({ providers: [memoryProvider("x", false, execCaps), memoryProvider("x", true, execCaps)] }), TypeError);
});

test("audit observer failure does not change execution behavior", async () => {
	const router = new SandboxRouter({
		providers: [memoryProvider("local", false, execCaps)],
		onEvent: () => {
			throw new Error("observer failed");
		},
	});
	const sandbox = await router.start();
	assert.equal((await sandbox.exec({ file: "/bin/true" })).exitCode, 0);
});

test("a failing local start falls back remotely only when allowed", async () => {
	let localStarts = 0;
	const failingLocal = new ManualSandboxProvider({
		name: "local",
		capabilities: execCaps,
		start: () => {
			localStarts++;
			throw new Error("local boot failed");
		},
	});
	const router = new SandboxRouter({ providers: [failingLocal, memoryProvider("remote", true, execCaps)] });
	await assert.rejects(router.start(), SandboxPlacementError);
	assert.equal(localStarts, 1);
	const sandbox = await router.start({ allowRemoteFallback: true });
	assert.equal(sandbox.placement.backend, "remote");
});

test("the facade type stays minimal and instances do not need kernel-specific types", async () => {
	const instance: SandboxInstance = new MemorySandboxInstance("contract", execCaps);
	assert.deepEqual([...instance.capabilities()], execCaps);
	assert.equal((await instance.exec({ file: "/bin/true" })).exitCode, 0);
});
