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
