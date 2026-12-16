// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Real-kernel host-job integration: a kwcmd invocation waits in the guest
// while its token is launched through one live turn and executed through a
// separate run(token) invocation, as a serverless embedding would do.
//
//   node --test test/host-jobs-kernel.test.ts

import assert from "node:assert/strict";
import test from "node:test";
import { createKernel, HostJobPump } from "../js/node.ts";

test("a real kwcmd host command completes through a separately invoked host job", async (t) => {
	const launched: string[] = [];
	const pump = new HostJobPump({ startJob: (token) => { launched.push(token); } });
	let ran = false;
	const vm = await createKernel({
		log: () => {},
		commands: pump.wrapCommands({
			jobtest: async () => {
				ran = true;
				await new Promise((resolve) => setTimeout(resolve, 5));
				return "hostjob-ok\n";
			},
		}),
	});
	t.after(() => vm.stop({ reason: "test cleanup" }));
	const exec = vm.exec("sh", ["-c", "jobtest; echo rc=$?"]);
	await pump.needed();
	await pump.pump();
	assert.equal(launched.length, 1);
	assert.equal(ran, false, "launching only arranged the job; it did not execute on the kernel's vsock path");
	await pump.run(launched[0]!);
	const result = await exec;
	assert.equal(result.stdout, "hostjob-ok\nrc=0\n");
	assert.equal(result.stderr, "");
	assert.equal(ran, true);
});
