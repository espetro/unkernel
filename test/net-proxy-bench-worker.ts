// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// net-proxy-bench.ts's worker: serve an echo NetBackend.
import { parentPort } from "node:worker_threads";
import { serveNetBackend, type NetProxyCommand } from "../js/core/net-proxy.ts";
import type { NetBackend, NetConnectionEvents } from "../js/core/net.ts";

const echo = (ev: NetConnectionEvents) => ({
	write(data: Uint8Array) { ev.onData(data); },
	end() { ev.onEnd(); },
	destroy() { ev.onClose(null); },
	pause() {},
	resume() {},
	get buffered() { return 0; },
});

const backend: NetBackend = {
	connect(_addr, ev) {
		queueMicrotask(() => ev.onConnect());
		return echo(ev);
	},
	lookup: async (name) => [name],
	close() {},
};

const server = serveNetBackend(backend, (event, transfer) => parentPort!.postMessage(event, transfer));
parentPort!.on("message", (command: NetProxyCommand) => server.handle(command));
parentPort!.on("close", () => server.close());
