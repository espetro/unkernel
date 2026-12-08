// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// A serializable offline network backend: the NetStack and its guest-visible
// device exist, but every external operation fails deterministically. This
// is for privacy/offline execution and for restoring a snapshot that had a
// network device when no network backend should be available.

import type { NetBackend } from "./net.ts";

const tcpError = () => Object.assign(new Error("network is offline"), { code: "ECONNREFUSED" });
const udpError = () => Object.assign(new Error("network is offline"), { code: "EHOSTUNREACH" });

/** A NetBackend whose TCP, UDP, DNS and ping operations all fail closed without touching a host network API. */
export function offlineBackend(): NetBackend {
	return {
		connect(_addr, ev) {
			queueMicrotask(() => ev.onClose(tcpError()));
			return {
				write() {},
				end() {},
				destroy() {},
				pause() {},
				resume() {},
				get buffered() { return 0; },
			};
		},
		udp(_addr, ev) {
			queueMicrotask(() => ev.onClose(udpError()));
			return { send() {}, close() {} };
		},
		lookup(name) {
			return Promise.reject(Object.assign(new Error(`network is offline; cannot resolve ${name}`), { code: "EAI_AGAIN" }));
		},
		close() {},
	};
}
