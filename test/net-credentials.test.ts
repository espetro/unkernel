const noAuditEvents = (): NetCredentialAuditEvent[] => [];
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import { credentialInjectBackend, type NetCredentialAuditEvent, type NetCredentialBinding } from "../js/core/net-credentials.ts";
import { declarativePolicyBackend } from "../js/core/net-policy-declarative.ts";
import type { NetBackend, NetConnectionEvents } from "../js/core/net.ts";

const dec = new TextDecoder("latin1");
const until = async (fn: () => boolean, ms = 500) => {
	const end = Date.now() + ms;
	while (!fn()) {
		if (Date.now() > end) throw new Error("condition not reached");
		await new Promise((r) => setTimeout(r, 2));
	}
};

function fakeInner(): { backend: NetBackend; conns: { host: string; port: number; writes: Uint8Array[]; destroyed: boolean; ev: NetConnectionEvents }[]; text(): string } {
	const conns: { host: string; port: number; writes: Uint8Array[]; destroyed: boolean; ev: NetConnectionEvents }[] = [];
	const api = {
		conns,
		backend: {
			connect({ host, port }, ev) {
				const conn = { host, port, writes: [] as Uint8Array[], destroyed: false, ev };
				conns.push(conn);
				queueMicrotask(() => ev.onConnect());
				return {
					write(u8: Uint8Array) { conn.writes.push(u8.slice()); },
					end() {},
					destroy() { conn.destroyed = true; },
					pause() {},
					resume() {},
					get buffered() { return 0; },
				};
			},
			async lookup(name: string) { return name === "api.example.com" ? ["93.184.216.34"] : []; },
		} satisfies NetBackend,
		text() {
			const all = conns.flatMap((c) => c.writes);
			let len = 0;
			for (const u8 of all) len += u8.length;
			const out = new Uint8Array(len);
			let at = 0;
			for (const u8 of all) { out.set(u8, at); at += u8.length; }
			return dec.decode(out);
		},
	};
	return api;
}

const binding = (over: Partial<NetCredentialBinding> = {}): NetCredentialBinding => ({
	name: "api-key",
	match: { hosts: ["api.example.com"], cidrs: ["93.184.216.0/24"], ports: [80], methods: ["GET", "POST"], paths: ["/v1/*"] },
	header: "authorization",
	secretId: "secret-reference",
	placeholder: "{{API_KEY}}",
	template: "Bearer {secret}",
	...over,
});

const make = (inner: NetBackend, events: NetCredentialAuditEvent[], bindings: NetCredentialBinding[] = [binding()]) =>
	credentialInjectBackend(inner, { bindings, secrets: { "secret-reference": "real-secret" }, audit: (e) => events.push(e) });

const connect = (backend: NetBackend, host: string, port: number) => {
	const events: NetConnectionEvents = {
		onConnect() {}, onData() {}, onEnd() {}, onDrain() {}, onClose() {},
	};
	const closeErrs: Error[] = [];
	events.onClose = (e) => { if (e) closeErrs.push(e); };
	return { conn: backend.connect({ host, port }, events), closeErrs };
};

test("a placeholder is replaced only as bytes leave the sandbox, and audit carries no secret", async () => {
	const inner = fakeInner();
	const audits: NetCredentialAuditEvent[] = [];
	const backend = make(inner.backend, audits);
	const { conn } = connect(backend, "93.184.216.34", 80);
	conn.write(new TextEncoder().encode("GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\nContent-Length: 0\r\n\r\n"));
	await until(() => inner.text().includes("real-secret"));
	const text = inner.text();
	assert.match(text, /Authorization: Bearer real-secret/);
	assert.doesNotMatch(text, /{{API_KEY}}/);
	assert.equal(audits.length, 1);
	assert.equal(audits[0]!.outcome, "injected");
	assert.equal(audits[0]!.action, "replace");
	assert.equal(audits[0]!.binding, "api-key");
	assert.equal(JSON.stringify(audits).includes("real-secret"), false);
	assert.equal(JSON.stringify(audits).includes("{{API_KEY}}"), false);
});

test("wrong paths and wrong destinations receive no credential", async () => {
	const inner = fakeInner();
	const audits: NetCredentialAuditEvent[] = [];
	const backend = make(inner.backend, audits);
	const a = connect(backend, "93.184.216.34", 80);
	a.conn.write(new TextEncoder().encode("GET /other HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n"));
	const b = connect(backend, "192.0.2.20", 80);
	b.conn.write(new TextEncoder().encode("GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n"));
	await until(() => inner.conns.length === 2 && inner.conns.every((c) => c.writes.length > 0));
	const text = inner.text();
	assert.equal(text.includes("real-secret"), false);
	assert.equal((text.match(/{{API_KEY}}/g) ?? []).length, 2);
	assert.equal(audits.length, 0);
});

test("endpoint DNS names learned through lookup activate host-scoped bindings", async () => {
	const inner = fakeInner();
	const backend = make(inner.backend, noAuditEvents());
	assert.deepEqual(await backend.lookup("api.example.com"), ["93.184.216.34"]);
	const { conn } = connect(backend, "93.184.216.34", 80);
	conn.write(new TextEncoder().encode("GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n"));
	await until(() => inner.text().includes("real-secret"));
});

test("pipelined requests are scoped independently and a missing credential fails closed", async () => {
	{
		const inner = fakeInner();
		const backend = make(inner.backend, noAuditEvents());
		const { conn } = connect(backend, "93.184.216.34", 80);
		conn.write(new TextEncoder().encode("POST /v1/upload HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\nContent-Length: 3\r\n\r\nabcGET /other HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n"));
		await until(() => inner.text().includes("GET /other"));
		const text = inner.text();
		assert.equal((text.match(/real-secret/g) ?? []).length, 1);
		assert.match(text, /abcGET \/other/);
	}
	{
		const inner = fakeInner();
		const audits: NetCredentialAuditEvent[] = [];
		const backend = credentialInjectBackend(inner.backend, { bindings: [binding()], secrets: {}, audit: (e) => audits.push(e) });
		const { conn, closeErrs } = connect(backend, "93.184.216.34", 80);
		conn.write(new TextEncoder().encode("GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n"));
		await until(() => closeErrs.length === 1);
		assert.equal(inner.text().includes("GET /v1"), false);
		assert.equal(inner.conns[0]!.destroyed, true);
		assert.equal(audits[0]!.outcome, "error");
		assert.equal(JSON.stringify(audits).includes("secret-reference"), false, "audit does not even carry the secret id");
	}
});

test("chunked bodies stream through unchanged and the next pipelined head is still scoped", async () => {
	const inner = fakeInner();
	const backend = make(inner.backend, noAuditEvents());
	const { conn } = connect(backend, "93.184.216.34", 80);
	const first = "POST /v1/upload HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\nTransfer-Encoding: chunked\r\n\r\n";
	const body = "4\r\nabcd\r\n3\r\nxyz\r\n0\r\nX-Trailer: yes\r\n\r\n";
	const second = "GET /other HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n";
	const all = new TextEncoder().encode(first + body + second);
	for (const part of [all.slice(0, 17), all.slice(17, 71), all.slice(71, 120), all.slice(120)]) conn.write(part);
	await until(() => inner.text().includes("GET /other"));
	const text = inner.text();
	assert.match(text, /4\r\nabcd\r\n3\r\nxyz\r\n0\r\nX-Trailer: yes\r\n\r\n/);
	assert.equal((text.match(/real-secret/g) ?? []).length, 1);
});

test("oversized or malformed credential-bearing HTTP heads fail closed", async () => {
	const inner = fakeInner();
	const backend = make(inner.backend, noAuditEvents());
	const { conn, closeErrs } = connect(backend, "93.184.216.34", 80);
	conn.write(new TextEncoder().encode(`GET /v1/x HTTP/1.1\r\nX-Pad: ${"a".repeat(17 * 1024)}\r\n\r\n`));
	await until(() => closeErrs.length === 1);
	assert.match(closeErrs[0]!.message, /head too large/);
	assert.equal(inner.text(), "");
});

test("secrets with header-injection bytes are rejected before anything reaches upstream", async () => {
	const inner = fakeInner();
	const backend = credentialInjectBackend(inner.backend, { bindings: [binding()], secrets: { "secret-reference": "good\r\nX-Evil: yes" } });
	const { conn, closeErrs } = connect(backend, "93.184.216.34", 80);
	conn.write(new TextEncoder().encode("GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n"));
	await until(() => closeErrs.length === 1);
	assert.equal(inner.text(), "");
});

test("a Host that differs from the authorized endpoint receives no credential", async () => {
	const inner = fakeInner();
	const backend = make(inner.backend, noAuditEvents());
	const { conn } = connect(backend, "93.184.216.34", 80);
	conn.write(new TextEncoder().encode("GET /v1/models HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n"));
	await until(() => inner.text().includes("evil.example"));
	assert.equal(inner.text().includes("real-secret"), false);
	assert.match(inner.text(), /{{API_KEY}}/);
});

test("ambiguous request framing fails closed before the body can smuggle a second request", async () => {
	const inner = fakeInner();
	const backend = make(inner.backend, noAuditEvents());
	const { conn, closeErrs } = connect(backend, "93.184.216.34", 80);
	conn.write(new TextEncoder().encode("POST /v1/upload HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"));
	await until(() => closeErrs.length === 1);
	assert.match(closeErrs[0]!.message, /chunked body with Content-Length/);
});

test("the credential adapter composes inside declarative policy: validated DNS pinning still finds the endpoint name", async () => {
	const inner = fakeInner();
	const credential = credentialInjectBackend(inner.backend, { bindings: [binding()], secrets: { "secret-reference": "real-secret" } });
	const policy = declarativePolicyBackend(credential, {
		version: 1,
		defaults: { outbound: "deny", dns: "deny", enforcement: "enforce" },
		rules: [{ name: "api", decision: "allow", match: { transport: "tcp", hosts: ["api.example.com"], ports: [80] } }],
	}, { sniff: {} });
	assert.deepEqual(await policy.lookup("api.example.com"), ["93.184.216.34"]);
	const { conn } = connect(policy, "93.184.216.34", 80);
	conn.write(new TextEncoder().encode("GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {{API_KEY}}\r\n\r\n"));
	await until(() => inner.text().includes("real-secret"));
});
