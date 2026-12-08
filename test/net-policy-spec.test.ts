// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Unit tests for the serializable network policy: fail-closed schema validation,
// deterministic L4/DNS evaluation, guarded DNS answers, audit events and live
// replacement, against a fake inner backend and through NetStack's DNS server.
//
//   node --test test/net-policy-spec.test.ts
import test from "node:test";
import assert from "node:assert/strict";
import { ip4, type NetBackend, type NetConnectionEvents, type NetDatagramEvents } from "../js/core/net.ts";
import {
	NetPolicySpecError,
	compileNetPolicySpec,
	evaluateNetPolicyDns,
	evaluateNetPolicyFlow,
	filterNetPolicyAnswers,
	type NetPolicyAuditEvent,
	type NetPolicySpec,
} from "../js/core/net-policy-spec.ts";
import { declarativePolicyBackend } from "../js/core/net-policy-declarative.ts";
import { buildNet, type DeviceRegistry, type NetBackendSpec } from "../js/core/devices.ts";
import { mkStack, udp, until } from "./net-helpers.ts";


function fakeInner(answers: Record<string, string[]> = {}) {
	const lookups: string[] = [];
	const conns: { host: string; port: number; ev: NetConnectionEvents; destroyed: boolean }[] = [];
	const udps: { host: string; port: number; ev: NetDatagramEvents }[] = [];
	const backend: NetBackend = {
		connect({ host, port }, ev) {
			const conn = { host, port, ev, destroyed: false };
			conns.push(conn);
			queueMicrotask(() => ev.onConnect());
			return { write() {}, end() {}, destroy() { conn.destroyed = true; }, pause() {}, resume() {}, buffered: 0 };
		},
		udp({ host, port }, ev) {
			udps.push({ host, port, ev });
			return { send() {}, close() {} };
		},
		lookup: async (name) => {
			lookups.push(name);
			if (answers[name]) return answers[name]!;
			throw Object.assign(new Error("nx"), { code: "ENOTFOUND" });
		},
	};
	return { backend, lookups, conns, udps };
}

function connect(backend: NetBackend, host: string, port: number) {
	const events: string[] = [];
	let closeErr: Error | null | undefined;
	const h = backend.connect({ host, port }, {
		onConnect: () => events.push("connect"),
		onData() {},
		onEnd() {},
		onDrain() {},
		onClose: (err) => { events.push("close"); closeErr = err; },
	});
	return { h, events, closeErr: () => closeErr };
}

const baseSpec = (rules: NetPolicySpec["rules"]): NetPolicySpec => ({
	version: 1,
	metadata: { name: "test-policy" },
	defaults: { outbound: "deny", dns: "deny", enforcement: "enforce" },
	rules,
});

test("schema validation is fail closed, with stable paths and canonical fingerprints", () => {
	const valid = compileNetPolicySpec(baseSpec([{ name: "api", match: { hosts: ["API.example.com."], ports: [443, 443], transport: "tcp" }, decision: "allow" }]));
	assert.equal(valid.rules[0]!.hosts[0], "api.example.com");
	assert.deepEqual(valid.rules[0]!.ports, [443]);
	assert.equal(valid.defaults.outbound, "deny");
	assert.equal(valid.guards.privateIPv4, "deny");

	assert.throws(() => compileNetPolicySpec({ version: 1, surprise: true }), (e) => e instanceof NetPolicySpecError && (e as NetPolicySpecError).path === "$.surprise");
	assert.throws(() => compileNetPolicySpec({ version: 2 }), /version/);
	assert.throws(() => compileNetPolicySpec({ version: 1, rules: null }), /rules/);
	assert.throws(() => compileNetPolicySpec({ version: 1, rules: [{ name: "x", match: {} }] }), /decision/);
	assert.throws(() => compileNetPolicySpec({ version: 1, rules: [{ name: "x", decision: "allow", match: { cidrs: ["10.0.0.1/8"] } }] }), /host bits/);
	assert.throws(() => compileNetPolicySpec({ version: 1, rules: [{ name: "x", decision: "allow", match: { hosts: ["bad*host"] } }] }), /wildcard/);
	assert.throws(() => compileNetPolicySpec({ version: 1, rules: [{ name: "x", decision: "allow", match: { hosts: [] } }] }), /at least one/);
	assert.throws(() => compileNetPolicySpec({ version: 1, rules: [{ name: "x", decision: "allow" }, { name: "x", decision: "deny" }] }), /duplicate rule name/);

	const a = compileNetPolicySpec({
		version: 1,
		defaults: { outbound: "deny", dns: "deny" },
		rules: [{ name: "api", decision: "allow", match: { hosts: ["b.example.com", "a.example.com"], ports: [443, 80] } }],
	});
	const b = compileNetPolicySpec({
		rules: [{ match: { ports: [80, 443], hosts: ["a.example.com", "b.example.com"] }, decision: "allow", name: "api" }],
		defaults: { dns: "deny", outbound: "deny" },
		version: 1,
	});
	assert.equal(a.fingerprint, b.fingerprint, "key order and unordered matcher order do not change identity");
	assert.notEqual(compileNetPolicySpec(baseSpec([])).fingerprint, a.fingerprint);
});

test("flow evaluation: first match wins, wildcards, CIDRs, guards, direct-IP bypass and by-name pinning", () => {
	const spec = compileNetPolicySpec({
		version: 1,
		defaults: { outbound: "deny", dns: "deny" },
		rules: [
			{ name: "deny-cdn", decision: "deny", match: { hosts: ["denied.example.com"] }, reason: "denied-by-test" },
			{ name: "api", decision: "allow", match: { transport: "tcp", hosts: ["api.example.com", "*.svc.example.com"], ports: [443] } },
			{ name: "cidr", decision: "allow", match: { cidrs: ["192.0.2.0/24"], ports: [22] } },
			{ name: "broad", decision: "allow", match: {} },
		],
	});
	const api = evaluateNetPolicyFlow(spec, { transport: "tcp", host: "192.0.2.10", port: 443, protocol: "tls", name: "api.example.com" });
	assert.equal(api.decision, "allow");
	assert.equal(api.rule, "api");
	assert.equal(api.connectHost, "api.example.com");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "tcp", host: "192.0.2.10", port: 443, name: "x.svc.example.com" }).decision, "allow");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "tcp", host: "192.0.2.10", port: 443, name: "svc.example.com" }).rule, "broad", "*.svc does not match the apex");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "tcp", host: "192.0.2.10", port: 443, name: "denied.example.com" }).reason, "denied-by-test");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "udp", host: "192.0.2.10", port: 443, dnsName: "api.example.com" }).rule, "broad", "the API rule is TCP-only");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "tcp", host: "192.0.2.10", port: 22 }).rule, "cidr");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "tcp", host: "192.0.2.10", port: 443 }).rule, "broad", "without a name, hostname rules do not match a direct IP");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "tcp", host: "10.1.2.3", port: 443 }).reason, "guard-private-ipv4", "guards precede even a broad allow");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "tcp", host: "0.0.0.0", port: 443 }).reason, "guard-loopback", "this-host address space cannot become a loopback SSRF alias");
	assert.equal(evaluateNetPolicyFlow(spec, { transport: "tcp", host: "169.254.169.254", port: 80 }).reason, "guard-metadata-endpoint");

	const loose = compileNetPolicySpec({ version: 1, defaults: { outbound: "deny", dns: "deny", enforcement: "audit" }, guards: { privateIPv4: "allow", loopback: "allow", linkLocal: "allow", multicast: "allow", metadataEndpoints: "allow" } });
	assert.deepEqual(filterNetPolicyAnswers(loose, ["10.0.0.1", "192.0.2.1"]), ["10.0.0.1", "192.0.2.1"]);
});

test("DNS evaluation: host rules permit prerequisite lookups; unmatched names follow the DNS default", () => {
	const spec = compileNetPolicySpec(baseSpec([
		{ name: "api", decision: "allow", match: { hosts: ["api.example.com"], ports: [443], transport: "tcp" } },
		{ name: "denied", decision: "deny", match: { hosts: ["bad.example.com"] } },
	]));
	assert.equal(evaluateNetPolicyDns(spec, "API.example.com.").decision, "allow");
	assert.equal(evaluateNetPolicyDns(spec, "bad.example.com").decision, "deny");
	assert.equal(evaluateNetPolicyDns(spec, "other.example.com").reason, "default-dns-deny");
	assert.deepEqual(filterNetPolicyAnswers(spec, ["93.184.216.34", "10.0.0.8", "127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.169.254"]), ["93.184.216.34"]);
});

test("declarative backend denies DNS before resolution, filters guarded answers and audits generation/fingerprint", async () => {
	const inner = fakeInner({
		"api.example.com": ["93.184.216.34"],
		"mixed.example.com": ["10.0.0.8", "93.184.216.35"],
		"private.example.com": ["10.0.0.8"],
	});
	const events: NetPolicyAuditEvent[] = [];
	const spec = baseSpec([
		{ name: "api", decision: "allow", match: { hosts: ["api.example.com"], ports: [443], transport: "tcp" } },
		{ name: "mixed", decision: "allow", match: { hosts: ["mixed.example.com"] } },
		{ name: "private", decision: "allow", match: { hosts: ["private.example.com"] } },
	]);
	const pb = declarativePolicyBackend(inner.backend, spec, { audit: (e) => events.push(e), sniff: {} });
	assert.equal(pb.generation, 1);
	assert.equal(events[0]!.kind, "policy-load");
	assert.equal(events[0]!.policy.generation, 1);
	assert.ok(events[0]!.policy.fingerprint);

	assert.deepEqual(await pb.lookup("API.example.com."), ["93.184.216.34"]);
	assert.deepEqual(inner.lookups, ["api.example.com"]);
	await assert.rejects(pb.lookup("unlisted.example.com"), { code: "ENOTFOUND" });
	assert.equal(inner.lookups.length, 1, "a denied question never reaches the resolver");
	assert.deepEqual(await pb.lookup("mixed.example.com"), ["93.184.216.35"]);
	await assert.rejects(pb.lookup("private.example.com"), /filtered all DNS answers/);

	const dnsEvents = events.filter((e) => e.kind === "dns");
	assert.deepEqual(dnsEvents.map((e) => `${e.name}:${e.outcome}`), [
		"api.example.com:allowed",
		"unlisted.example.com:denied",
		"mixed.example.com:allowed",
		"private.example.com:denied",
	]);
	assert.equal(dnsEvents[2]!.answers, 2);
	assert.equal(dnsEvents[2]!.filteredAnswers, 1);
	assert.deepEqual([...new Set(dnsEvents.map((e) => e.policy.generation))], [1]);
	assert.deepEqual(events.map((e) => e.seq), events.map((_, i) => i + 1), "strictly ordered audit sequence");
});

test("looked-up names authorize later flows and are pinned to the authorized name; direct IPs stay denied", async () => {
	const inner = fakeInner({ "api.example.com": ["93.184.216.34"] });
	const events: NetPolicyAuditEvent[] = [];
	const pb = declarativePolicyBackend(inner.backend, baseSpec([
		{ name: "api", decision: "allow", match: { hosts: ["api.example.com"], ports: [443], transport: "tcp" } },
	]), { audit: (e) => events.push(e), sniff: {} });
	const [ip] = await pb.lookup("api.example.com");
	const ok = connect(pb, ip!, 443);
	await until(() => inner.conns.length === 1);
	assert.equal(inner.conns[0]!.host, "93.184.216.34", "the authorized name is resolved and pinned to a validated answer");
	assert.deepEqual(ok.events, ["connect"]);
	const denied = connect(pb, "192.0.2.99", 443);
	await until(() => denied.closeErr() !== undefined);
	assert.equal(inner.conns.length, 1);
	const cev = events.filter((e) => e.kind === "connect");
	assert.equal(cev[0]!.dnsName, "api.example.com");
	assert.equal(cev[0]!.rule, "api");
	assert.equal(cev[0]!.outcome, "allowed");
	assert.equal(cev[1]!.outcome, "denied");
	assert.equal(cev[1]!.reason, "default-deny");
});


test("a sniffed host cannot bypass SSRF guards or differ from the DNS name without an explicit override", async () => {
	const inner = fakeInner({
		"api.example.com": ["93.184.216.34"],
		"internal.example.com": ["10.0.0.8"],
	});
	const events: NetPolicyAuditEvent[] = [];
	const pb = declarativePolicyBackend(inner.backend, baseSpec([
		{ name: "api", decision: "allow", match: { hosts: ["api.example.com"] } },
		{ name: "internal", decision: "allow", match: { hosts: ["internal.example.com"] } },
	]), { audit: (e) => events.push(e) });
	const enc = new TextEncoder();
	const hostHello = (host: string) => enc.encode(`GET / HTTP/1.1\r\nHost: ${host}\r\n\r\n`);

	const ssrf = connect(pb, "192.0.2.99", 80);
	await new Promise((r) => setTimeout(r, 0));
	ssrf.h.write(hostHello("internal.example.com"));
	await until(() => ssrf.closeErr() !== undefined);
	assert.equal(inner.conns.length, 0, "the authorized name's private answer is never connected");
	assert.equal(events.find((e) => e.kind === "connect")!.reason, "guard-filtered-all-answers");

	const [ip] = await pb.lookup("api.example.com");
	const mismatch = connect(pb, ip!, 80);
	await new Promise((r) => setTimeout(r, 0));
	mismatch.h.write(hostHello("internal.example.com"));
	await until(() => mismatch.closeErr() !== undefined);
	assert.equal(inner.conns.length, 0);
	assert.equal(events.filter((e) => e.kind === "connect").at(-1)!.reason, "guard-name-mismatch");

	const loose = declarativePolicyBackend(inner.backend, {
		...baseSpec([{ name: "internal", decision: "allow", match: { hosts: ["internal.example.com"] } }]),
		guards: { nameMismatch: "allow", privateIPv4: "allow" },
	}, { sniff: {} });
	// With both guards explicitly relaxed the schema still evaluates deterministically;
	// the secure defaults above are what protect a normal policy.
	assert.equal(compileNetPolicySpec({
		...baseSpec([]),
		guards: { nameMismatch: "allow", privateIPv4: "allow" },
	}).guards.nameMismatch, "allow");
	loose.close();
	pb.close();
});

test("audit enforcement records a deny decision but allows the flow", async () => {
	const inner = fakeInner({ "anything.example.com": ["93.184.216.34"] });
	const events: NetPolicyAuditEvent[] = [];
	const pb = declarativePolicyBackend(inner.backend, {
		version: 1,
		defaults: { outbound: "deny", dns: "deny", enforcement: "audit" },
	}, { audit: (e) => events.push(e), sniff: {} });
	assert.deepEqual(await pb.lookup("anything.example.com"), ["93.184.216.34"]);
	connect(pb, "192.0.2.20", 25);
	await until(() => inner.conns.length === 1);
	assert.equal(events.find((e) => e.kind === "dns")!.decision, "deny");
	assert.equal(events.find((e) => e.kind === "dns")!.outcome, "allowed");
	assert.equal(events.find((e) => e.kind === "connect")!.enforcement, "audit");
	assert.equal(events.find((e) => e.kind === "connect")!.outcome, "allowed");
});

test("UDP flows use the same ordered L4 policy and audit kind", async () => {
	const inner = fakeInner();
	const events: NetPolicyAuditEvent[] = [];
	const pb = declarativePolicyBackend(inner.backend, baseSpec([
		{ name: "ntp", decision: "allow", match: { transport: "udp", cidrs: ["192.0.2.0/24"], ports: [123] } },
	]), { audit: (e) => events.push(e) });
	pb.udp!({ host: "192.0.2.10", port: 123 }, { onMessage() {}, onClose() {} });
	await until(() => inner.udps.length === 1);
	const denied = await new Promise<Error | null>((res) => pb.udp!({ host: "192.0.2.10", port: 53 }, { onMessage() {}, onClose: res }));
	assert.equal((denied as Error & { code?: string }).code, "ECONNREFUSED");
	assert.deepEqual(events.filter((e) => e.kind === "udp").map((e) => `${e.rule ?? "default"}:${e.outcome}`), ["ntp:allowed", "default:denied"]);
});

test("update replaces future decisions with a new generation/fingerprint and emits policy-load", async () => {
	const inner = fakeInner({ "new.example.com": ["93.184.216.34"] });
	const events: NetPolicyAuditEvent[] = [];
	const pb = declarativePolicyBackend(inner.backend, baseSpec([]), { audit: (e) => events.push(e) });
	await assert.rejects(pb.lookup("new.example.com"), { code: "ENOTFOUND" });
	const before = pb.fingerprint;
	const updated = pb.update(baseSpec([{ name: "new", decision: "allow", match: { hosts: ["new.example.com"] } }]));
	assert.equal(updated.generation, 2);
	assert.notEqual(updated.fingerprint, before);
	assert.deepEqual(await pb.lookup("new.example.com"), ["93.184.216.34"]);
	assert.equal(events.filter((e) => e.kind === "policy-load").length, 2);
	assert.equal(events.at(-1)!.policy.generation, 2);
	assert.throws(() => pb.update({ version: 1, rules: [{ name: "broken" }] }), NetPolicySpecError);
	assert.equal(pb.generation, 2, "a rejected replacement leaves the active policy unchanged");
});



test("update can pin existing flows or terminate ones the replacement denies", async () => {
	const spec = baseSpec([{ name: "direct", decision: "allow", match: { cidrs: ["192.0.2.0/24"], ports: [22] } }]);
	{
		const inner = fakeInner();
		const pb = declarativePolicyBackend(inner.backend, spec, { sniff: {} });
		const flow = connect(pb, "192.0.2.20", 22);
		await until(() => inner.conns.length === 1);
		pb.update(baseSpec([]));
		await new Promise((r) => setTimeout(r, 20));
		assert.equal(flow.closeErr(), undefined, "pin is the default");
		assert.equal(inner.conns[0]!.destroyed, false);
		flow.h.destroy();
		pb.close();
	}
	{
		const events: NetPolicyAuditEvent[] = [];
		const inner = fakeInner();
		const pb = declarativePolicyBackend(inner.backend, spec, { sniff: {}, audit: (e) => events.push(e) });
		const flow = connect(pb, "192.0.2.20", 22);
		await until(() => inner.conns.length === 1);
		pb.update(baseSpec([]), { existing: "terminate-disallowed" });
		await until(() => flow.closeErr() !== undefined);
		assert.equal(inner.conns[0]!.destroyed, true);
		const last = events.filter((e) => e.kind === "connect").at(-1)!;
		assert.equal(last.outcome, "denied");
		assert.equal(last.reason, "policy-update:default-deny");
		assert.equal(last.policy.generation, 2);
		assert.throws(() => pb.update(spec, { existing: "bad" as never }), /update.existing/);
		pb.close();
	}
});

test("buildNet applies a serializable policy from the worker-compatible spec and reports audit through the context", async () => {
	const inner = fakeInner({ "api.example.com": ["93.184.216.34"] });
	const audits: NetPolicyAuditEvent[] = [];
	const registry: DeviceRegistry = {
		disks: {},
		backends: {
			wisp: (_spec: Extract<NetBackendSpec, { kind: "wisp" }>) => inner.backend,
		} as DeviceRegistry["backends"],
	};
	const stack = buildNet({
		kind: "net",
		backend: { kind: "wisp", servers: "ws://unused.test" },
		policy: baseSpec([{ name: "api", decision: "allow", match: { hosts: ["api.example.com"] } }]),
	}, registry, {
		module: undefined as unknown as WebAssembly.Module,
		log() {},
		onDiskError() {},
		onNetPolicyAudit: (e) => audits.push(e),
	});
	assert.ok(stack);
	const q = (name: string, id: number) => {
		const parts = name.split(".").flatMap((l) => [l.length, ...new TextEncoder().encode(l)]);
		return Uint8Array.from([id >> 8, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...parts, 0, 0, 1, 0, 1]);
	};
	const out: { payload: Uint8Array; dv: DataView }[] = [];
	stack!.output = (f) => out.push({ payload: f, dv: new DataView(f.buffer, f.byteOffset, f.byteLength) });
	stack!.send(udp(5353, ip4("10.0.2.3"), 53, q("unlisted.example.com", 8)));
	await until(() => out.length === 1);
	assert.equal(inner.lookups.length, 0);
	assert.equal(audits.find((e) => e.kind === "dns")?.outcome, "denied");
	stack!.close();
});

test("through NetStack DNS: an unlisted name is NXDOMAIN without touching the inner resolver", async () => {
	const inner = fakeInner({ "api.example.com": ["93.184.216.34"] });
	const pb = declarativePolicyBackend(inner.backend, baseSpec([
		{ name: "api", decision: "allow", match: { hosts: ["api.example.com"] } },
	]), { sniff: {} });
	const { stack, out } = mkStack(pb);
	const q = (name: string, id: number) => {
		const parts = name.split(".").flatMap((l) => [l.length, ...new TextEncoder().encode(l)]);
		return Uint8Array.from([id >> 8, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, ...parts, 0, 0, 1, 0, 1]);
	};
	stack.send(udp(5353, ip4("10.0.2.3"), 53, q("api.example.com", 7)));
	stack.send(udp(5353, ip4("10.0.2.3"), 53, q("unlisted.example.com", 8)));
	await until(() => out.length === 2);
	const byId = Object.fromEntries(out.map((r) => [r.dv.getUint16(42), r]));
	assert.equal(byId[7]!.payload[3]! & 15, 0);
	assert.equal(byId[8]!.payload[3]! & 15, 3);
	assert.deepEqual(inner.lookups, ["api.example.com"], "DNS exfiltration does not reach the resolver");
	stack.close();
});
