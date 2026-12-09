// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
import test from "node:test";
import assert from "node:assert/strict";
import { netHttpAuditEventToOcsf, netPolicyAuditEventToOcsf, netPolicyAuditEventToOcsfEvents, ocsfNetHttpAuditSink, ocsfNetPolicyAuditSink, type NetPolicyOcsfEvent } from "../js/core/net-policy-ocsf.ts";
import type { NetPolicyAuditEvent } from "../js/core/net-policy-spec.ts";

const policy = { fingerprint: "abc123", generation: 7, name: "agent" };
const audit = (event: Partial<NetPolicyAuditEvent> & Pick<NetPolicyAuditEvent, "kind">): NetPolicyAuditEvent => ({
	v: 1,
	seq: 42,
	at: 1775000000000,
	policy,
	...event,
} as NetPolicyAuditEvent);

test("connect decisions map to OCSF Network Activity with action, disposition, endpoint and policy generation", () => {
	const mapped = netPolicyAuditEventToOcsf(audit({
		kind: "connect",
		outcome: "denied",
		decision: "deny",
		enforcement: "enforce",
		reason: "default-deny",
		transport: "tcp",
		host: "93.184.216.34",
		port: 443,
		name: "example.com",
		protocol: "tls",
		targetHost: "93.184.216.34",
	}), { sandboxUid: "sandbox-1", productVersion: "0.0.0-test", correlationUid: "trace-1" })!;
	assert.equal(mapped.class_uid, 4001);
	assert.equal(mapped.class_name, "Network Activity");
	assert.equal(mapped.category_uid, 4);
	assert.equal(mapped.activity_id, 1);
	assert.equal(mapped.activity_name, "Open");
	assert.equal(mapped.type_uid, 400101);
	assert.equal(mapped.time, 1775000000000);
	assert.equal(mapped.severity_id, 3);
	assert.equal(mapped.severity, "Medium");
	assert.equal(mapped.action_id, 2);
	assert.equal(mapped.action, "Denied");
	assert.equal(mapped.disposition_id, 2);
	assert.equal(mapped.disposition, "Blocked");
	assert.equal(mapped.status_id, 2);
	assert.equal(mapped.status, "Failure");
	assert.deepEqual(mapped.dst_endpoint, { domain: "example.com", ip: "93.184.216.34", port: 443 });
	assert.deepEqual(mapped.connection_info, { protocol_name: "tcp", protocol_num: 6, protocol_ver_id: 4, direction_id: 2, direction: "Outbound" });
	assert.deepEqual(mapped.firewall_rule, { name: "default", type: "unkernel-declarative", version: "7" });
	const metadata = mapped.metadata as Record<string, unknown>;
	assert.equal(metadata.version, "1.8.0");
	assert.equal(metadata.uid, "sandbox-1:abc123:42");
	assert.equal(metadata.correlation_uid, "trace-1");
	assert.deepEqual(metadata.product, { name: "unkernel", vendor_name: "unkernel", version: "0.0.0-test" });
	const unmapped = (mapped.unmapped as Record<string, unknown>).unkernel as Record<string, unknown>;
	assert.equal(unmapped.seq, 42);
	assert.equal(unmapped.reason, "default-deny");
	assert.equal(unmapped.targetHost, "93.184.216.34");
});

test("audit-mode denials are allowed/logged rather than blocked; DNS decisions map to DNS Activity", () => {
	const mapped = netPolicyAuditEventToOcsf(audit({
		kind: "dns",
		outcome: "allowed",
		decision: "deny",
		enforcement: "audit",
		reason: "default-deny",
		name: "unlisted.example",
		answers: 2,
		filteredAnswers: 1,
	}))!;
	assert.equal(mapped.class_uid, 4003);
	assert.equal(mapped.class_name, "DNS Activity");
	assert.equal(mapped.type_uid, 400306);
	assert.equal(mapped.activity_name, "Traffic");
	assert.equal(mapped.action, "Allowed");
	assert.equal(mapped.disposition, "Logged");
	assert.equal(mapped.status, "Success");
	assert.deepEqual(mapped.query, { hostname: "unlisted.example", opcode_id: 0, opcode: "Query" });
	assert.equal(mapped.query_time, 1775000000000);
	const unmapped = (mapped.unmapped as Record<string, unknown>).unkernel as Record<string, unknown>;
	assert.equal(unmapped.answers, 2);
	assert.equal(unmapped.filteredAnswers, 1);
	assert.equal("rdata" in mapped, false, "audit v0 does not invent answer payloads");
});

test("policy loads map to Device Config State Change without decision-only fields", () => {
	const mapped = netPolicyAuditEventToOcsf(audit({ kind: "policy-load", reason: "policy-updated" }))!;
	assert.equal(mapped.class_uid, 5019);
	assert.equal(mapped.class_name, "Device Config State Change");
	assert.equal(mapped.category_uid, 5);
	assert.equal(mapped.type_uid, 501901);
	assert.equal(mapped.state_id, 2);
	assert.equal(mapped.state, "Enabled");
	assert.equal(mapped.security_level, "Secure");
	assert.equal(mapped.status, "Success");
	const unmapped = (mapped.unmapped as Record<string, unknown>).unkernel as Record<string, unknown>;
	assert.equal("outcome" in unmapped, false);
	assert.equal("decision" in unmapped, false);
	assert.equal(unmapped.reason, "policy-updated");
});

test("guard violations add a separate Detection Finding and the sink exports both events", () => {
	const input = audit({
		kind: "connect",
		outcome: "denied",
		decision: "deny",
		enforcement: "enforce",
		reason: "guard-metadata-endpoint",
		transport: "tcp",
		host: "169.254.169.254",
		port: 80,
	});
	const events = netPolicyAuditEventToOcsfEvents(input, { sandboxUid: "vm" });
	assert.equal(events.length, 2);
	assert.equal(events[0]!.class_uid, 4001);
	const finding = events[1]!;
	assert.equal(finding.class_uid, 2004);
	assert.equal(finding.class_name, "Detection Finding");
	assert.equal(finding.type_uid, 200401);
	assert.equal(finding.severity, "High");
	assert.equal(finding.is_alert, true);
	assert.equal(finding.confidence, "High");
	assert.equal(finding.risk_level, "High");
	assert.equal((finding.metadata as Record<string, unknown>).uid, "vm:abc123:42:finding");
	assert.deepEqual(finding.finding_info, {
		uid: "vm:abc123:42:finding",
		title: "Cloud metadata endpoint access denied",
		desc: "unkernel network policy guard guard-metadata-endpoint produced a deny decision in enforce mode",
	});
	const evidences = finding.evidences as { data: Record<string, unknown> }[];
	assert.equal(evidences[0]!.data.host, "169.254.169.254");
	assert.equal(evidences[0]!.data.reason, "guard-metadata-endpoint");

	const exported: NetPolicyOcsfEvent[] = [];
	ocsfNetPolicyAuditSink((e) => exported.push(e), { sandboxUid: "vm" })(input);
	assert.deepEqual(exported, events);
});

test("ordinary allows and non-guard denials do not create findings", () => {
	for (const input of [
		audit({ kind: "udp", outcome: "allowed", decision: "allow", enforcement: "enforce", reason: "rule-allow", transport: "udp", host: "8.8.8.8", port: 53 }),
		audit({ kind: "connect", outcome: "denied", decision: "deny", enforcement: "enforce", reason: "default-deny", transport: "tcp", host: "192.0.2.10", port: 443 }),
	]) {
		const events = netPolicyAuditEventToOcsfEvents(input);
		assert.equal(events.length, 1);
		assert.equal(events[0]!.class_uid, 4001);
	}
});


test("terminated HTTP requests map to OCSF HTTP Activity without query, header or body leakage", () => {
	const mapped = netHttpAuditEventToOcsf({
		v: 1,
		seq: 9,
		at: 1775000000000,
		kind: "http-request",
		outcome: "denied",
		decision: "deny",
		enforcement: "enforce",
		reason: "default-deny",
		host: "93.184.216.34",
		port: 443,
		servername: "api.example.com",
		method: "POST",
		path: "/v1/items",
		alpn: "http/1.1",
		policy: { fingerprint: "http123" },
	}, { sandboxUid: "sandbox-1", correlationUid: "trace-1" });
	assert.equal(mapped.class_uid, 4002);
	assert.equal(mapped.class_name, "HTTP Activity");
	assert.equal(mapped.category_uid, 4);
	assert.equal(mapped.activity_id, 6);
	assert.equal(mapped.activity_name, "Post");
	assert.equal(mapped.type_uid, 400206);
	assert.equal(mapped.severity, "Medium");
	assert.equal(mapped.action, "Denied");
	assert.equal(mapped.disposition, "Blocked");
	assert.deepEqual(mapped.dst_endpoint, { domain: "api.example.com", ip: "93.184.216.34", port: 443 });
	assert.deepEqual(mapped.http_request, {
		http_method: "POST",
		url: { scheme: "https", hostname: "api.example.com", path: "/v1/items", port: 443 },
	});
	assert.equal((mapped.metadata as Record<string, unknown>).uid, "sandbox-1:http:http123:9");
	assert.equal(JSON.stringify(mapped).includes("secret"), false);
	const exported: NetPolicyOcsfEvent[] = [];
	ocsfNetHttpAuditSink((e) => exported.push(e), { sandboxUid: "sandbox-1" })({
		v: 1, seq: 10, at: 1775000000001, kind: "http-request", outcome: "allowed", host: "93.184.216.34", port: 443, method: "GET", path: "/", policy: { fingerprint: "http123" },
	});
	assert.equal(exported.length, 1);
	assert.equal(exported[0]!.class_uid, 4002);
});
