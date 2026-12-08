// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Map declarative network-policy audit events (net-policy-spec.ts) to the
// OCSF v1.8.0 subset a SIEM can consume. Pure and dependency-free: exporting
// as JSONL, OTLP or another transport is a host adapter's job.
//
// The mapper does not invent fields unkernel cannot observe. DNS answers are
// counts in audit v0, so DNS events carry the query but no answer objects;
// HTTP Activity mapping consumes the L7 layer's real terminated-request audit;
// a merely sniffed Host is still never presented as an HTTP request.

import { parseIPv4, type NetPolicyAuditEvent, type NetPolicyAuditSink } from "./net-policy-spec.ts";
import type { NetHttpAuditEvent } from "./net-http-policy.ts";

export type NetPolicyOcsfEvent = Record<string, unknown>;

export interface NetPolicyOcsfContext {
	/** Stable identifier of the sandbox/machine being audited; part of event and finding UIDs. */
	sandboxUid?: string;
	productName?: string;
	vendorName?: string;
	productVersion?: string;
	logSource?: string;
	/** Correlates several exported events in the consumer (for example a host session or trace). */
	correlationUid?: string;
	/** Extra OCSF device object fields (hostname, type_id, uid, ...). */
	device?: Record<string, unknown>;
}

const SEVERITIES = {
	unknown: [0, "Unknown"],
	informational: [1, "Informational"],
	low: [2, "Low"],
	medium: [3, "Medium"],
	high: [4, "High"],
} as const;

const ACTIONS = {
	unknown: [0, "Unknown"],
	allowed: [1, "Allowed"],
	denied: [2, "Denied"],
} as const;

const DISPOSITIONS = {
	unknown: [0, "Unknown"],
	allowed: [1, "Allowed"],
	blocked: [2, "Blocked"],
	detected: [15, "Detected"],
	logged: [17, "Logged"],
	error: [27, "Error"],
} as const;

const STATUSES = {
	unknown: [0, "Unknown"],
	success: [1, "Success"],
	failure: [2, "Failure"],
} as const;

type Pair = readonly [number, string];

function pair(out: Record<string, unknown>, key: string, value: Pair): void {
	out[`${key}_id`] = value[0];
	out[key] = value[1];
}

function eventUid(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext): string {
	return `${context.sandboxUid ?? "unkernel"}:${event.policy.fingerprint}:${event.seq}`;
}

function unmapped(event: NetPolicyAuditEvent): Record<string, unknown> {
	const u: Record<string, unknown> = {
		seq: event.seq,
		policy: {
			fingerprint: event.policy.fingerprint,
			generation: event.policy.generation,
			...(event.policy.name !== undefined ? { name: event.policy.name } : {}),
		},
	};
	if (event.outcome !== undefined) u.outcome = event.outcome;
	if (event.decision !== undefined) u.decision = event.decision;
	if (event.enforcement !== undefined) u.enforcement = event.enforcement;
	if (event.reason !== undefined) u.reason = event.reason;
	if (event.targetHost !== undefined) u.targetHost = event.targetHost;
	if (event.dnsName !== undefined) u.dnsName = event.dnsName;
	if (event.answers !== undefined) u.answers = event.answers;
	if (event.filteredAnswers !== undefined) u.filteredAnswers = event.filteredAnswers;
	if (event.error !== undefined) u.error = event.error;
	return { unkernel: u };
}

function metadata(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext, profiles: string[]): Record<string, unknown> {
	return {
		version: "1.8.0",
		product: {
			name: context.productName ?? "unkernel",
			vendor_name: context.vendorName ?? "unkernel",
			...(context.productVersion !== undefined ? { version: context.productVersion } : {}),
		},
		profiles,
		uid: eventUid(event, context),
		...(context.logSource !== undefined ? { log_source: context.logSource } : {}),
		...(context.correlationUid !== undefined ? { correlation_uid: context.correlationUid } : {}),
	};
}

function baseEvent(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext, classUid: number, className: string, categoryUid: number, categoryName: string, activityId: number, activityName: string, severity: Pair, profiles: string[], message: string): Record<string, unknown> {
	const out: Record<string, unknown> = {
		class_uid: classUid,
		class_name: className,
		category_uid: categoryUid,
		category_name: categoryName,
		activity_id: activityId,
		activity_name: activityName,
		type_uid: classUid * 100 + activityId,
		type_name: `${className}: ${activityName}`,
		time: event.at,
		metadata: metadata(event, context, profiles),
		message,
		...(event.reason !== undefined ? { status_detail: event.error !== undefined ? `${event.reason}: ${event.error}` : event.reason } : {}),
		unmapped: unmapped(event),
	};
	pair(out, "severity", severity);
	if (context.device) out.device = { ...context.device };
	return out;
}

function firewallRule(event: NetPolicyAuditEvent): Record<string, unknown> {
	return {
		name: event.rule ?? "default",
		type: "unkernel-declarative",
		version: String(event.policy.generation),
	};
}

function isIp(text: string): boolean {
	return parseIPv4(text) !== undefined;
}

function dstEndpoint(event: NetPolicyAuditEvent): Record<string, unknown> | undefined {
	if (event.host === undefined && event.name === undefined && event.dnsName === undefined) return undefined;
	const host = event.targetHost ?? event.host;
	const domain = event.name ?? event.dnsName ?? (event.host !== undefined && !isIp(event.host) ? event.host : undefined);
	const ip = host !== undefined && isIp(host) ? host : undefined;
	return {
		...(domain !== undefined ? { domain } : {}),
		...(ip !== undefined ? { ip } : {}),
		...(event.port !== undefined ? { port: event.port } : {}),
	};
}

function actionParts(event: NetPolicyAuditEvent): { action: Pair; disposition: Pair; status: Pair; severity: Pair } {
	if (event.outcome === "denied") return { action: ACTIONS.denied, disposition: DISPOSITIONS.blocked, status: STATUSES.failure, severity: SEVERITIES.medium };
	if (event.outcome === "error") return { action: ACTIONS.unknown, disposition: DISPOSITIONS.error, status: STATUSES.failure, severity: SEVERITIES.low };
	if (event.decision === "deny" && event.enforcement === "audit") return { action: ACTIONS.allowed, disposition: DISPOSITIONS.logged, status: STATUSES.success, severity: SEVERITIES.medium };
	return { action: ACTIONS.allowed, disposition: DISPOSITIONS.allowed, status: STATUSES.success, severity: SEVERITIES.informational };
}

function networkActivity(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext): NetPolicyOcsfEvent {
	const parts = actionParts(event);
	const host = event.host ?? "unknown";
	const out = baseEvent(event, context, 4001, "Network Activity", 4, "Network Activity", 1, "Open", parts.severity, ["security_control"], `${event.transport ?? "network"} ${host}:${event.port ?? 0} ${event.outcome} by network policy`);
	pair(out, "action", parts.action);
	pair(out, "disposition", parts.disposition);
	pair(out, "status", parts.status);
	const dst = dstEndpoint(event);
	if (dst) out.dst_endpoint = dst;
	if (event.transport) out.connection_info = {
		protocol_name: event.transport,
		protocol_num: event.transport === "tcp" ? 6 : 17,
		protocol_ver_id: 4,
		direction_id: 2,
		direction: "Outbound",
	};
	out.firewall_rule = firewallRule(event);
	out.is_src_dst_assignment_known = false;
	return out;
}

function dnsActivity(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext): NetPolicyOcsfEvent {
	const parts = actionParts(event);
	const name = event.name ?? "unknown";
	const activity: Pair = event.outcome === "denied" ? [1, "Query"] : [6, "Traffic"];
	const out = baseEvent(event, context, 4003, "DNS Activity", 4, "Network Activity", activity[0], activity[1], parts.severity, ["security_control"], `DNS ${name} ${event.outcome} by network policy`);
	pair(out, "action", parts.action);
	pair(out, "disposition", parts.disposition);
	pair(out, "status", parts.status);
	if (event.name !== undefined) out.query = { hostname: event.name, opcode_id: 0, opcode: "Query" };
	out.query_time = event.at;
	out.connection_info = { protocol_name: "udp", protocol_num: 17, protocol_ver_id: 4, direction_id: 2, direction: "Outbound" };
	out.firewall_rule = firewallRule(event);
	return out;
}

function configStateChange(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext): NetPolicyOcsfEvent {
	const out = baseEvent(event, context, 5019, "Device Config State Change", 5, "Discovery", 1, "Log", SEVERITIES.informational, ["security_control"], `network policy loaded generation ${event.policy.generation} (${event.policy.fingerprint})`);
	pair(out, "status", STATUSES.success);
	out.state_id = 2;
	out.state = "Enabled";
	out.security_level_id = 1;
	out.security_level = "Secure";
	return out;
}


const HTTP_METHOD_ACTIVITIES: Record<string, Pair> = {
	CONNECT: [1, "Connect"],
	DELETE: [2, "Delete"],
	GET: [3, "Get"],
	HEAD: [4, "Head"],
	OPTIONS: [5, "Options"],
	POST: [6, "Post"],
	PUT: [7, "Put"],
	TRACE: [8, "Trace"],
	PATCH: [9, "Patch"],
};

function httpActionParts(event: NetHttpAuditEvent): { action: Pair; disposition: Pair; status: Pair; severity: Pair } {
	if (event.outcome === "denied") return { action: ACTIONS.denied, disposition: DISPOSITIONS.blocked, status: STATUSES.failure, severity: SEVERITIES.medium };
	if (event.outcome === "error") return { action: ACTIONS.unknown, disposition: DISPOSITIONS.error, status: STATUSES.failure, severity: SEVERITIES.low };
	if (event.decision === "deny" && event.enforcement === "audit") return { action: ACTIONS.allowed, disposition: DISPOSITIONS.logged, status: STATUSES.success, severity: SEVERITIES.medium };
	return { action: ACTIONS.allowed, disposition: DISPOSITIONS.allowed, status: STATUSES.success, severity: SEVERITIES.informational };
}

function httpMetadata(event: NetHttpAuditEvent, context: NetPolicyOcsfContext): Record<string, unknown> {
	return {
		version: "1.8.0",
		product: {
			name: context.productName ?? "unkernel",
			vendor_name: context.vendorName ?? "unkernel",
			...(context.productVersion !== undefined ? { version: context.productVersion } : {}),
		},
		profiles: ["security_control"],
		uid: `${context.sandboxUid ?? "unkernel"}:http:${event.policy.fingerprint}:${event.seq}`,
		...(context.logSource !== undefined ? { log_source: context.logSource } : {}),
		...(context.correlationUid !== undefined ? { correlation_uid: context.correlationUid } : {}),
	};
}

/** Map one terminated HTTP/1 request audit event to OCSF HTTP Activity. Query strings, headers and bodies stay out because the L7 audit redacts them. */
export function netHttpAuditEventToOcsf(event: NetHttpAuditEvent, context: NetPolicyOcsfContext = {}): NetPolicyOcsfEvent {
	const method = event.method?.toUpperCase();
	const activity: Pair = method !== undefined ? HTTP_METHOD_ACTIVITIES[method] ?? [99, method] : [0, "Unknown"];
	const parts = httpActionParts(event);
	const servername = event.servername ?? (!isIp(event.host) ? event.host : undefined);
	const ip = isIp(event.host) ? event.host : undefined;
	const out: Record<string, unknown> = {
		class_uid: 4002,
		class_name: "HTTP Activity",
		category_uid: 4,
		category_name: "Network Activity",
		activity_id: activity[0],
		activity_name: activity[1],
		type_uid: 400200 + activity[0],
		type_name: `HTTP Activity: ${activity[1]}`,
		time: event.at,
		metadata: httpMetadata(event, context),
		message: `HTTP ${method ?? "request"} ${event.host}:${event.port} ${event.outcome} by HTTP policy`,
		...(event.reason !== undefined ? { status_detail: event.error !== undefined ? `${event.reason}: ${event.error}` : event.reason } : {}),
		dst_endpoint: {
			...(servername !== undefined ? { domain: servername } : {}),
			...(ip !== undefined ? { ip } : {}),
			port: event.port,
		},
		connection_info: {
			protocol_name: "tcp",
			protocol_num: 6,
			protocol_ver_id: 4,
			direction_id: 2,
			direction: "Outbound",
		},
		app_protocol_name: "https",
		unmapped: {
			unkernel: {
				seq: event.seq,
				outcome: event.outcome,
				...(event.decision !== undefined ? { decision: event.decision } : {}),
				...(event.enforcement !== undefined ? { enforcement: event.enforcement } : {}),
				...(event.reason !== undefined ? { reason: event.reason } : {}),
				...(event.rule !== undefined ? { rule: event.rule } : {}),
				...(event.alpn !== undefined ? { alpn: event.alpn } : {}),
				policy: { fingerprint: event.policy.fingerprint },
			},
		},
	};
	if (method !== undefined) {
		out.http_request = {
			http_method: method,
			url: {
				scheme: "https",
				...(servername !== undefined ? { hostname: servername } : {}),
				...(event.path !== undefined ? { path: event.path } : {}),
				port: event.port,
			},
		};
	}
	if (event.rule !== undefined) out.firewall_rule = { name: event.rule, type: "unkernel-http", version: event.policy.fingerprint };
	pair(out, "severity", parts.severity);
	pair(out, "action", parts.action);
	pair(out, "disposition", parts.disposition);
	pair(out, "status", parts.status);
	if (context.device) out.device = { ...context.device };
	return out;
}

/** Adapt a sink of OCSF events into a sink for terminated HTTP audit events. */
export function ocsfNetHttpAuditSink(sink: (event: NetPolicyOcsfEvent) => void, context: NetPolicyOcsfContext = {}): (event: NetHttpAuditEvent) => void {
	return (event) => sink(netHttpAuditEventToOcsf(event, context));
}

/**
 * The primary OCSF event for one internal audit event, or undefined for a
 * kind this mapper does not know. policy-load becomes Device Config State
 * Change, DNS becomes DNS Activity, and TCP/UDP decisions become Network
 * Activity.
 */
export function netPolicyAuditEventToOcsf(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext = {}): NetPolicyOcsfEvent | undefined {
	if (event.kind === "connect" || event.kind === "udp") return networkActivity(event, context);
	if (event.kind === "dns") return dnsActivity(event, context);
	if (event.kind === "policy-load") return configStateChange(event, context);
	return undefined;
}

function findingTitle(reason: string): string {
	if (reason === "guard-name-mismatch") return "Network egress name mismatch";
	if (reason === "guard-metadata-endpoint") return "Cloud metadata endpoint access denied";
	if (reason === "guard-loopback") return "Loopback egress access denied";
	if (reason === "guard-private-ipv4") return "Private-network egress access denied";
	if (reason === "guard-link-local") return "Link-local egress access denied";
	if (reason === "guard-multicast") return "Multicast egress access denied";
	return "Network egress guard denied";
}

function detectionFinding(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext): NetPolicyOcsfEvent | undefined {
	const reason = event.reason;
	if (reason === undefined || !reason.startsWith("guard-") || event.decision !== "deny") return undefined;
	const high = reason === "guard-name-mismatch" || reason === "guard-metadata-endpoint";
	const severity = high ? SEVERITIES.high : SEVERITIES.medium;
	const out = baseEvent(event, context, 2004, "Detection Finding", 2, "Findings", 1, "Create", severity, ["security_control"], `${findingTitle(reason)} (${reason})`);
	(out.metadata as Record<string, unknown>).uid = `${eventUid(event, context)}:finding`;
	out.finding_info = {
		uid: `${eventUid(event, context)}:finding`,
		title: findingTitle(reason),
		desc: `unkernel network policy guard ${reason} produced a deny decision in ${event.enforcement} mode`,
	};
	const evidence: Record<string, unknown> = { reason };
	for (const key of ["host", "port", "name", "dnsName", "targetHost", "rule", "enforcement"] as const) {
		if (event[key] !== undefined) evidence[key] = event[key];
	}
	out.evidences = [{ data: evidence }];
	out.is_alert = true;
	out.confidence_id = 3;
	out.confidence = "High";
	out.risk_level_id = high ? 4 : 3;
	out.risk_level = high ? "High" : "Medium";
	pair(out, "action", event.outcome === "allowed" ? ACTIONS.allowed : ACTIONS.denied);
	pair(out, "disposition", event.outcome === "allowed" ? DISPOSITIONS.detected : DISPOSITIONS.blocked);
	pair(out, "status", event.outcome === "allowed" ? STATUSES.success : STATUSES.failure);
	return out;
}

/**
 * The primary OCSF event plus a Detection Finding when the internal event is
 * a guard violation. The finding is deliberately separate, as in OCSF
 * consumers that correlate domain events with security findings.
 */
export function netPolicyAuditEventToOcsfEvents(event: NetPolicyAuditEvent, context: NetPolicyOcsfContext = {}): NetPolicyOcsfEvent[] {
	return [netPolicyAuditEventToOcsf(event, context), detectionFinding(event, context)].filter((e): e is NetPolicyOcsfEvent => e !== undefined);
}

/** Adapt a sink of OCSF events into a NetPolicyAuditSink. */
export function ocsfNetPolicyAuditSink(sink: (event: NetPolicyOcsfEvent) => void, context: NetPolicyOcsfContext = {}): NetPolicyAuditSink {
	return (event) => {
		for (const mapped of netPolicyAuditEventToOcsfEvents(event, context)) sink(mapped);
	};
}
