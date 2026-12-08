// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The host adapter for a serializable declarative network policy: DNS
// enforcement, validated name resolution, structured audit events and live
// replacement, composed over any NetBackend through policyBackend().
//
// The policy is host configuration, never guest or snapshot state. A rule
// that matches by name resolves that name here and connects to a validated
// answer by default, so the guest's choice of address cannot broaden the
// destination it was authorized for.
import { policyBackend, type NetPolicyInfo, type PolicyBackend, type SniffProtocol } from "./net-policy.ts";
import type { NetBackend, NetDatagramEvents } from "./net.ts";
import {
	compileNetPolicySpec,
	evaluateNetPolicyDns,
	evaluateNetPolicyFlow,
	filterNetPolicyAnswers,
	normalizeNetPolicyHostName,
	NET_POLICY_NAME_CACHE,
	type CompiledNetPolicySpec,
	type NetPolicyAuditEvent,
	type NetPolicyAuditOutcome,
	type NetPolicyAuditSink,
	type NetPolicyEvaluation,
} from "./net-policy-spec.ts";

export interface DeclarativePolicyBackendOptions {
	sniff?: Record<number, SniffProtocol>;
	maxBytes?: number;
	timeoutMs?: number;
	audit?: NetPolicyAuditSink;
	log?: (msg: string) => void;
}

export interface DeclarativePolicyBackend extends NetBackend {
	readonly generation: number;
	readonly fingerprint: string;
	readonly spec: CompiledNetPolicySpec;
	/** Replace the policy for flows and lookups evaluated after the call. Existing flows keep their original verdict. */
	update(spec: unknown): { generation: number; fingerprint: string };
	close(): void;
}

interface NameCache {
	get(ip: string): string | undefined;
	set(ip: string, name: string): void;
}

function lruNames(limit: number): NameCache {
	const map = new Map<string, string>();
	return {
		get(ip) {
			const v = map.get(ip);
			if (v !== undefined) { map.delete(ip); map.set(ip, v); }
			return v;
		},
		set(ip, name) {
			if (map.has(ip)) map.delete(ip);
			else if (map.size >= limit) map.delete(map.keys().next().value!);
			map.set(ip, name);
		},
	};
}

const dnsError = (message: string): Error => Object.assign(new Error(message), { code: "ENOTFOUND" });

/**
 * Compose policyBackend with a serializable policy, DNS enforcement and structured audit.
 *
 * Existing flows are pinned to the policy generation that admitted them: update() changes
 * future evaluations only. DNS defaults deny. Host rules implicitly permit the lookups
 * needed to reach them, then answers in guarded address space are dropped; a lookup whose
 * answers are all filtered is NXDOMAIN. A remote proxy such as Wisp may resolve again
 * outside this process, so deploy the same policy there when it terminates connections.
 */
export function declarativePolicyBackend(inner: NetBackend, input: unknown, opts: DeclarativePolicyBackendOptions = {}): DeclarativePolicyBackend {
	let spec = compileNetPolicySpec(input);
	let generation = 1;
	let seq = 0;
	const names = lruNames(NET_POLICY_NAME_CACHE);
	const emit = (event: Omit<NetPolicyAuditEvent, "v" | "seq" | "at" | "policy"> & { policy?: NetPolicyAuditEvent["policy"] }, eventSpec = spec) => {
		const kind = event.kind;
		if (!eventSpec.audit.events.includes(kind)) return;
		try {
			opts.audit?.({
				v: 1,
				seq: ++seq,
				at: Date.now(),
				...event,
				policy: event.policy ?? {
					fingerprint: eventSpec.fingerprint,
					generation,
					...(eventSpec.metadata.name !== undefined ? { name: eventSpec.metadata.name } : {}),
				},
			});
		} catch (e) {
			opts.log?.(`network policy audit failed: ${(e as Error).message}`);
		}
	};
	const verdict = async (ev: NetPolicyEvaluation, kind: "connect" | "udp", info: NetPolicyInfo): Promise<boolean | { host: string } | false> => {
		const current = spec;
		const currentGeneration = generation;
		const enforced = ev.enforcement === "enforce";
		let outcome: NetPolicyAuditOutcome = ev.decision === "deny" && enforced ? "denied" : "allowed";
		let reason = ev.reason;
		let error: string | undefined;
		let answers: number | undefined;
		let filteredAnswers: number | undefined;
		let connectHost: string | undefined;
		if (outcome === "allowed" && ev.connectHost) {
			try {
				// Resolve the authorized name here, then connect to a validated answer.
				// Besides SSRF filtering, this pins the name to one resolution instead of
				// letting the backend resolve a different address afterwards.
				const found = await inner.lookup(ev.connectHost);
				const filtered = filterNetPolicyAnswers(current, found);
				answers = found.length;
				filteredAnswers = found.length - filtered.length;
				if (!filtered.length) {
					outcome = "denied";
					reason = "guard-filtered-all-answers";
				} else connectHost = filtered[0];
			} catch (e) {
				outcome = "error";
				reason = "connect-resolution-error";
				error = (e as Error).message;
			}
		}
		emit({
			kind,
			outcome,
			decision: ev.decision,
			enforcement: ev.enforcement,
			reason,
			...(ev.rule ? { rule: ev.rule } : {}),
			transport: info.transport,
			host: info.host,
			port: info.port,
			...(info.name ? { name: info.name } : {}),
			...(info.dnsName ? { dnsName: info.dnsName } : {}),
			...(info.protocol ? { protocol: info.protocol } : {}),
			...(answers !== undefined ? { answers } : {}),
			...(filteredAnswers !== undefined ? { filteredAnswers } : {}),
			...(error !== undefined ? { error } : {}),
			policy: {
				fingerprint: current.fingerprint,
				generation: currentGeneration,
				...(current.metadata.name !== undefined ? { name: current.metadata.name } : {}),
			},
		}, current);
		if (outcome !== "allowed") return false;
		return connectHost ? { host: connectHost } : true;
	};
	let backend!: DeclarativePolicyBackend;
	const pb: PolicyBackend = policyBackend(inner, (original) => {
		const info: NetPolicyInfo = { ...original };
		if (info.dnsName === undefined) {
			const cached = names.get(info.host);
			if (cached !== undefined) info.dnsName = cached;
		}
		const ev = evaluateNetPolicyFlow(spec, info);
		return verdict(ev, info.transport === "tcp" ? "connect" : "udp", info);
	}, {
		...(opts.sniff !== undefined ? { sniff: opts.sniff } : {}),
		...(opts.maxBytes !== undefined ? { maxBytes: opts.maxBytes } : {}),
		...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
		...(opts.log !== undefined ? { log: opts.log } : {}),
	});

	async function lookup(name: string): Promise<string[]> {
		const normalized = normalizeNetPolicyHostName(name);
		const current = spec;
		const currentGeneration = generation;
		const ev = evaluateNetPolicyDns(current, normalized);
		const enforced = ev.enforcement === "enforce";
		if (ev.decision === "deny" && enforced) {
			emit({
				kind: "dns",
				outcome: "denied",
				decision: ev.decision,
				enforcement: ev.enforcement,
				reason: ev.reason,
				...(ev.rule ? { rule: ev.rule } : {}),
				name: normalized,
				policy: {
					fingerprint: current.fingerprint,
					generation: currentGeneration,
					...(current.metadata.name !== undefined ? { name: current.metadata.name } : {}),
				},
			}, current);
			throw dnsError(`network policy denied DNS lookup for ${normalized}`);
		}
		try {
			const found = await inner.lookup(normalized);
			const filtered = filterNetPolicyAnswers(current, found);
			const outcome = filtered.length === 0 ? "denied" : ev.decision === "deny" ? "allowed" : "allowed";
			emit({
				kind: "dns",
				outcome,
				decision: ev.decision,
				enforcement: ev.enforcement,
				reason: filtered.length === 0 ? "guard-filtered-all-answers" : ev.reason,
				...(ev.rule ? { rule: ev.rule } : {}),
				name: normalized,
				answers: found.length,
				filteredAnswers: found.length - filtered.length,
				policy: {
					fingerprint: current.fingerprint,
					generation: currentGeneration,
					...(current.metadata.name !== undefined ? { name: current.metadata.name } : {}),
				},
			}, current);
			if (filtered.length === 0) throw dnsError(`network policy filtered all DNS answers for ${normalized}`);
			for (const ip of filtered) names.set(ip, normalized);
			return filtered;
		} catch (e) {
			if ((e as Error & { code?: string }).code !== "ENOTFOUND" || !(e as Error).message.startsWith("network policy")) {
				emit({
					kind: "dns",
					outcome: "error",
					decision: ev.decision,
					enforcement: ev.enforcement,
					reason: ev.reason,
					...(ev.rule ? { rule: ev.rule } : {}),
					name: normalized,
					error: (e as Error).message,
					policy: {
						fingerprint: current.fingerprint,
						generation: currentGeneration,
						...(current.metadata.name !== undefined ? { name: current.metadata.name } : {}),
					},
				}, current);
			}
			throw e;
		}
	}

	backend = {
		connect: (addr, ev) => pb.connect(addr, ev),
		...(pb.udp ? { udp: (addr: { host: string; port: number }, ev: NetDatagramEvents) => pb.udp!(addr, ev) } : {}),
		lookup,
		...(pb.ping ? { ping: (host: string, timeoutMs: number) => pb.ping!(host, timeoutMs) } : {}),
		close: () => pb.close(),
		get generation() { return generation; },
		get fingerprint() { return spec.fingerprint; },
		get spec() { return spec; },
		update(next) {
			const compiled = compileNetPolicySpec(next);
			spec = compiled;
			generation++;
			emit({ kind: "policy-load", reason: "policy-updated" }, compiled);
			return { generation, fingerprint: compiled.fingerprint };
		},
	};
	emit({ kind: "policy-load", reason: "policy-loaded" }, spec);
	return backend;
}
