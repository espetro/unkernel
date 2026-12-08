// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Bridge schema-versioned workload-scan evidence into explicit sandbox
// placement. The input shape is structural so this core module does not
// depend on the Node scanner implementation; schemaVersion 1 is the contract.
// The decision is conservative and audit-safe: scanner reasons are returned
// for the caller, while the router request carries only stable diagnostic
// codes and a fixed route/fit reason, never file contents, commands or paths.

import { SANDBOX_CAPABILITY, type SandboxStartRequest } from "./sandbox.ts";

const SCAN_SCHEMA_VERSION = 1 as const;
const ROUTES = ["unkernel", "host-wasi", "bolo", "scriptc", "pyscriptc", "remote-native"] as const;
const FITS = ["blocked", "fallback", "feasible", "recommended"] as const;

export type SandboxScanRoute = typeof ROUTES[number];
export type SandboxScanFit = typeof FITS[number];
export type SandboxScanSandboxRoute = "unkernel" | "host-wasi" | "remote-native";
export type SandboxScanExternalRoute = "bolo" | "scriptc" | "pyscriptc";

export interface SandboxScanEvidenceReport {
	schemaVersion: typeof SCAN_SCHEMA_VERSION;
	target?: {
		format?: string;
		os?: string;
		architecture?: string;
		runtime?: string;
	};
	diagnostics: readonly { code: string }[];
	routes: readonly {
		route: SandboxScanRoute;
		fit: SandboxScanFit;
		reasons?: readonly string[];
	}[];
	stats?: { truncated?: boolean };
}

interface ScanDecisionBase {
	fit: SandboxScanFit;
	reasons: readonly string[];
	evidence: readonly string[];
}

export type SandboxScanPlacementDecision =
	| (ScanDecisionBase & {
		kind: "sandbox";
		route: SandboxScanSandboxRoute;
		request: SandboxStartRequest;
	})
	| (ScanDecisionBase & {
		kind: "external-runtime";
		route: SandboxScanExternalRoute;
	})
	| (Omit<ScanDecisionBase, "fit"> & {
		kind: "blocked";
		route?: undefined;
	});

function invalid(message: string): TypeError {
	return new TypeError(`invalid sandbox scan evidence: ${message}`);
}

function validEvidenceCode(code: unknown): code is string {
	return typeof code === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(code);
}

function validateReport(report: SandboxScanEvidenceReport): void {
	if (!report || typeof report !== "object") throw invalid("report is not an object");
	if (report.schemaVersion !== SCAN_SCHEMA_VERSION) throw invalid(`unsupported schemaVersion ${String(report.schemaVersion)}`);
	if (!Array.isArray(report.diagnostics)) throw invalid("diagnostics is not an array");
	for (const diagnostic of report.diagnostics) {
		if (!diagnostic || typeof diagnostic !== "object" || !validEvidenceCode(diagnostic.code)) throw invalid("diagnostic codes must be stable tokens");
	}
	if (!Array.isArray(report.routes) || !report.routes.length) throw invalid("routes is empty");
	const seen = new Set<string>();
	for (const assessment of report.routes) {
		if (!assessment || typeof assessment !== "object") throw invalid("route assessment is not an object");
		if (!ROUTES.includes(assessment.route)) throw invalid(`unknown route ${String(assessment.route)}`);
		if (!FITS.includes(assessment.fit)) throw invalid(`unknown fit ${String(assessment.fit)}`);
		if (seen.has(assessment.route)) throw invalid(`duplicate route ${assessment.route}`);
		seen.add(assessment.route);
		if (assessment.reasons !== undefined && (!Array.isArray(assessment.reasons) || assessment.reasons.some((reason: unknown) => typeof reason !== "string"))) throw invalid(`reasons for ${assessment.route} must be strings`);
	}
}

function fitRank(fit: SandboxScanFit): number {
	return FITS.indexOf(fit);
}

function architecture(value: unknown): "aarch64" | "x86_64" | undefined {
	return value === "aarch64" || value === "x86_64" ? value : undefined;
}

/**
 * Choose the highest-confidence scanner route and translate it into a sandbox
 * start request when that route is sandbox-shaped. Ties use the scanner's
 * canonical route order, which intentionally prefers unkernel before heavier
 * or more specialized fallbacks. Automatic remote use is not enabled here:
 * callers must still opt into remote fallback explicitly, except the scanner's
 * explicit remote-native route, which is already a remote placement decision.
 */
export function sandboxPlacementFromScan(report: SandboxScanEvidenceReport): SandboxScanPlacementDecision {
	validateReport(report);
	const diagnostics = report.diagnostics.map((diagnostic) => diagnostic.code);
	const evidence = [...new Set(diagnostics)];
	if (report.stats?.truncated === true && !evidence.includes("UKSCAN_TRUNCATED")) evidence.push("UKSCAN_TRUNCATED");
	let best: SandboxScanEvidenceReport["routes"][number] | undefined;
	for (const assessment of report.routes) {
		if (!best || fitRank(assessment.fit) > fitRank(best.fit) || (fitRank(assessment.fit) === fitRank(best.fit) && ROUTES.indexOf(assessment.route) < ROUTES.indexOf(best.route))) best = assessment;
	}
	if (!best || best.fit === "blocked") {
		const reasons = report.routes.flatMap((assessment) => assessment.fit === "blocked" ? assessment.reasons ?? [] : []);
		return { kind: "blocked", reasons: Object.freeze([...new Set(reasons)]), evidence: Object.freeze(evidence) };
	}
	const route = best.route;
	const reasons = Object.freeze([...best.reasons ?? []]);
	const base = { fit: best.fit, reasons, evidence: Object.freeze(evidence) };
	if (route === "bolo" || route === "scriptc" || route === "pyscriptc") return { kind: "external-runtime", route, ...base };
	const requiredCapabilities: string[] = [SANDBOX_CAPABILITY.Exec];
	if (route === "host-wasi") requiredCapabilities.push(SANDBOX_CAPABILITY.Wasi);
	const request: SandboxStartRequest = {
		requiredCapabilities,
		evidence: Object.freeze([...evidence]),
		reason: `scan route ${route} (${best.fit})`,
	};
	const arch = architecture(report.target?.architecture);
	if (route === "unkernel" || route === "remote-native") {
		if (arch) request.architecture = arch;
	}
	if (route === "remote-native") request.placement = "remote";
	return { kind: "sandbox", route, request, ...base };
}
