// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Validation and launcher mapping for external `unkernel.json` try links
// (?try=, try.ts). The schema is the version-1 subset the page can run
// honestly on its aarch64 user space: packages, setup and try commands, and
// one pinned release binary or archive: native aarch64 first, else x86_64 or
// riscv64 through the guest's qemu-user binfmt integration. Unknown fields are
// ignored, so a project can carry fields a later schema version adds. The
// limits are deliberately small: the confirmation dialog must show every
// package, download and command before anything runs.
export interface TryLauncherDownload {
	url: string;
	sha256: string;
	path: string;
	unless: string;
}

/** The launcher-shaped app a spec becomes, structurally compatible with the web launcher. */
export interface TryLauncherApp {
	id: string;
	title: string;
	desc: string;
	needs: { net: true };
	dir: string;
	packages: { alpine: string[] };
	downloads?: TryLauncherDownload[];
	files: Record<string, { content: string; mode: number }>;
	commands: string[];
}

export interface TryInstall {
	/** The selected architecture: native aarch64 first, else an architecture qemu-user can binfmt inside the guest. */
	arch: "aarch64" | "x86_64" | "riscv64";
	url: string;
	sha256: string;
	bin?: string;
}

export interface TrySpec {
	name: string;
	description?: string;
	install?: TryInstall;
	packages: string[];
	setup: string[];
	try: string[];
}

export class TrySpecError extends Error {}

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$/;
const PACKAGE_RE = /^[A-Za-z0-9][A-Za-z0-9+_.-]{0,63}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const MAX_COMMANDS = 8;
const MAX_COMMAND_LEN = 500;

const object = (v: unknown): Record<string, unknown> | undefined =>
	typeof v === "object" && v !== null && !Array.isArray(v) ? v as Record<string, unknown> : undefined;

function bad(why: string): never {
	throw new TrySpecError(why);
}

function stringList(v: unknown, field: string, max: number): string[] {
	if (v === undefined) return [];
	if (!Array.isArray(v) || v.length > max) bad(`${field}: a list of at most ${max} commands`);
	const out: string[] = [];
	for (const c of v) {
		if (typeof c !== "string" || !c.trim() || c.length > MAX_COMMAND_LEN || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(c))
			bad(`${field}: commands are non-empty text of at most ${MAX_COMMAND_LEN} characters`);
		out.push(c);
	}
	return out;
}

function install(v: unknown): TryInstall | undefined {
	if (v === undefined) return undefined;
	const byArch = object(v);
	if (!byArch) bad("install: an object keyed by architecture");
	const entries = Object.entries(byArch);
	if (!entries.length) bad("install: no architecture entries");
	let selected: Record<string, unknown> | undefined;
	let selectedArch: TryInstall["arch"] | undefined;
	for (const arch of ["aarch64", "x86_64", "riscv64"] as const) {
		const one = byArch[arch];
		if (object(one)) { selected = object(one); selectedArch = arch; break }
	}
	if (!selected || !selectedArch) {
		const have = entries.map(([a]) => a).join(", ");
		bad(`install: no aarch64, x86_64 or riscv64 entry (${have})`);
	}
	const field = `install.${selectedArch}`;
	const url = selected.url, sha256 = selected.sha256, bin = selected.bin;
	if (typeof url !== "string") bad(`${field}.url: an https URL`);
	let u: URL;
	try { u = new URL(url); } catch { bad(`${field}.url: an https URL`); }
	if (u.protocol !== "https:" || u.username || u.password) bad(`${field}.url: https only, without credentials`);
	if (typeof sha256 !== "string" || !SHA256_RE.test(sha256)) bad(`${field}.sha256: 64 lowercase hex characters`);
	if (bin !== undefined) {
		if (typeof bin !== "string" || !bin || bin.length > 200 || bin.startsWith("/") || bin.includes("\\") || bin.split("/").some((p) => !p || p === "." || p === ".."))
			bad(`${field}.bin: a relative path inside the archive`);
	}
	return { arch: selectedArch, url: u.href, sha256, ...(bin === undefined ? {} : { bin }) };
}

/** Parse and validate an external unkernel.json (throws TrySpecError). */
export function parseTrySpec(text: string): TrySpec {
	let json: unknown;
	try { json = JSON.parse(text); } catch { bad("not JSON"); }
	const root = object(json);
	if (!root) bad("the top level is not an object");
	if (root.unkernel !== 1) bad("unkernel: only schema version 1 is supported");
	if (typeof root.name !== "string" || !NAME_RE.test(root.name)) bad("name: 1-48 letters, digits, dot, underscore or dash, starting alphanumeric");
	if (root.description !== undefined && (typeof root.description !== "string" || root.description.length > 200 || /[\r\n\u0000-\u001f\u007f]/.test(root.description)))
		bad("description: one line of at most 200 characters");
	const inst = install(root.install);
	const packages: string[] = [];
	if (root.packages !== undefined) {
		if (!Array.isArray(root.packages) || root.packages.length > 12) bad("packages: a list of at most 12 Alpine package names");
		for (const p of root.packages) {
			if (typeof p !== "string" || !PACKAGE_RE.test(p)) bad(`packages: ${JSON.stringify(p)} is not a plain package name`);
			if (!packages.includes(p)) packages.push(p);
		}
	}
	const setup = stringList(root.setup, "setup", MAX_COMMANDS);
	const tryCommands = stringList(root.try, "try", MAX_COMMANDS);
	if (!inst && !setup.length) bad("a spec needs install or setup");
	return {
		name: root.name,
		...(root.description === undefined ? {} : { description: root.description }),
		...(inst ? { install: inst } : {}),
		packages, setup, try: tryCommands,
	};
}

/** The https URL a ?try= value names: gh:owner/repo[@ref], or an https URL. */
export function trySpecUrl(param: string): string {
	const gh = /^gh:([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100})(?:@([^\s]+))?$/.exec(param);
	if (gh) {
		const ref = gh[3] ?? "HEAD";
		if (!/^[A-Za-z0-9._/-]+$/.test(ref) || ref.includes("..") || ref.startsWith("/") || ref.endsWith("/"))
			bad("gh ref: a branch, tag or commit without ..");
		const encoded = ref.split("/").map(encodeURIComponent).join("/");
		return `https://raw.githubusercontent.com/${gh[1]}/${gh[2]}/${encoded}/unkernel.json`;
	}
	let u: URL;
	try { u = new URL(param); } catch { bad("try: gh:owner/repo[@ref] or an https URL"); }
	if (u.protocol !== "https:" || u.username || u.password) bad("try: gh:owner/repo[@ref] or an https URL without credentials");
	return u.href;
}

/** Single-quote shell text. Values here are already validated; this is defense in depth. */
const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

function installScript(spec: TrySpec): string {
	const one = spec.install!;
	const archive = one.bin !== undefined;
	const urlPath = new URL(one.url).pathname.toLowerCase();
	const zip = archive && urlPath.endsWith(".zip");
	const tar = archive && (urlPath.endsWith(".tar.gz") || urlPath.endsWith(".tgz"));
	if (archive && !zip && !tar) throw new TrySpecError(`install.${one.arch}: archives with bin must be .tar.gz, .tgz or .zip`);
	let extract = "";
	if (archive) {
		const cmd = zip ? "unzip -q download.bin -d .extract" : "tar -xzf download.bin -C .extract";
		extract = `rm -rf .extract\nmkdir .extract\n${cmd}\n`;
	}
	const src = archive ? `.extract/${one.bin}` : "download.bin";
	const emulated = one.arch === "aarch64" ? "" : `echo ${q(`${spec.name}: using the ${one.arch} build through qemu-user; a native aarch64 build starts faster`)}
`;
	return `#!/bin/sh
# Installs the pinned ${spec.name} download from this try link's unkernel.json.
set -e
cd "$(dirname "$0")"
${emulated}actual=$(sha256sum download.bin | awk '{print $1}')
[ "$actual" = ${q(one.sha256)} ] || { echo "download.bin: sha256 mismatch ($actual)" >&2; exit 1; }
${extract}src=${q(src)}
[ -f "$src" ] && [ ! -L "$src" ] || { echo "$src: not a regular file in the download" >&2; exit 1; }
mkdir -p "$HOME/.local/bin"
cp "$src" "$HOME/.local/bin/${spec.name}.part"
chmod 755 "$HOME/.local/bin/${spec.name}.part"
mv "$HOME/.local/bin/${spec.name}.part" "$HOME/.local/bin/${spec.name}"
`;
}

/** The launcher app a valid spec becomes. */
export function trySpecApp(spec: TrySpec): TryLauncherApp {
	const inst = spec.install;
	const packages = [...spec.packages];
	let downloads: TryLauncherDownload[] | undefined;
	if (inst?.bin && new URL(inst.url).pathname.toLowerCase().endsWith(".zip") && !packages.includes("unzip")) packages.push("unzip");
	const files: Record<string, { content: string; mode: number }> = {};
	const commands: string[] = [];
	if (inst) {
		files["install-download.sh"] = { content: installScript(spec), mode: 0o755 };
		downloads = [{ url: inst.url, sha256: inst.sha256, path: "download.bin", unless: "[ -f download.bin ]" }];
		commands.push("export PATH=\"$HOME/.local/bin:$PATH\"", "./install-download.sh");
	}
	commands.push(...spec.setup, ...spec.try);
	return {
		id: `try-${spec.name}`,
		title: spec.name,
		desc: spec.description ?? "An external try link",
		needs: { net: true },
		dir: `~/try/${spec.name}`,
		packages: { alpine: packages },
		...(downloads ? { downloads } : {}),
		files,
		commands,
	};
}

/** Every action the visitor must see before approving a spec. */
export function trySpecSummary(spec: TrySpec, source: string): string {
	const lines = [];
	if (spec.description) lines.push(spec.description);
	lines.push(`Source: ${source}`, "", "This unreviewed project asks to run inside the guest:");
	if (spec.packages.length) lines.push("", `Packages: ${spec.packages.join(", ")}`);
	if (spec.install) lines.push("", `Download (${spec.install.arch}): ${spec.install.url}`, `SHA-256: ${spec.install.sha256}`);
	if (spec.setup.length) lines.push("", "Setup commands:", ...spec.setup.map((c) => `$ ${c}`));
	if (spec.try.length) lines.push("", "Try commands:", ...spec.try.map((c) => `$ ${c}`));
	lines.push("", "Nothing runs until you choose Run in guest. Commands run inside the Linux guest, not on this device.");
	return lines.join("\n");
}
