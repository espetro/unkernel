// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// External try links (?try=gh:owner/repo[@ref] or an https unkernel.json
// URL). The spec is fetched after the guest is ready, validated as the
// version-1 subset in js/core/try-spec.ts, shown in the confirm dialog with every
// package, pinned download and command, and only then becomes a temporary
// launcher app. Nothing about the spec is trusted: install payloads are
// pinned by SHA-256, package names and paths are restricted, and the
// commands run only inside the guest.
import { KW } from "./kw.ts";
import { launch } from "./launcher.ts";
import { parseTrySpec, trySpecApp, trySpecSummary, trySpecUrl, TrySpecError } from "../../js/core/try-spec.ts";
import type { TerminalApp } from "./apps/types.ts";

/** Run the try link in the page URL, when there is one. */
export async function tryFromUrl(): Promise<void> {
	const param = new URLSearchParams(location.search).get("try");
	if (!param) return;
	const ui = KW.ui!;
	let specUrl = "";
	try {
		specUrl = trySpecUrl(param);
		ui.hostLog(`[host] try link: reading ${specUrl}`);
		const res = await fetch(specUrl, { cache: "no-store" });
		if (!res.ok) throw new Error(`${specUrl}: HTTP ${res.status}`);
		const text = await res.text();
		if (text.length > 64 * 1024) throw new TrySpecError("unkernel.json is over 64 KiB");
		const spec = parseTrySpec(text);
		specUrl = res.url || specUrl;
		const ok = await ui.ask({
			title: `Run ${spec.name}?`,
			msg: trySpecSummary(spec, specUrl),
			ok: "Run in guest",
			untrusted: true,
			icon: "caution",
			url: specUrl,
		});
		if (!ok) { ui.hostLog(`[host] try link: ${spec.name} cancelled`); return; }
		const app: TerminalApp = trySpecApp(spec);
		await launch(app);
	} catch (e) {
		const why = e instanceof TrySpecError ? `invalid unkernel.json: ${e.message}` : (e as Error).message;
		ui.hostLog(`[host] try link: ${why}`);
		ui.toast(`Try link: ${why}`);
	}
}
