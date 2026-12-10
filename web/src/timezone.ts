// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// The host browser's IANA time zone, made a safe kw.tz= kernel-command-line
// argument for a fresh guest boot. boot.ts owns when it is applied.

/** An IANA time zone name safe for `kw.tz=` on the kernel command line. */
export function validTimeZoneName(timeZone: string): boolean {
	return /^[A-Za-z0-9_+./-]+$/.test(timeZone) && !timeZone.startsWith("/") && !timeZone.includes("..");
}

/** This browser's IANA time zone, or null where the engine does not give a safe name. */
export function hostTimeZone(): string | null {
	try {
		const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
		return typeof timeZone === "string" && validTimeZoneName(timeZone) ? timeZone : null;
	} catch {
		return null;
	}
}

/** The command line with the browser's time zone for the guest, unless `kw.tz=` already says one. */
export function timeZoneCmdline(cmdline: string, timeZone = hostTimeZone()): string {
	return timeZone && validTimeZoneName(timeZone) && !/(?:^|\s)kw\.tz=/.test(cmdline) ? `${cmdline} kw.tz=${timeZone}` : cmdline;
}
