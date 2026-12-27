import fs from "node:fs";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";

import { getChildLogger } from "../logging.js";
import {
	deepMerge,
	isPlainObject,
	pickRuntimeState,
	readConfigObject,
	resetConfigCache,
} from "./config.js";
import { resolveConfigPath, resolveRuntimeConfigPath } from "./path.js";

const logger = getChildLogger({ module: "runtime-overlay" });

/** Deep enough for security.permissions.users, whose own keys are chat ids and must not be logged. */
const MAX_LOGGED_KEY_DEPTH = 3;

/** Providers and private endpoints now in effect: the policy file, replaced by the overlay where set. */
export function readRuntimeState(): Record<string, unknown> {
	const policy = readConfigObject(resolveConfigPath()) ?? {};
	const overlay = readConfigObject(resolveRuntimeConfigPath()) ?? {};
	return deepMerge(pickRuntimeState(policy), pickRuntimeState(overlay));
}

/** Store the arrays in `patch`; the overlay keeps the array that the patch leaves out. */
export function updateRuntimeOverlay(patch: Record<string, unknown>): void {
	stripRuntimeOverlay();
	const overlay = readConfigObject(resolveRuntimeConfigPath()) ?? {};
	// Extra keys are still here only when the strip could not keep a copy of them.
	writeOverlay(deepMerge(overlay, pickRuntimeState(patch)));
}

/**
 * Remove policy copies that older versions saved in the overlay, after one copy of the old file is
 * kept next to it. loadConfig() already ignores them, so a failed write changes nothing. Logs key
 * names only.
 */
export function stripRuntimeOverlay(): void {
	const overlayPath = resolveRuntimeConfigPath();
	const overlay = readConfigObject(overlayPath);
	if (!overlay) return;
	const state = pickRuntimeState(overlay);
	if (isDeepStrictEqual(overlay, state)) return;

	const policy = readConfigObject(resolveConfigPath()) ?? {};
	const copyPath = `${overlayPath}.before-cleanup`;
	try {
		// "wx" fails when a copy exists: that copy may hold other values, so it is not replaced.
		fs.writeFileSync(copyPath, fs.readFileSync(overlayPath), { flag: "wx", mode: 0o600 });
	} catch (err) {
		logger.error(
			{ overlayPath, copyPath, error: String(err) },
			"cannot keep a copy of the runtime overlay, so its policy copies stay in it and are ignored",
		);
		return;
	}
	logger.warn(
		{ overlayPath, copyPath, changedKeys: differingKeys(overlay, deepMerge(policy, state)) },
		"removing policy copies from the runtime overlay; changedKeys now follow the policy file, copyPath holds the old file",
	);
	try {
		writeOverlay(state);
	} catch (err) {
		logger.error({ overlayPath, error: String(err) }, "failed to rewrite the runtime overlay");
	}
}

function writeOverlay(overlay: Record<string, unknown>): void {
	const overlayPath = resolveRuntimeConfigPath();
	fs.mkdirSync(path.dirname(overlayPath), { recursive: true });
	const tmpPath = `${overlayPath}.tmp.${process.pid}.${Date.now()}`;
	fs.writeFileSync(tmpPath, JSON.stringify(overlay, null, 2), "utf8");
	fs.renameSync(tmpPath, overlayPath);
	resetConfigCache();
}

function differingKeys(
	overlay: Record<string, unknown>,
	policy: Record<string, unknown>,
	parents: string[] = [],
): string[] {
	return Object.entries(overlay).flatMap(([key, value]) => {
		const keyPath = [...parents, key];
		const policyValue = policy[key];
		if (isDeepStrictEqual(value, policyValue)) return [];
		if (isPlainObject(value) && keyPath.length < MAX_LOGGED_KEY_DEPTH) {
			return differingKeys(value, isPlainObject(policyValue) ? policyValue : {}, keyPath);
		}
		return [keyPath.join(".")];
	});
}
