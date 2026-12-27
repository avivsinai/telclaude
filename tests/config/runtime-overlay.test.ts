import fs from "node:fs";
import path from "node:path";

import { Command } from "commander";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const dataDir = await vi.hoisted(async () => {
	const { mkdtempSync } = await import("node:fs");
	const { tmpdir } = await import("node:os");
	const { join } = await import("node:path");
	const dir = mkdtempSync(join(tmpdir(), "telclaude-overlay-"));
	process.env.TELCLAUDE_DATA_DIR = dir;
	return dir;
});

vi.mock("../../src/providers/provider-skill.js", () => ({
	buildSchemaMarkdown: vi.fn(),
	clearProviderSkillState: vi.fn(),
	fetchProviderSchema: vi.fn(async () => ({ ok: false, error: "not used" })),
	refreshExternalProviderSkill: vi.fn(),
}));
vi.mock("../../src/providers/provider-health.js", () => ({
	checkProviderHealth: vi.fn(async () => ({ reachable: false, error: "not used" })),
}));

import { registerNetworkCommand } from "../../src/commands/network.js";
import { addConfiguredProvider } from "../../src/commands/providers.js";
import { registerRelayCommand } from "../../src/commands/relay.js";
import { loadConfig, resetConfigCache } from "../../src/config/config.js";
import { resetConfigPath, setConfigPath } from "../../src/config/path.js";
import { stripRuntimeOverlay } from "../../src/config/runtime-overlay.js";
import { closeLogger } from "../../src/logging.js";

const policyPath = path.join(dataDir, "telclaude.json");
const overlayPath = path.join(dataDir, "telclaude.runtime.json");
const copyPath = `${overlayPath}.before-cleanup`;
const logPath = path.join(dataDir, "logs", "telclaude.log");

const policy = {
	telegram: { allowedChats: [770011122] },
	householdEmergency: { enabled: true },
	cron: { enabled: true },
	security: {
		profile: "simple",
		permissions: { defaultTier: "WRITE_LOCAL", users: { "tg:770011122": { tier: "FULL_ACCESS" } } },
		network: { privateEndpoints: [{ label: "nas", host: "192.168.1.5" }] },
	},
	providers: [{ id: "svc", baseUrl: "http://127.0.0.1:3001", services: ["api"] }],
};
const editedPolicy = {
	...policy,
	telegram: { allowedChats: [222] },
	householdEmergency: { enabled: false },
	cron: { enabled: false },
	security: {
		...policy.security,
		profile: "strict",
		permissions: { defaultTier: "READ_ONLY", users: {} },
	},
};

// Explicit mtimes: two writes can fall in one tick of a coarse filesystem clock.
let mtime = 1_700_000_000;
const writeJson = (file: string, value: unknown) => {
	fs.writeFileSync(file, JSON.stringify(value));
	fs.utimesSync(file, ++mtime, mtime);
};
const readJson = (file: string) => JSON.parse(fs.readFileSync(file, "utf8"));

async function network(...args: string[]): Promise<void> {
	const program = new Command();
	registerNetworkCommand(program);
	await program.parseAsync(["network", ...args], { from: "user" });
}

describe("runtime overlay", () => {
	beforeEach(() => {
		vi.stubEnv("TELCLAUDE_CAPABILITIES_URL", undefined);
		vi.stubEnv("TELCLAUDE_PRIVATE_CONFIG", undefined);
		vi.spyOn(console, "log").mockImplementation(() => {});
		vi.spyOn(console, "error").mockImplementation(() => {});
		fs.rmSync(overlayPath, { force: true });
		fs.rmSync(copyPath, { force: true });
		setConfigPath(policyPath);
		writeJson(policyPath, policy);
	});

	afterEach(() => {
		vi.restoreAllMocks();
		vi.unstubAllEnvs();
		resetConfigCache();
		resetConfigPath();
	});

	afterAll(() => {
		closeLogger();
		fs.rmSync(dataDir, { recursive: true, force: true });
	});

	it("applies policy edits made after a provider was added", async () => {
		await addConfiguredProvider("added", { baseUrl: "http://127.0.0.1:3002", services: ["x"] });
		writeJson(policyPath, editedPolicy);

		const cfg = loadConfig();
		expect({
			emergency: cfg.householdEmergency.enabled,
			cron: cfg.cron.enabled,
			profile: cfg.security.profile,
			tier: cfg.security.permissions?.defaultTier,
			chats: cfg.telegram.allowedChats,
		}).toEqual({
			emergency: false,
			cron: false,
			profile: "strict",
			tier: "READ_ONLY",
			chats: [222],
		});
		expect(cfg.providers.map((provider) => provider.id)).toEqual(["svc", "added"]);
	});

	it("removes a private endpoint that the overlay holds", async () => {
		await addConfiguredProvider("added", { baseUrl: "http://127.0.0.1:3002", services: ["x"] });
		await network("remove", "nas");

		const labels = loadConfig().security.network?.privateEndpoints?.map((e) => e.label);
		expect(labels).toEqual(["provider-added"]);
	});

	it("strips policy copies from an existing overlay at relay start and logs only key names", async () => {
		const state = {
			providers: [
				...policy.providers,
				{ id: "added", baseUrl: "http://127.0.0.1:3002", services: ["x"] },
			],
			security: { network: { privateEndpoints: [{ label: "provider-added", host: "127.0.0.1" }] } },
		};
		writeJson(overlayPath, {
			...policy,
			...state,
			security: { ...policy.security, ...state.security },
		});
		writeJson(policyPath, editedPolicy);
		vi.stubEnv("TELCLAUDE_VAULT_SOCKET", path.join(dataDir, "no-vault.sock"));
		// Without live MCP, --probe-no-telegram stops the relay right after it loads its config.
		vi.spyOn(process, "exit").mockImplementation(() => {
			throw new Error("exit");
		});
		const program = new Command();
		registerRelayCommand(program);
		await expect(
			program.parseAsync(["relay", "--probe-no-telegram"], { from: "user" }),
		).rejects.toThrow("exit");

		expect(readJson(overlayPath)).toEqual(state);
		const entry = fs
			.readFileSync(logPath, "utf8")
			.trim()
			.split("\n")
			.map((line) => JSON.parse(line))
			.find((line) => line.changedKeys);
		expect(entry.changedKeys).toEqual([
			"telegram.allowedChats",
			"householdEmergency.enabled",
			"cron.enabled",
			"security.profile",
			"security.permissions.defaultTier",
			"security.permissions.users",
		]);
		expect(JSON.stringify(entry)).not.toContain("770011122");
	});

	it("removes keys from the overlay only when it can keep a copy of the old file", async () => {
		const old = { ...policy, providers: [], cron: { enabled: false } };
		writeJson(overlayPath, old);
		const oldText = fs.readFileSync(overlayPath, "utf8");

		fs.writeFileSync(copyPath, "earlier copy");
		stripRuntimeOverlay();
		expect(fs.readFileSync(copyPath, "utf8")).toBe("earlier copy");
		expect(fs.readFileSync(overlayPath, "utf8")).toBe(oldText);
		await network("remove", "nas");
		expect(readJson(overlayPath).cron, "key without a copy after a CLI write").toEqual(old.cron);

		writeJson(overlayPath, old);
		fs.rmSync(copyPath);
		stripRuntimeOverlay();
		expect(fs.readFileSync(copyPath, "utf8")).toBe(oldText);
		expect(fs.statSync(copyPath).mode & 0o777).toBe(0o600);
		expect(Object.keys(readJson(overlayPath))).toEqual(["providers", "security"]);
		const entries = fs.readFileSync(logPath, "utf8").trim().split("\n");
		expect(JSON.parse(entries.at(-1) ?? "{}")).toMatchObject({
			copyPath,
			changedKeys: ["cron.enabled"],
		});
	});
});
