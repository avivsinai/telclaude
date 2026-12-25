import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
	decideWhatsAppAuthStore,
	migrateLegacyAuthStateToSqlite,
	openWhatsAppAuthState,
	whatsAppAuthLayout,
	type WhatsAppAuthStoreApi,
} from "../../src/whatsapp-bridge/auth-store.js";

/**
 * The auth store drives the real Baileys adapters (multi-file → SQLite) in
 * these tests: no network is involved, and the migration must not drop the
 * active creds or session keys, so the assertions read the durable state back.
 */
async function realBaileysApi(): Promise<WhatsAppAuthStoreApi> {
	const baileys = (await import("@whiskeysockets/baileys")) as unknown as WhatsAppAuthStoreApi;
	return baileys;
}

type LegacySeed = {
	readonly credsMarker: string;
	readonly sessionKeyId: string;
	readonly sessionValue: Record<string, unknown>;
};

async function seedLegacyStore(api: WhatsAppAuthStoreApi, legacyDir: string): Promise<LegacySeed> {
	const { state, saveCreds } = await api.useMultiFileAuthState(legacyDir);
	const credsMarker = `marker-${Math.random().toString(36).slice(2)}`;
	(state.creds as Record<string, unknown>).advSecretKey = credsMarker;
	await saveCreds();
	const sessionKeyId = "15551234567.0";
	const sessionValue = { record: { sessionMarker: credsMarker } };
	await state.keys.set({ session: { [sessionKeyId]: sessionValue } });
	return { credsMarker, sessionKeyId, sessionValue };
}

function readCredsMarker(dataDir: string): unknown {
	const layout = whatsAppAuthLayout(dataDir);
	const handle = new Database(layout.dbPath, { readonly: true });
	try {
		const row = handle
			.prepare("SELECT value FROM creds WHERE key = '__creds__'")
			.get() as { value: string } | undefined;
		if (!row) return undefined;
		const parsed = JSON.parse(row.value) as { advSecretKey?: string };
		return parsed.advSecretKey;
	} finally {
		handle.close();
	}
}

async function readSessionKey(
	api: WhatsAppAuthStoreApi,
	dbPath: string,
	sessionKeyId: string,
): Promise<unknown> {
	const sqlite = await api.useSqliteAuthState({ dbPath });
	try {
		const result = (await sqlite.state.keys.get("session", [sessionKeyId])) as Record<
			string,
			unknown
		>;
		return result[sessionKeyId];
	} finally {
		sqlite.close();
	}
}

describe("WhatsApp auth store decision", () => {
	it("migrates a parsable legacy store once and then stays on SQLite", () => {
		expect(
			decideWhatsAppAuthStore({
				legacyDirExists: true,
				legacyCredsFilePresent: true,
				legacyCredsParsable: true,
				dbPresent: false,
				dbOpenable: true,
			}),
		).toEqual({ kind: "migrate" });
		expect(
			decideWhatsAppAuthStore({
				legacyDirExists: false,
				legacyCredsFilePresent: false,
				legacyCredsParsable: false,
				dbPresent: true,
				dbOpenable: true,
			}),
		).toEqual({ kind: "sqlite" });
	});

	it("never re-pairs over legacy creds it cannot parse or a database it cannot open", () => {
		expect(
			decideWhatsAppAuthStore({
				legacyDirExists: true,
				legacyCredsFilePresent: true,
				legacyCredsParsable: false,
				dbPresent: false,
				dbOpenable: true,
			}),
		).toEqual({ kind: "multi-file" });
		expect(
			decideWhatsAppAuthStore({
				legacyDirExists: false,
				legacyCredsFilePresent: false,
				legacyCredsParsable: false,
				dbPresent: true,
				dbOpenable: false,
			}),
		).toEqual({ kind: "multi-file" });
	});

	it("starts a fresh SQLite store when there is no legacy state to preserve", () => {
		expect(
			decideWhatsAppAuthStore({
				legacyDirExists: false,
				legacyCredsFilePresent: false,
				legacyCredsParsable: false,
				dbPresent: false,
				dbOpenable: false,
			}),
		).toEqual({ kind: "sqlite-fresh" });
		expect(
			decideWhatsAppAuthStore({
				legacyDirExists: true,
				legacyCredsFilePresent: false,
				legacyCredsParsable: false,
				dbPresent: false,
				dbOpenable: false,
			}),
		).toEqual({ kind: "sqlite-fresh" });
	});
});

describe("WhatsApp auth store open and migration", () => {
	let tempDir: string;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-wa-auth-"));
	});

	afterEach(() => {
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	it("migrates a legacy multi-file store, archives it, and keeps creds and session keys", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		const seed = await seedLegacyStore(api, layout.legacyDir);

		const store = await openWhatsAppAuthState({ dataDir: tempDir, api });
		try {
			expect(store.kind).toBe("sqlite");
			expect(fs.existsSync(layout.dbPath)).toBe(true);
			expect(fs.existsSync(layout.legacyDir)).toBe(false);
			const archives = fs
				.readdirSync(tempDir)
				.filter((entry) => entry.startsWith("auth.migrated-"));
			expect(archives).toHaveLength(1);
			expect(
				fs.existsSync(path.join(tempDir, archives[0], "creds.json")),
			).toBe(true);

			expect(readCredsMarker(tempDir)).toBe(seed.credsMarker);
			expect(await readSessionKey(api, layout.dbPath, seed.sessionKeyId)).toEqual(
				seed.sessionValue,
			);
			expect(fs.statSync(layout.dbPath).mode & 0o777).toBe(0o600);
		} finally {
			store.close();
		}

		// A restart after migration stays on SQLite and creates no second archive.
		const reopened = await openWhatsAppAuthState({ dataDir: tempDir, api });
		try {
			expect(reopened.kind).toBe("sqlite");
			expect(readCredsMarker(tempDir)).toBe(seed.credsMarker);
		} finally {
			reopened.close();
		}
		expect(
			fs.readdirSync(tempDir).filter((entry) => entry.startsWith("auth.migrated-")),
		).toHaveLength(1);
	});

	it("starts a fresh SQLite store when the data dir has no legacy state", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);

		const store = await openWhatsAppAuthState({ dataDir: tempDir, api });
		try {
			expect(store.kind).toBe("sqlite");
			expect(fs.existsSync(layout.dbPath)).toBe(true);
			expect(fs.existsSync(layout.legacyDir)).toBe(false);
			// saveCreds persists through the SQLite store and survives a reopen.
			(store.state.creds as Record<string, unknown>).advSecretKey = "fresh-marker";
			await store.saveCreds();
		} finally {
			store.close();
		}
		expect(readCredsMarker(tempDir)).toBe("fresh-marker");
	});

	it("runs on the multi-file store when creds.json is corrupt and never touches it", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		const seed = await seedLegacyStore(api, layout.legacyDir);
		const credsPath = path.join(layout.legacyDir, "creds.json");
		const corruptContent = '{"advSecretKey": "truncated';
		fs.writeFileSync(credsPath, corruptContent);

		await expect(openWhatsAppAuthState({ dataDir: tempDir, api })).rejects.toThrow(
			/AuthFileCorruptError|corrupt/i,
		);
		// The corrupt file is untouched and no database shadows it.
		expect(fs.readFileSync(credsPath, "utf8")).toBe(corruptContent);
		expect(fs.existsSync(layout.dbPath)).toBe(false);
		expect(seed.credsMarker).toBeTruthy();
	});

	it("falls back to the multi-file store and removes partial databases when migration fails", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		await seedLegacyStore(api, layout.legacyDir);

		const failingApi: WhatsAppAuthStoreApi = {
			...api,
			migrateAuthState: async () => {
				throw new Error("simulated migration failure");
			},
		};
		const store = await openWhatsAppAuthState({ dataDir: tempDir, api: failingApi });
		try {
			expect(store.kind).toBe("multi-file");
			expect(fs.existsSync(layout.dbPath)).toBe(false);
			expect(fs.existsSync(layout.walPath)).toBe(false);
			expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(true);
		} finally {
			store.close();
		}
	});

	it("keeps the legacy store when the migration does not verify", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		await seedLegacyStore(api, layout.legacyDir);

		const unverifiedApi: WhatsAppAuthStoreApi = {
			...api,
			migrateAuthState: async () => ({
				creds: { copied: true },
				counts: {},
				verified: false,
				warnings: ["id mismatch for session"],
			}),
		};
		const store = await openWhatsAppAuthState({ dataDir: tempDir, api: unverifiedApi });
		try {
			expect(store.kind).toBe("multi-file");
			// Partial destination removed so the next boot retries cleanly.
			expect(fs.existsSync(layout.dbPath)).toBe(false);
			expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(true);
			const archives = fs
				.readdirSync(tempDir)
				.filter((entry) => entry.startsWith("auth.migrated-"));
			expect(archives).toHaveLength(0);
		} finally {
			store.close();
		}
	});

	it("migrateLegacyAuthStateToSqlite archives only after a verified copy", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		const seed = await seedLegacyStore(api, layout.legacyDir);

		const outcome = await migrateLegacyAuthStateToSqlite({
			layout,
			api,
			now: () => new Date("2026-12-25T00:00:00.000Z"),
		});
		expect(outcome.kind).toBe("migrated");
		if (outcome.kind !== "migrated") return;
		expect(outcome.result.verified).toBe(true);
		expect(outcome.archiveDir).toContain("auth.migrated-2026-12-25T00-00-00-000Z");
		expect(fs.existsSync(outcome.archiveDir)).toBe(true);
		expect(readCredsMarker(tempDir)).toBe(seed.credsMarker);
	});
});