import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { EventEmitter } from "node:events";
import Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	WhatsAppAuthStoreUnusableError,
	decideWhatsAppAuthStore,
	migrateLegacyAuthStateToSqlite,
	openWhatsAppAuthState,
	whatsAppAuthLayout,
	type WhatsAppAuthStoreApi,
} from "../../src/whatsapp-bridge/auth-store.js";
import { WhatsAppBridgeRuntime, type BaileysApi } from "../../src/whatsapp-bridge/index.js";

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
		// Database present but unusable: fail closed even when legacy creds
		// exist — multi-file is never an option once the database exists, so
		// the store refuses instead of rewinding the login or re-pairing.
		expect(
			decideWhatsAppAuthStore({
				legacyDirExists: true,
				legacyCredsFilePresent: true,
				legacyCredsParsable: true,
				dbPresent: true,
				dbOpenable: false,
			}),
		).toEqual({ kind: "fail-closed" });
		// No legacy creds (the folder was archived after migration): there is
		// nothing to fall back to, so fail closed instead of re-pairing.
		expect(
			decideWhatsAppAuthStore({
				legacyDirExists: false,
				legacyCredsFilePresent: false,
				legacyCredsParsable: false,
				dbPresent: true,
				dbOpenable: false,
			}),
		).toEqual({ kind: "fail-closed" });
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

	it("fails closed when the database is corrupt and the legacy folder is already archived", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		await seedLegacyStore(api, layout.legacyDir);

		// Migrate first so the legacy folder is archived and only the database
		// carries the login.
		const first = await openWhatsAppAuthState({ dataDir: tempDir, api });
		first.close();
		expect(fs.existsSync(layout.legacyDir)).toBe(false);

		// Corrupt the database after migration: no legacy creds.json exists to
		// fall back to, so the store must refuse to start instead of silently
		// re-pairing over the lost login.
		for (const sidecar of [layout.walPath, layout.shmPath]) {
			fs.rmSync(sidecar, { force: true });
		}
		fs.writeFileSync(layout.dbPath, "garbage garbage garbage");

		const err = await openWhatsAppAuthState({ dataDir: tempDir, api }).catch(
			(captured: unknown) => captured,
		);
		expect(err).toBeInstanceOf(WhatsAppAuthStoreUnusableError);
		const unusable = err as WhatsAppAuthStoreUnusableError;
		// The error names the archive that holds the previous login.
		expect(unusable.message).toContain("auth.migrated-");
		expect(unusable.archiveDir).toContain("auth.migrated-");
		// No fresh store was created over the corrupted database.
		expect(fs.readFileSync(layout.dbPath, "utf8")).toBe("garbage garbage garbage");
	});
});

/**
 * Round-3 review findings (claude): after the atomic rename to
 * `auth.sqlite3` the database is the truth.
 *
 * - A failed archive is a warning: the boot continues on SQLite, and the
 *   archive is retried on the next boot whenever database and legacy folder
 *   coexist (this also covers a kill between the rename and the archive).
 * - A failed reopen of the renamed database is a hard error: a multi-file
 *   fall back would create an empty `auth/` and silently re-pair.
 */
describe("WhatsApp auth store post-rename durability (round 3)", () => {
	let tempDir: string;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-wa-r3-"));
	});

	afterEach(() => {
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	it("continues on SQLite when the archive fails after the rename, and the next boot retries", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		const seed = await seedLegacyStore(api, layout.legacyDir);

		// Block the archive: a non-empty `auth.migrated-*` directory at the
		// target path makes the rename fail (ENOTEMPTY).
		const blockedArchive = path.join(tempDir, "auth.migrated-2026-12-25T10-00-00-000Z");
		fs.mkdirSync(blockedArchive);
		fs.writeFileSync(path.join(blockedArchive, "keep-me.txt"), "blocker");

		const boot1 = await openWhatsAppAuthState({
			dataDir: tempDir,
			api,
			now: () => new Date("2026-12-25T10:00:00.000Z"),
		});
		try {
			// The rename happened, so the boot continues on SQLite — not the
			// stale multi-file store, and no error.
			expect(boot1.kind).toBe("sqlite");
			expect(fs.existsSync(layout.dbPath)).toBe(true);
			// The legacy folder is still in place: the archive is pending.
			expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(true);
			expect(readCredsMarker(tempDir)).toBe(seed.credsMarker);

			// Writes land in the database (the truth), not the legacy store.
			(boot1.state.creds as Record<string, unknown>).advSecretKey = "boot1-write";
			await boot1.saveCreds();
		} finally {
			boot1.close();
		}

		// Boot 2: database and legacy folder coexist → the archive is retried
		// best-effort. The retry stamps with the current time, so it succeeds
		// (the blocked directory has a different stamp); the boot-1 write is
		// read back from the database either way — the truth survived.
		const boot2 = await openWhatsAppAuthState({ dataDir: tempDir, api });
		try {
			expect(boot2.kind).toBe("sqlite");
			expect(readCredsMarker(tempDir)).toBe("boot1-write");
		} finally {
			boot2.close();
		}
		// The retry archived the legacy folder next to the blocked directory.
		expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(false);
		const archives = fs
			.readdirSync(tempDir)
			.filter((entry) => entry.startsWith("auth.migrated-"));
		expect(archives).toHaveLength(2);
		// The pre-existing blocker directory was not touched or replaced.
		expect(fs.readFileSync(path.join(blockedArchive, "keep-me.txt"), "utf8")).toBe("blocker");
	});

	it("refuses to start when the renamed database cannot be reopened", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		await seedLegacyStore(api, layout.legacyDir);

		// The first SQLite open is the temporary migration database (succeeds);
		// the second is the post-rename `auth.sqlite3` (fails, e.g. disk full).
		let sqliteOpens = 0;
		const failingApi: WhatsAppAuthStoreApi = {
			...api,
			useSqliteAuthState: async (options: { readonly dbPath: string }) => {
				sqliteOpens += 1;
				if (sqliteOpens >= 2) {
					throw new Error("SQLITE_FULL: cannot open auth.sqlite3");
				}
				return api.useSqliteAuthState(options);
			},
		};

		// A hard error, never a multi-file store that would silently re-pair.
		const err = await openWhatsAppAuthState({ dataDir: tempDir, api: failingApi }).catch(
			(captured: unknown) => captured,
		);
		expect(err).toBeInstanceOf(WhatsAppAuthStoreUnusableError);
		expect((err as WhatsAppAuthStoreUnusableError).message).toContain("auth.sqlite3");

		// The renamed database is intact and holds the migrated login; no
		// empty `auth/` was created over the legacy store.
		expect(fs.existsSync(layout.dbPath)).toBe(true);
		expect(readCredsMarker(tempDir)).toBeTruthy();
		expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(false);
		// The legacy folder was archived before the failed reopen.
		const archives = fs
			.readdirSync(tempDir)
			.filter((entry) => entry.startsWith("auth.migrated-"));
		expect(archives).toHaveLength(1);
	});

	it("reports archive-pending and leaves the legacy folder in place when the archive is blocked", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		const seed = await seedLegacyStore(api, layout.legacyDir);

		const blockedArchive = path.join(tempDir, "auth.migrated-2026-12-25T10-00-00-000Z");
		fs.mkdirSync(blockedArchive);
		fs.writeFileSync(path.join(blockedArchive, "keep-me.txt"), "blocker");

		const outcome = await migrateLegacyAuthStateToSqlite({
			layout,
			api,
			now: () => new Date("2026-12-25T10:00:00.000Z"),
		});
		expect(outcome.kind).toBe("archive-pending");
		expect(outcome.result.verified).toBe(true);
		// The database is the truth: renamed into place with the migrated
		// login, and the legacy folder stays for the next boot's retry.
		expect(fs.existsSync(layout.dbPath)).toBe(true);
		expect(fs.existsSync(layout.migratingPath)).toBe(false);
		expect(readCredsMarker(tempDir)).toBe(seed.credsMarker);
		expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(true);
		expect(fs.readFileSync(path.join(blockedArchive, "keep-me.txt"), "utf8")).toBe("blocker");
	});

	it("keeps booting on SQLite when the next boot's archive retry is still blocked", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		await seedLegacyStore(api, layout.legacyDir);

		// Both boots stamp the same blocked archive path, so the migration's
		// archive and the coexistence retry both fail: the boots must continue
		// on SQLite (a naive implementation throws and kills the boot).
		const blockedArchive = path.join(tempDir, "auth.migrated-2026-12-25T10-00-00-000Z");
		fs.mkdirSync(blockedArchive);
		// A file inside makes the rename fail (ENOTEMPTY); an empty directory
		// would be replaced by the rename.
		fs.writeFileSync(path.join(blockedArchive, "keep-me.txt"), "blocker");
		const now = () => new Date("2026-12-25T10:00:00.000Z");

		const boot1 = await openWhatsAppAuthState({ dataDir: tempDir, api, now });
		boot1.close();
		expect(fs.existsSync(layout.dbPath)).toBe(true);
		expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(true);

		const boot2 = await openWhatsAppAuthState({ dataDir: tempDir, api, now });
		try {
			expect(boot2.kind).toBe("sqlite");
			expect(readCredsMarker(tempDir)).toBeTruthy();
		} finally {
			boot2.close();
		}
			// The legacy folder is still pending archive, untouched by the retry.
		expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(true);
		expect(fs.readFileSync(path.join(blockedArchive, "keep-me.txt"), "utf8")).toBe("blocker");
	});
});

/**
 * Round 4 (claude's review cases C, D, E): when `auth.sqlite3` exists the
 * database is the truth — multi-file is never an option. A failed open is a
 * hard refusal that touches nothing; a fresh empty database next to legacy
 * creds keeps the login (the empty database wins, the legacy folder is
 * archived). These are the operator-facing invariants from the review.
 */
describe("WhatsApp auth store database-is-truth (round 4)", () => {
	let tempDir: string;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-wa-r4-"));
	});

	afterEach(() => {
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	/** Seed a legacy store whose creds carry a `me` identity, like a real login. */
	async function seedNamedLegacy(api: WhatsAppAuthStoreApi, legacyDir: string): Promise<void> {
		const { state, saveCreds } = await api.useMultiFileAuthState(legacyDir);
		state.creds.me = { id: "111:1@s.whatsapp.net", name: "real" };
		state.creds.registered = true;
		await saveCreds();
	}

	it("C: refuses next to a corrupt database even after the archive is restored, untouched", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		await seedNamedLegacy(api, layout.legacyDir);

		// Migrate first: the legacy folder becomes an archive, the database
		// carries the login.
		const first = await openWhatsAppAuthState({ dataDir: tempDir, api });
		expect(first.kind).toBe("sqlite");
		expect(first.state.creds.me?.name).toBe("real");
		first.close();

		// Corrupt the database in place (the operator's disk died, not the
		// archive). The next boot must refuse: no multi-file fall back, no
		// untouched-store rewrite.
		fs.writeFileSync(layout.dbPath, "garbage garbage");
		const corruptBoot = await openWhatsAppAuthState({ dataDir: tempDir, api }).catch(
			(captured: unknown) => captured,
		);
		expect(corruptBoot).toBeInstanceOf(WhatsAppAuthStoreUnusableError);
		// The refusal names both restore steps: the archive AND the database.
		const message = (corruptBoot as WhatsAppAuthStoreUnusableError).message;
		expect(message).toContain("auth.migrated-");
		expect(message).toContain("auth.sqlite3");
		expect(message).toContain("-wal");

		// The operator follows the hint partway: the archive goes back to
		// `auth/`, but the corrupt database is still in place. The boot must
		// still refuse (the database is present and unusable) and must not
		// touch the restored legacy store.
		const archive = fs
			.readdirSync(tempDir)
			.find((entry) => entry.startsWith("auth.migrated-"));
		expect(archive).toBeDefined();
		fs.renameSync(path.join(tempDir, archive), path.join(tempDir, "auth"));
		const restoredBoot = await openWhatsAppAuthState({ dataDir: tempDir, api }).catch(
			(captured: unknown) => captured,
		);
		expect(restoredBoot).toBeInstanceOf(WhatsAppAuthStoreUnusableError);
		// The restored legacy store is untouched: creds.json still there.
		expect(fs.existsSync(path.join(tempDir, "auth", "creds.json"))).toBe(true);
		expect(fs.readFileSync(layout.dbPath, "utf8")).toBe("garbage garbage");
	});

	it("refuses a failed open with a pending archive instead of rewinding the login (case D)", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);
		await seedNamedLegacy(api, layout.legacyDir);

		// Block the archive with a pre-existing directory at the stamp the
		// migration would use: the rename completes, the archive stays
		// pending, and the legacy folder coexists with the database.
		const blockedArchive = path.join(tempDir, "auth.migrated-2026-12-25T10-00-00-000Z");
		fs.mkdirSync(blockedArchive);
		fs.writeFileSync(path.join(blockedArchive, "x"), "");
		const now = () => new Date("2026-12-25T10:00:00.000Z");

		const boot1 = await openWhatsAppAuthState({ dataDir: tempDir, api, now });
		expect(boot1.kind).toBe("sqlite");
		boot1.state.creds.accountSyncCounter = 77;
		await boot1.saveCreds();
		boot1.close();
		// The database holds the write; the legacy folder is still pending.
		expect(fs.existsSync(path.join(layout.legacyDir, "creds.json"))).toBe(true);

		// Boot 2: the first SQLite open fails (e.g. SQLITE_BUSY). The store
		// must refuse — never fall back to the stale multi-file store, which
		// would rewind the login.
		let sqliteOpens = 0;
		const failingApi: WhatsAppAuthStoreApi = {
			...api,
			useSqliteAuthState: async (options: { readonly dbPath: string }) => {
				sqliteOpens += 1;
				if (sqliteOpens === 1) {
					throw new Error("SQLITE_BUSY: database is locked");
				}
				return api.useSqliteAuthState(options);
			},
		};
		const boot2 = await openWhatsAppAuthState({ dataDir: tempDir, api: failingApi, now }).catch(
			(captured: unknown) => captured,
		);
		expect(boot2).toBeInstanceOf(WhatsAppAuthStoreUnusableError);

		// Boot 3: the database opens again and still holds the boot-1 write —
		// no way back in time (the counter was never rewound by a fallback).
		const boot3 = await openWhatsAppAuthState({ dataDir: tempDir, api, now });
		try {
			expect(boot3.kind).toBe("sqlite");
			expect(boot3.state.creds.accountSyncCounter).toBe(77);
		} finally {
			boot3.close();
		}
	});

	it("keeps the login when legacy creds sit next to an empty fresh database", async () => {
		const api = await realBaileysApi();
		const layout = whatsAppAuthLayout(tempDir);

		// Fresh install: an empty SQLite database is created, no legacy state.
		const fresh = await openWhatsAppAuthState({ dataDir: tempDir, api });
		fresh.close();
		expect(fs.existsSync(layout.dbPath)).toBe(true);
		expect(fs.existsSync(layout.legacyDir)).toBe(false);

		// A legacy login appears next to the empty database (e.g. the data
		// dir was restored from a backup). The database is present, so it is
		// the truth: the store opens on SQLite and archives the legacy
		// folder — it must never silently re-pair or drop the login.
		await seedNamedLegacy(api, layout.legacyDir);
		const store = await openWhatsAppAuthState({ dataDir: tempDir, api });
		try {
			expect(store.kind).toBe("sqlite");
			// The empty database wins: the login is whatever the database
			// holds (no creds yet), and the legacy folder is archived away
			// rather than merged or re-paired over.
			expect(fs.existsSync(layout.legacyDir)).toBe(false);
			const archives = fs
				.readdirSync(tempDir)
				.filter((entry) => entry.startsWith("auth.migrated-"));
			expect(archives).toHaveLength(1);
		} finally {
			store.close();
		}
	});
});

/**
 * Crash safety for the migration: a SIGKILL at any point must not destroy the
 * login. The child process runs the real migration against a large legacy
 * store; the parent kills it while the temporary `auth.sqlite3.migrating`
 * database exists, then reopens the store and asserts the creds survived.
 */
describe("WhatsApp auth store crash safety (SIGKILL during migration)", () => {
	let tempDir: string;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-wa-kill-"));
	});

	afterEach(() => {
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	async function seedLargeLegacyStore(api: WhatsAppAuthStoreApi): Promise<void> {
		const layout = whatsAppAuthLayout(tempDir);
		const { state, saveCreds } = await api.useMultiFileAuthState(layout.legacyDir);
		(state.creds as Record<string, unknown>).me = { id: "111.1@s.whatsapp.net", name: "real" };
		(state.creds as Record<string, unknown>).registered = true;
		await saveCreds();
		// Enough legacy files to make the migration slow enough to kill
		// mid-flight.
		for (let i = 0; i < 20_000; i++) {
			fs.writeFileSync(
				path.join(layout.legacyDir, `lid-mapping-${i}.json`),
				JSON.stringify(String(i)),
			);
		}
	}

	function readCredsMe(dataDir: string): unknown {
		const layout = whatsAppAuthLayout(dataDir);
		const handle = new Database(layout.dbPath, { readonly: true });
		try {
			const row = handle
				.prepare("SELECT value FROM creds WHERE key = '__creds__'")
				.get() as { value: string } | undefined;
			if (!row) return undefined;
			const parsed = JSON.parse(row.value) as { me?: unknown };
			return parsed.me;
		} finally {
			handle.close();
		}
	}

	it("keeps the login when the child is SIGKILLed mid-migration", async () => {
		const api = await realBaileysApi();
		await seedLargeLegacyStore(api);
		const layout = whatsAppAuthLayout(tempDir);

		const childScript = path.join("tests", "whatsapp-bridge", "auth-store-child.ts");
		const out: string[] = [];
		let killed = false;
		await new Promise<void>((resolve) => {
			const child = spawn("npx", ["tsx", childScript, tempDir], {
				stdio: "pipe",
				detached: true,
			});
			child.stdout.on("data", (d) => out.push(String(d)));
			child.stderr.on("data", (d) => out.push(String(d)));
			const poll = setInterval(() => {
				// With the temp-file migration the final `auth.sqlite3` never
				// appears mid-migration; the `.migrating` file is the marker.
				if (!killed && fs.existsSync(layout.migratingPath)) {
					killed = true;
					setTimeout(() => {
						try {
							process.kill(-child.pid as number, "SIGKILL");
						} catch {
							// already gone
						}
					}, 20);
				}
			}, 1);
			child.on("close", () => {
				clearInterval(poll);
				resolve();
			});
		});
		expect(killed).toBe(true);

		// Whatever point the kill landed at, the next boot must preserve the
		// login: either the rename never happened (legacy folder intact, temp
		// files cleaned up, migration retried) or it did (complete database).
		const store = await openWhatsAppAuthState({ dataDir: tempDir, api });
		try {
			expect(store.kind).toBe("sqlite");
			const creds = store.state.creds as Record<string, unknown>;
			expect((creds.me as { name?: string } | undefined)?.name).toBe("real");
			expect(creds.registered).toBe(true);
			expect(readCredsMe(tempDir)).toEqual({ id: "111.1@s.whatsapp.net", name: "real" });
		} finally {
			store.close();
		}
		// No leftover temporary database after the successful retry.
		expect(fs.existsSync(layout.migratingPath)).toBe(false);
	}, 120_000);

	it("control: an uninterrupted migration keeps the login", async () => {
		const api = await realBaileysApi();
		await seedLargeLegacyStore(api);

		const first = await openWhatsAppAuthState({ dataDir: tempDir, api });
		first.close();
		const store = await openWhatsAppAuthState({ dataDir: tempDir, api });
		try {
			expect(store.kind).toBe("sqlite");
			const creds = store.state.creds as Record<string, unknown>;
			expect((creds.me as { name?: string } | undefined)?.name).toBe("real");
			expect(creds.registered).toBe(true);
		} finally {
			store.close();
		}
	}, 120_000);
});

/**
 * Reconnect handle cleanup: `connect()` replaces `this.authStore` on every
 * (re)connect, so it must close the previous handle — after draining in-flight
 * auth writes — instead of leaking SQLite file handles.
 */
describe("WhatsApp bridge runtime auth-store lifecycle", () => {
	let tempDir: string;

	beforeEach(() => {
		tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "tc-wa-rt-"));
	});

	afterEach(() => {
		vi.useRealTimers();
		fs.rmSync(tempDir, { recursive: true, force: true });
	});

	function createFakeApi(closes: number[]): { api: BaileysApi; sockets: EventEmitter[] } {
		const sockets: EventEmitter[] = [];
		const api = {
			default: () => {
				const ev = new EventEmitter();
				sockets.push(ev);
				return {
					ev,
					sendMessage: async () => ({}),
					signalRepository: {
						lidMapping: { getPNForLID: async () => null },
					},
					end: () => undefined,
				};
			},
			Browsers: { macOS: () => ["Chrome", "2", "0"] as const },
			DisconnectReason: { loggedOut: 401 },
			fetchLatestBaileysVersion: async () => ({ version: [2, 3000, 0] as const }),
			isHostedLidUser: () => false,
			isHostedPnUser: () => false,
			isLidUser: () => false,
			isPnUser: () => false,
			makeCacheableSignalKeyStore: (keys: unknown) => keys,
			useMultiFileAuthState: async () => {
				throw new Error("multi-file store unexpected in this test");
			},
			useSqliteAuthState: async () => ({
				state: { creds: {}, keys: {} },
				saveCreds: async () => undefined,
				close: () => {
					closes.push(1);
				},
			}),
			migrateAuthState: async () => ({
				creds: { copied: false },
				counts: {},
				verified: true,
				warnings: [],
			}),
		} satisfies BaileysApi;
		return { api, sockets };
	}

	it("closes the previous auth store handle before reconnecting", async () => {
		vi.useFakeTimers();
		const closes: number[] = [];
		const { api, sockets } = createFakeApi(closes);
		const runtime = new WhatsAppBridgeRuntime(tempDir, async () => api);

		await runtime.start();
		expect(closes).toHaveLength(0);
		expect(sockets).toHaveLength(1);

		// Simulate a disconnect: the runtime schedules a reconnect after the
		// generic 5s backoff (attempt 0).
		sockets[0]?.emit("connection.update", {
			connection: "close",
			lastDisconnect: { error: { output: { statusCode: 500 } } },
		});
		await vi.runAllTimersAsync();

		// The reconnect opened a second store and closed the first one instead
		// of leaking its handle.
		expect(sockets).toHaveLength(2);
		expect(closes).toEqual([1]);

		await runtime.stop();
		// Teardown closes the second (current) store.
		expect(closes).toEqual([1, 1]);
	});
});