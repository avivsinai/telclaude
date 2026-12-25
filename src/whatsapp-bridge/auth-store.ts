import fs from "node:fs";
import path from "node:path";

/**
 * WhatsApp bridge auth-state store selection and one-way multi-file → SQLite
 * migration.
 *
 * Baileys 7.2 deprecated `useMultiFileAuthState` for production: one JSON file
 * per signal key grows without bound (the bridge volume once held 67k files:
 * ~46k `message-secret`, ~16k `lid-mapping`). `useSqliteAuthState` keeps the
 * same state in a single database file with atomic multi-type writes and
 * constant-time reads. This module:
 *
 * 1. opens the SQLite store at `<dataDir>/auth.sqlite3` (steady state);
 * 2. one-way migrates an existing multi-file store at `<dataDir>/auth` into
 *    it with Baileys' `migrateAuthState` (verified id-set comparison,
 *    skip-existing, source never mutated);
 * 3. archives the multi-file folder to `<dataDir>/auth.migrated-<UTC stamp>`
 *    after a verified migration instead of deleting it — the live WhatsApp
 *    login is never destroyed by automation, and growth stays bounded because
 *    migration runs once per folder;
 * 4. falls back to the multi-file store for the current run when the SQLite
 *    store cannot be opened or the migration cannot be verified, so a bad
 *    migration never takes the bridge — or the login — down.
 */

/** Minimal shape of a Baileys `AuthenticationState`. */
export type WhatsAppAuthStateLike = {
	readonly creds: Record<string, unknown>;
	readonly keys: unknown;
};

export type WhatsAppMultiFileAuthState = {
	readonly state: WhatsAppAuthStateLike;
	readonly saveCreds: () => Promise<void>;
};

export type WhatsAppSqliteAuthState = WhatsAppMultiFileAuthState & {
	readonly close: () => void;
};

export type WhatsAppMigrateAuthStateResult = {
	readonly creds: { readonly copied: boolean };
	readonly counts: Record<string, number>;
	readonly verified: boolean;
	readonly warnings: readonly string[];
};

/** The Baileys auth-store APIs this module drives (narrow, test doubles OK). */
export type WhatsAppAuthStoreApi = {
	readonly useMultiFileAuthState: (folder: string) => Promise<WhatsAppMultiFileAuthState>;
	readonly useSqliteAuthState: (options: {
		readonly dbPath: string;
	}) => Promise<WhatsAppSqliteAuthState>;
	readonly migrateAuthState: (options: {
		readonly from: WhatsAppAuthStateLike;
		readonly to: WhatsAppAuthStateLike;
		readonly logger?: unknown;
	}) => Promise<WhatsAppMigrateAuthStateResult>;
};

export type WhatsAppAuthStoreKind = "sqlite" | "multi-file";

export type WhatsAppAuthStore = {
	readonly kind: WhatsAppAuthStoreKind;
	readonly state: WhatsAppAuthStateLike;
	readonly saveCreds: () => Promise<void>;
	/** Closes the SQLite handle; a no-op for the multi-file store. */
	readonly close: () => void;
};

export type WhatsAppAuthLayout = {
	readonly dataDir: string;
	/** Legacy multi-file auth folder (`<dataDir>/auth`). */
	readonly legacyDir: string;
	/** SQLite auth database (`<dataDir>/auth.sqlite3`). */
	readonly dbPath: string;
	readonly walPath: string;
	readonly shmPath: string;
};

export type WhatsAppAuthStoreLogger = {
	readonly info: (obj: Record<string, unknown>, msg: string) => void;
	readonly warn: (obj: Record<string, unknown>, msg: string) => void;
};

export function whatsAppAuthLayout(dataDir: string): WhatsAppAuthLayout {
	return {
		dataDir,
		legacyDir: path.join(dataDir, "auth"),
		dbPath: path.join(dataDir, "auth.sqlite3"),
		walPath: path.join(dataDir, "auth.sqlite3-wal"),
		shmPath: path.join(dataDir, "auth.sqlite3-shm"),
	};
}

/** Which store to open for the current on-disk situation. */
export type WhatsAppAuthStoreDecision =
	/** Legacy folder with creds.json and no database yet: migrate once. */
	| { readonly kind: "migrate" }
	/** Database present (migrated or paired fresh): use SQLite. */
	| { readonly kind: "sqlite" }
	/** No usable database and no legacy creds: start a fresh SQLite store. */
	| { readonly kind: "sqlite-fresh" }
	/** Legacy creds exist but SQLite is not usable: run on multi-file. */
	| { readonly kind: "multi-file" };

/**
 * Pure decision over the on-disk situation. `dbOpenable` is the caller's
 * probe result for the database (false when it is missing or corrupt);
 * `legacyCredsParsable` is false when creds.json exists but cannot be read,
 * which must never trigger a silent re-pair.
 */
export function decideWhatsAppAuthStore(options: {
	readonly legacyDirExists: boolean;
	readonly legacyCredsFilePresent: boolean;
	readonly legacyCredsParsable: boolean;
	readonly dbPresent: boolean;
	readonly dbOpenable: boolean;
}): WhatsAppAuthStoreDecision {
	if (options.legacyCredsFilePresent && !options.dbPresent) {
		return options.legacyCredsParsable ? { kind: "migrate" } : { kind: "multi-file" };
	}
	if (options.dbPresent) {
		return options.dbOpenable ? { kind: "sqlite" } : { kind: "multi-file" };
	}
	if (options.legacyCredsFilePresent) {
		// creds.json present, database openable but empty or unusable:
		// the legacy store stays authoritative; never re-pair over it.
		return options.legacyCredsParsable ? { kind: "multi-file" } : { kind: "multi-file" };
	}
	if (options.legacyDirExists) {
		// Legacy folder without creds.json: nothing to preserve, start clean.
		return { kind: "sqlite-fresh" };
	}
	return { kind: "sqlite-fresh" };
}

function legacyCredsJsonPath(legacyDir: string): string {
	return path.join(legacyDir, "creds.json");
}

type LegacyCredsProbe = {
	readonly dirExists: boolean;
	readonly credsFilePresent: boolean;
	readonly credsParsable: boolean;
};

function probeLegacyCreds(legacyDir: string): LegacyCredsProbe {
	let dirExists = false;
	let credsFilePresent = false;
	try {
		dirExists = fs.statSync(legacyDir).isDirectory();
	} catch {
		return { dirExists: false, credsFilePresent: false, credsParsable: false };
	}
	if (!dirExists) return { dirExists: false, credsFilePresent: false, credsParsable: false };
	try {
		credsFilePresent = fs.statSync(legacyCredsJsonPath(legacyDir)).isFile();
	} catch {
		return { dirExists: true, credsFilePresent: false, credsParsable: false };
	}
	if (!credsFilePresent) return { dirExists: true, credsFilePresent: false, credsParsable: false };
	try {
		const parsed: unknown = JSON.parse(fs.readFileSync(legacyCredsJsonPath(legacyDir), "utf8"));
		return {
			dirExists: true,
			credsFilePresent: true,
			credsParsable: typeof parsed === "object" && parsed !== null && !Array.isArray(parsed),
		};
	} catch {
		return { dirExists: true, credsFilePresent: true, credsParsable: false };
	}
}

function removeSqliteFiles(layout: WhatsAppAuthLayout): void {
	for (const file of [layout.dbPath, layout.walPath, layout.shmPath]) {
		try {
			fs.rmSync(file, { force: true });
		} catch {
			// best-effort cleanup; the caller decides the fallback
		}
	}
}

/**
 * Restrictive permissions for the credential database. better-sqlite3 creates
 * files under the process umask; creds at rest get owner-only like the
 * bridge's idempotency journal.
 */
function hardenSqliteFilePermissions(layout: WhatsAppAuthLayout): void {
	for (const file of [layout.dbPath, layout.walPath, layout.shmPath]) {
		try {
			fs.chmodSync(file, 0o600);
		} catch {
			// WAL/SHM may not exist yet; best-effort
		}
	}
}

function archiveLegacyDir(legacyDir: string, now: Date): string {
	const stamp = now.toISOString().replace(/[:.]/gu, "-");
	const archiveDir = `${legacyDir}.migrated-${stamp}`;
	fs.renameSync(legacyDir, archiveDir);
	return archiveDir;
}

/** Outcome of a migration attempt. */
export type WhatsAppAuthMigrationOutcome =
	| {
			readonly kind: "migrated";
			readonly archiveDir: string;
			readonly result: WhatsAppMigrateAuthStateResult;
	  }
	| {
			readonly kind: "not-verified";
			readonly result: WhatsAppMigrateAuthStateResult;
	  };

/**
 * Copy the legacy multi-file store into the SQLite store and archive the
 * legacy folder when the migration verifies. On unverified or failed
 * migration the partial SQLite files are removed and the legacy store stays
 * authoritative, so the next boot retries cleanly.
 *
 * Exported for tests; `openWhatsAppAuthState` is the production entry point.
 */
export async function migrateLegacyAuthStateToSqlite(options: {
	readonly layout: WhatsAppAuthLayout;
	readonly api: WhatsAppAuthStoreApi;
	readonly logger?: WhatsAppAuthStoreLogger;
	readonly now?: () => Date;
}): Promise<WhatsAppAuthMigrationOutcome> {
	const { layout, api, logger } = options;
	const now = options.now ?? (() => new Date());

	const legacy = await api.useMultiFileAuthState(layout.legacyDir);
	const sqlite = await api.useSqliteAuthState({ dbPath: layout.dbPath });
	try {
		const result = await api.migrateAuthState({ from: legacy.state, to: sqlite.state, logger });
		if (!result.verified) {
			logger?.warn(
				{ warnings: result.warnings },
				"WhatsApp auth migration did not verify; keeping the multi-file auth store",
			);
			// Drop the partial destination so the legacy store stays
			// authoritative and the next boot retries from a clean slate.
			sqlite.close();
			removeSqliteFiles(layout);
			return { kind: "not-verified", result };
		}
		// Persist creds before the store is used; Baileys requires the
		// destination's saveCreds() before reopening.
		await sqlite.saveCreds();
		const archiveDir = archiveLegacyDir(layout.legacyDir, now());
		sqlite.close();
		logger?.info(
			{ archiveDir, counts: result.counts },
			"WhatsApp auth migrated to SQLite; legacy folder archived",
		);
		return { kind: "migrated", archiveDir, result };
	} catch (err) {
		// A partial destination must not shadow the legacy store on the next
		// boot: remove it so migration retries from a clean slate.
		sqlite.close();
		removeSqliteFiles(layout);
		throw err;
	}
}

/**
 * Open the bridge's WhatsApp auth state.
 *
 * - Steady state: the SQLite store at `<dataDir>/auth.sqlite3`.
 * - First boot after this change: a legacy `<dataDir>/auth` folder with a
 *   parsable creds.json is migrated once (see
 *   {@link migrateLegacyAuthStateToSqlite}) and archived.
 * - Fallback: when the SQLite store cannot be opened or the migration cannot
 *   be verified, the multi-file store is used for this run and the failure is
 *   logged loudly; the next boot retries the migration.
 */
export async function openWhatsAppAuthState(options: {
	readonly dataDir: string;
	readonly api: WhatsAppAuthStoreApi;
	readonly logger?: WhatsAppAuthStoreLogger;
	readonly now?: () => Date;
}): Promise<WhatsAppAuthStore> {
	const { dataDir, api, logger } = options;
	const layout = whatsAppAuthLayout(dataDir);
	fs.mkdirSync(dataDir, { recursive: true });

	const legacy = probeLegacyCreds(layout.legacyDir);
	const dbPresent = fs.existsSync(layout.dbPath);
	const decision = decideWhatsAppAuthStore({
		legacyDirExists: legacy.dirExists,
		legacyCredsFilePresent: legacy.credsFilePresent,
		legacyCredsParsable: legacy.credsParsable,
		dbPresent,
		// Openability is not probed here: the SQLite open below catches a
		// corrupt database and falls back to the multi-file store.
		dbOpenable: true,
	});

	if (decision.kind === "migrate") {
		try {
			const outcome = await migrateLegacyAuthStateToSqlite({
				layout,
				api,
				logger,
				...(options.now ? { now: options.now } : {}),
			});
			if (outcome.kind === "migrated") {
				const sqlite = await api.useSqliteAuthState({ dbPath: layout.dbPath });
				hardenSqliteFilePermissions(layout);
				return {
					kind: "sqlite",
					state: sqlite.state,
					saveCreds: sqlite.saveCreds,
					close: sqlite.close,
				};
			}
			// Unverified: drop the partial database so the multi-file store
			// stays authoritative and the next boot retries.
			logger?.warn(
				{ warnings: outcome.result.warnings },
				"WhatsApp auth migration unverified; running on the multi-file auth store for this boot",
			);
		} catch (err) {
			logger?.warn(
				{ err: err instanceof Error ? err.message : String(err) },
				"WhatsApp auth migration failed; running on the multi-file auth store for this boot",
			);
		}
	}

	if (decision.kind === "sqlite" || decision.kind === "sqlite-fresh") {
		try {
			const sqlite = await api.useSqliteAuthState({ dbPath: layout.dbPath });
			hardenSqliteFilePermissions(layout);
			return {
				kind: "sqlite",
				state: sqlite.state,
				saveCreds: sqlite.saveCreds,
				close: sqlite.close,
			};
		} catch (err) {
			if (decision.kind === "sqlite-fresh") throw err;
			logger?.warn(
				{ err: err instanceof Error ? err.message : String(err) },
				"WhatsApp SQLite auth store unavailable; falling back to the multi-file auth store",
			);
		}
	}

	const multiFile = await api.useMultiFileAuthState(layout.legacyDir);
	return {
		kind: "multi-file",
		state: multiFile.state,
		saveCreds: multiFile.saveCreds,
		close: () => undefined,
	};
}
