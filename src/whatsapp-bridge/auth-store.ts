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
 *    skip-existing, source never mutated), writing first to a temporary
 *    `auth.sqlite3.migrating` database that is verified, persisted, closed,
 *    and then atomically renamed into place — a crash at any point leaves
 *    either no database (retry next boot) or a complete one (login kept);
 * 3. archives the multi-file folder to `<dataDir>/auth.migrated-<UTC stamp>`
 *    after the rename instead of deleting it — the live WhatsApp login is
 *    never destroyed by automation, and growth stays bounded because
 *    migration runs once per folder. After the rename the database is the
 *    truth: a failed archive is a warning (the boot continues on SQLite and
 *    the next boot retries the archive whenever database and legacy folder
 *    coexist, which also covers a kill between rename and archive);
 * 4. falls back to the multi-file store for the current run when the SQLite
 *    store cannot be opened or the migration cannot be verified, but only
 *    while a legacy `creds.json` exists to fall back to and no rename has
 *    happened yet; with the legacy folder already archived — or the database
 *    renamed into place — it fails closed
 *    ({@link WhatsAppAuthStoreUnusableError}) instead of silently re-pairing.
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
	/**
	 * Temporary database used while migrating (`<dataDir>/auth.sqlite3.migrating`).
	 * The final `dbPath` only appears via an atomic rename once the migrated
	 * copy is verified, persisted, and closed, so a crash mid-migration can
	 * never leave a partial database that shadows the intact legacy folder.
	 */
	readonly migratingPath: string;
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
		migratingPath: path.join(dataDir, "auth.sqlite3.migrating"),
	};
}

/** The WAL/SHM sidecar files SQLite creates next to a database at `dbPath`. */
function sqliteSidecarPaths(dbPath: string): readonly [string, string] {
	return [`${dbPath}-wal`, `${dbPath}-shm`];
}

/** Which store to open for the current on-disk situation. */
export type WhatsAppAuthStoreDecision =
	/** Legacy folder with creds.json and no database yet: migrate once. */
	| { readonly kind: "migrate" }
	/** Database present (migrated or paired fresh): use SQLite. */
	| { readonly kind: "sqlite" }
	/** No usable database and no legacy creds: start a fresh SQLite store. */
	| { readonly kind: "sqlite-fresh" }
	/**
	 * Legacy creds exist but SQLite is not usable: run on multi-file. The
	 * legacy store stays authoritative, so this never re-pairs.
	 */
	| { readonly kind: "multi-file" }
	/**
	 * The database exists but cannot be opened and there are no legacy creds
	 * to fall back to (the legacy folder was already archived after a
	 * successful migration). Fail closed: a silent fresh multi-file store
	 * would re-pair over a lost login. The caller must surface the newest
	 * `auth.migrated-*` archive instead of opening anything.
	 */
	| { readonly kind: "fail-closed" };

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
		if (options.dbOpenable) return { kind: "sqlite" };
		// Database present but unusable: only a legacy creds.json may fall
		// back to multi-file; with no legacy creds there is nothing to
		// preserve and nothing to fall back to, so fail closed.
		return options.legacyCredsFilePresent ? { kind: "multi-file" } : { kind: "fail-closed" };
	}
	if (options.legacyCredsFilePresent) {
		// creds.json present, database openable but empty or unusable:
		// the legacy store stays authoritative; never re-pair over it.
		return { kind: "multi-file" };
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

/** Remove a SQLite database and its WAL/SHM sidecars (best effort). */
function removeSqliteFilesAt(dbPath: string): void {
	for (const file of [dbPath, ...sqliteSidecarPaths(dbPath)]) {
		try {
			fs.rmSync(file, { force: true });
		} catch {
			// best-effort cleanup; the caller decides the fallback
		}
	}
}

/**
 * Remove the temporary migration database and its sidecars. Called at startup
 * (a crashed migration can leave them behind) and on every migration failure
 * path so the legacy store stays authoritative and the next boot retries from
 * a clean slate.
 */
function removeMigratingFiles(layout: WhatsAppAuthLayout): void {
	removeSqliteFilesAt(layout.migratingPath);
}

/**
 * Restrictive permissions for the credential database. better-sqlite3 creates
 * files under the process umask; creds at rest get owner-only like the
 * bridge's idempotency journal.
 */
function hardenSqliteFilePermissions(layout: WhatsAppAuthLayout): void {
	for (const file of [layout.dbPath, layout.walPath, layout.shmPath]) {
		hardenFilePermissions(file);
	}
}

function hardenFilePermissions(file: string): void {
	try {
		fs.chmodSync(file, 0o600);
	} catch {
		// WAL/SHM may not exist yet; best-effort
	}
}

function archiveLegacyDir(legacyDir: string, now: Date): string {
	const stamp = now.toISOString().replace(/[:.]/gu, "-");
	const archiveDir = `${legacyDir}.migrated-${stamp}`;
	fs.renameSync(legacyDir, archiveDir);
	return archiveDir;
}

/**
 * Thrown when the SQLite auth store cannot be used and there is no legacy
 * `creds.json` to fall back to. The bridge fails closed instead of silently
 * re-pairing: the previous login lives in the newest `auth.migrated-*`
 * archive (named in the message when one exists) or is gone, and either way
 * an operator has to decide — a fresh pairing over a lost login would destroy
 * the account link without anyone noticing.
 */
export class WhatsAppAuthStoreUnusableError extends Error {
	readonly archiveDir: string | null;
	constructor(message: string, archiveDir: string | null) {
		super(message);
		this.name = "WhatsAppAuthStoreUnusableError";
		this.archiveDir = archiveDir;
	}
}

/**
 * The newest `auth.migrated-*` archive in `dataDir`, or null. Archive stamps
 * are ISO-8601 with `:`/`.` replaced by `-`, so lexicographic order is
 * chronological order.
 */
function newestMigratedArchive(dataDir: string): string | null {
	let entries: string[];
	try {
		entries = fs.readdirSync(dataDir);
	} catch {
		return null;
	}
	const archives = entries.filter((entry) => entry.startsWith("auth.migrated-")).sort();
	return archives.length > 0 ? path.join(dataDir, archives[archives.length - 1]) : null;
}

/** Outcome of a migration attempt. */
export type WhatsAppAuthMigrationOutcome =
	| {
			readonly kind: "migrated";
			readonly archiveDir: string;
			readonly result: WhatsAppMigrateAuthStateResult;
	  }
	| {
			/**
			 * The verified database was renamed into place but archiving the
			 * legacy folder failed (e.g. the target archive directory already
			 * exists). The database is the truth: the boot continues on
			 * SQLite and the next boot retries the archive whenever database
			 * and legacy folder coexist.
			 */
			readonly kind: "archive-pending";
			readonly result: WhatsAppMigrateAuthStateResult;
	  }
	| {
			readonly kind: "not-verified";
			readonly result: WhatsAppMigrateAuthStateResult;
	  };

/**
 * Copy the legacy multi-file store into a SQLite store and archive the
 * legacy folder when the migration verifies.
 *
 * Crash safety (SIGKILL finding): the copy is written to a temporary
 * database (`auth.sqlite3.migrating`), verified, persisted, and closed
 * before the single atomic rename to `auth.sqlite3`. A kill at any point
 * before the rename leaves the final path absent and the legacy folder
 * intact, so the next boot cleans up the leftover temp files and retries;
 * a kill after the rename leaves a complete database and an intact legacy
 * folder, and the next boot uses the database (login preserved). On
 * unverified or failed migration the temp database is removed, the legacy
 * store stays authoritative, and the next boot retries from a clean slate.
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
	const sqlite = await api.useSqliteAuthState({ dbPath: layout.migratingPath });
	// The temp database holds live login material from the moment it is
	// created: restrict it to the owner immediately instead of waiting for
	// the rename to harden the final path.
	hardenFilePermissions(layout.migratingPath);
	let result: WhatsAppMigrateAuthStateResult;
	try {
		result = await api.migrateAuthState({ from: legacy.state, to: sqlite.state, logger });
		if (!result.verified) {
			logger?.warn(
				{ warnings: result.warnings },
				"WhatsApp auth migration did not verify; keeping the multi-file auth store",
			);
			// Drop the partial destination so the legacy store stays
			// authoritative and the next boot retries from a clean slate.
			sqlite.close();
			removeMigratingFiles(layout);
			return { kind: "not-verified", result };
		}
		// Persist creds before the store is used; Baileys requires the
		// destination's saveCreds() before reopening.
		await sqlite.saveCreds();
		// close() checkpoints the WAL into the database file and removes the
		// WAL/SHM sidecars, so the temp path is a complete standalone database
		// before the rename. The sidecars are removed again best-effort in
		// case the checkpoint left them behind.
		sqlite.close();
		for (const sidecar of sqliteSidecarPaths(layout.migratingPath)) {
			try {
				fs.rmSync(sidecar, { force: true });
			} catch {
				// best-effort; the rename below only moves the database file
			}
		}
		// The only moment the final path appears: an atomic rename of the
		// verified, closed database. A crash before this line leaves no
		// `auth.sqlite3`; a crash after it leaves a complete one.
		fs.renameSync(layout.migratingPath, layout.dbPath);
		hardenSqliteFilePermissions(layout);
	} catch (err) {
		// A partial destination must not shadow the legacy store on the next
		// boot: remove the temp database so migration retries from a clean
		// slate. The final path was never touched.
		try {
			sqlite.close();
		} catch {
			// best-effort; the file removal below is what matters
		}
		removeMigratingFiles(layout);
		throw err;
	}
	// After the rename the database is the truth: a failed archive is a
	// warning, not a boot failure. The legacy folder stays in place and the
	// next boot retries the archive whenever database and legacy folder
	// coexist, which also covers a kill between the rename and the archive.
	try {
		const archiveDir = archiveLegacyDir(layout.legacyDir, now());
		logger?.info(
			{ archiveDir, counts: result.counts },
			"WhatsApp auth migrated to SQLite; legacy folder archived",
		);
		return { kind: "migrated", archiveDir, result };
	} catch (err) {
		logger?.warn(
			{
				err: err instanceof Error ? err.message : String(err),
				counts: result.counts,
			},
			"WhatsApp auth migrated to SQLite but archiving the legacy folder failed; continuing on SQLite, retrying the archive on the next boot",
		);
		return { kind: "archive-pending", result };
	}
}

/**
 * Restore hint for a lost login: name the newest `auth.migrated-*` archive
 * when one exists, so an operator knows where the previous login lives.
 */
function describeNewestArchive(dataDir: string): string {
	const archiveDir = newestMigratedArchive(dataDir);
	return archiveDir
		? `Restore the previous login from ${archiveDir} (multi-file store) or re-pair explicitly.`
		: "No auth.migrated-* archive was found; re-pair explicitly.";
}

/**
 * Fail closed when the SQLite store is unusable and no legacy creds.json
 * exists to fall back to: never open a fresh multi-file store (that would
 * silently re-pair over a lost login). The error names the newest
 * `auth.migrated-*` archive when one exists, so an operator can restore the
 * login from it.
 */
function failClosedWhatsAppAuthStore(layout: WhatsAppAuthLayout): WhatsAppAuthStoreUnusableError {
	const archiveDir = newestMigratedArchive(layout.dataDir);
	return new WhatsAppAuthStoreUnusableError(
		`WhatsApp auth database at ${layout.dbPath} is unusable and no legacy auth/creds.json exists to fall back to; refusing to start a fresh store that would silently re-pair. ${describeNewestArchive(layout.dataDir)}`,
		archiveDir,
	);
}

/**
 * Open the bridge's WhatsApp auth state.
 *
 * - Steady state: the SQLite store at `<dataDir>/auth.sqlite3`.
 * - First boot after this change: a legacy `<dataDir>/auth` folder with a
 *   parsable creds.json is migrated once (see
 *   {@link migrateLegacyAuthStateToSqlite}) and archived.
 * - After the rename the database is the truth: a failed archive is a warning
 *   (the boot continues on SQLite; the archive is retried on the next boot),
 *   and a failed reopen of the renamed database is a hard error — never a
 *   fall back to multi-file, which would create an empty `auth/` and silently
 *   re-pair.
 * - Fallback: when the SQLite store cannot be opened or the migration cannot
 *   be verified *before* any rename, the multi-file store is used for this run
 *   and the failure is logged loudly; the next boot retries the migration.
 * - Fail closed: when the database exists but is unusable and no legacy
 *   creds.json exists (the legacy folder was already archived), a
 *   {@link WhatsAppAuthStoreUnusableError} naming the newest
 *   `auth.migrated-*` archive is thrown instead of silently re-pairing.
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
	// A migration killed mid-flight can leave the temporary database behind;
	// remove it so the retry starts from a clean slate.
	removeMigratingFiles(layout);

	const legacy = probeLegacyCreds(layout.legacyDir);
	const dbPresent = fs.existsSync(layout.dbPath);
	const decision = decideWhatsAppAuthStore({
		legacyDirExists: legacy.dirExists,
		legacyCredsFilePresent: legacy.credsFilePresent,
		legacyCredsParsable: legacy.credsParsable,
		dbPresent,
		// Openability is not probed here: the SQLite open below catches a
		// corrupt database and re-derives the decision (fail-closed when no
		// legacy creds exist to fall back to).
		dbOpenable: true,
	});

	if (decision.kind === "migrate") {
		let renamed = false;
		try {
			const outcome = await migrateLegacyAuthStateToSqlite({
				layout,
				api,
				logger,
				...(options.now ? { now: options.now } : {}),
			});
			// The rename is the point of no return: from here the database is
			// the truth, so a failed reopen is a hard error (a multi-file
			// fall back would open an empty store and silently re-pair).
			renamed = outcome.kind !== "not-verified";
			if (renamed) {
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
					throw new WhatsAppAuthStoreUnusableError(
						`WhatsApp auth database was migrated to ${layout.dbPath} but cannot be opened (${
							err instanceof Error ? err.message : String(err)
						}); the legacy folder was already migrated, so refusing to start a fresh store that would silently re-pair. ${describeNewestArchive(layout.dataDir)}`,
						newestMigratedArchive(layout.dataDir),
					);
				}
			}
			// Unverified: drop the partial database so the multi-file store
			// stays authoritative and the next boot retries.
			logger?.warn(
				{ warnings: outcome.result.warnings },
				"WhatsApp auth migration unverified; running on the multi-file auth store for this boot",
			);
		} catch (err) {
			if (err instanceof WhatsAppAuthStoreUnusableError) throw err;
			if (renamed) throw err;
			logger?.warn(
				{ err: err instanceof Error ? err.message : String(err) },
				"WhatsApp auth migration failed; running on the multi-file auth store for this boot",
			);
		}
	}

	// Database and legacy folder coexist: the rename completed but the
	// archive did not (a failed archive, or a kill between the rename and
	// the archive). The database is the truth — retry the archive best-effort
	// and continue on SQLite either way.
	if (dbPresent && legacy.dirExists) {
		try {
			const archiveDir = archiveLegacyDir(
				layout.legacyDir,
				options.now ? options.now() : new Date(),
			);
			logger?.info(
				{ archiveDir },
				"WhatsApp auth legacy folder from an interrupted migration archived; continuing on SQLite",
			);
		} catch (err) {
			logger?.warn(
				{ err: err instanceof Error ? err.message : String(err) },
				"WhatsApp auth database is present next to an un-archived legacy folder; continuing on SQLite, archive will be retried on the next boot",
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
			// The database exists but cannot be opened. Re-derive the decision
			// with the openability probe result: only a legacy creds.json may
			// fall back to multi-file; with no legacy creds there is nothing
			// to preserve, so fail closed instead of silently re-pairing.
			const afterFailure = decideWhatsAppAuthStore({
				legacyDirExists: legacy.dirExists,
				legacyCredsFilePresent: legacy.credsFilePresent,
				legacyCredsParsable: legacy.credsParsable,
				dbPresent: true,
				dbOpenable: false,
			});
			if (afterFailure.kind === "fail-closed") {
				throw failClosedWhatsAppAuthStore(layout);
			}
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
