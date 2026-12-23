/**
 * Credential vault storage.
 *
 * Uses AES-256-GCM encryption with scrypt key derivation.
 * Storage is file-based (Docker-compatible, no OS keychain dependency).
 *
 * Security:
 * - Credentials are encrypted at rest
 * - File permissions set to 0600 (owner only)
 * - Secrets never logged
 */

import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import {
	chmodSync,
	closeSync,
	constants,
	existsSync,
	fchmodSync,
	fsyncSync,
	mkdirSync,
	openSync,
	readFileSync,
	renameSync,
	statSync,
	unlinkSync,
	writeSync,
} from "node:fs";
import { dirname, join } from "node:path";

import { getChildLogger } from "../logging.js";
import {
	type Credential,
	type CredentialEntry,
	CredentialEntrySchema,
	type ListEntry,
	makeStorageKey,
	type Protocol,
	parseStorageKey,
} from "./protocol.js";

const logger = getChildLogger({ module: "vault-store" });

// ═══════════════════════════════════════════════════════════════════════════════
// Mutex for Atomic Operations
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Simple promise-based mutex for serializing store operations.
 * Prevents race conditions when multiple requests try to modify the vault.
 */
class Mutex {
	private locked = false;
	private queue: Array<() => void> = [];

	async acquire(): Promise<void> {
		if (!this.locked) {
			this.locked = true;
			return;
		}

		return new Promise((resolve) => {
			this.queue.push(resolve);
		});
	}

	release(): void {
		const next = this.queue.shift();
		if (next) {
			next();
		} else {
			this.locked = false;
		}
	}

	async withLock<T>(fn: () => Promise<T> | T): Promise<T> {
		await this.acquire();
		try {
			return await fn();
		} finally {
			this.release();
		}
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Storage Types
// ═══════════════════════════════════════════════════════════════════════════════

interface EncryptedVault {
	version: 1 | 2;
	salt: string;
	entries: Record<string, EncryptedEntry>;
}

interface EncryptedEntry {
	/** Entry encryption format version. Omitted or 1 = legacy (no AAD); 2 = AAD-bound. */
	v?: 1 | 2;
	iv: string;
	data: string;
	tag: string;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Vault Store
// ═══════════════════════════════════════════════════════════════════════════════

export interface VaultStoreOptions {
	filePath?: string;
	encryptionKey?: string;
}

export class VaultStore {
	private filePath: string;
	private rawKey: string;
	private derivedKey: Buffer | null = null;
	private cachedSalt: Buffer | null = null;
	private mutex = new Mutex();

	private parseDecryptedEntry(decrypted: string): CredentialEntry {
		let parsed: unknown;
		try {
			parsed = JSON.parse(decrypted);
		} catch {
			// SECURITY: Decrypted JSON contains credentials; parse errors can quote it.
			throw new Error("Invalid decrypted credential: malformed JSON");
		}
		return CredentialEntrySchema.parse(parsed);
	}

	constructor(options: VaultStoreOptions = {}) {
		const dataDir =
			process.env.TELCLAUDE_DATA_DIR || join(process.env.HOME || "/tmp", ".telclaude");

		this.filePath = options.filePath || join(dataDir, "vault.json");
		this.rawKey = options.encryptionKey || process.env.VAULT_ENCRYPTION_KEY || "";

		if (!this.rawKey) {
			throw new Error(
				"VAULT_ENCRYPTION_KEY environment variable is required. " +
					"Generate a strong key: openssl rand -base64 32",
			);
		}

		const dir = dirname(this.filePath);
		if (!existsSync(dir)) {
			mkdirSync(dir, { recursive: true, mode: 0o700 });
		}

		logger.debug({ filePath: this.filePath }, "vault store initialized");
	}

	// ═══════════════════════════════════════════════════════════════════════════
	// Public API
	// ═══════════════════════════════════════════════════════════════════════════

	/**
	 * Store a credential entry.
	 * Uses mutex to prevent concurrent modification race conditions.
	 */
	async store(
		protocol: Protocol,
		target: string,
		credential: Credential,
		options: {
			label?: string;
			scheme?: "http" | "https";
			allowedPaths?: string[];
			rateLimitPerMinute?: number;
			expiresAt?: string;
		} = {},
	): Promise<void> {
		const entry: CredentialEntry = {
			protocol,
			target,
			credential,
			label: options.label,
			scheme: options.scheme,
			allowedPaths: options.allowedPaths,
			rateLimitPerMinute: options.rateLimitPerMinute,
			createdAt: new Date().toISOString(),
			expiresAt: options.expiresAt,
		};

		// Validate the entry before acquiring lock
		CredentialEntrySchema.parse(entry);

		// Acquire lock for read-modify-write cycle
		await this.mutex.withLock(() => {
			const vault = this.readVault();
			const key = makeStorageKey(protocol, target);
			const encKey = this.getEncryptionKey(vault);
			const aad = this.buildAad(key, vault.salt);

			vault.entries[key] = this.encrypt(JSON.stringify(entry), encKey, aad);
			this.writeVault(vault);
		});

		logger.info({ protocol, target, credentialType: credential.type }, "stored credential");
	}

	/**
	 * Atomically rotate an OAuth2 refresh token under lock using compare-and-swap
	 * on clientId, clientSecret, and the previous refreshToken.
	 */
	async rotateOAuth2RefreshToken(
		protocol: "http",
		target: string,
		expected: {
			clientId: string;
			clientSecret?: string;
			refreshToken: string;
		},
		newRefreshToken: string,
	): Promise<boolean> {
		return this.mutex.withLock(() => {
			const vault = this.readVault();
			const key = makeStorageKey(protocol, target);
			const encrypted = vault.entries[key];
			if (!encrypted) {
				logger.warn(
					{ target },
					"skipping refresh token rotation - credential deleted during refresh",
				);
				return false;
			}

			const encKey = this.getEncryptionKey(vault);
			const aad = this.buildAad(key, vault.salt);
			const decrypted = this.decrypt(encrypted, encKey, aad);
			const currentEntry = this.parseDecryptedEntry(decrypted);

			if (
				currentEntry.protocol !== protocol ||
				currentEntry.target !== target ||
				currentEntry.credential.type !== "oauth2" ||
				currentEntry.credential.clientId !== expected.clientId ||
				currentEntry.credential.clientSecret !== expected.clientSecret ||
				currentEntry.credential.refreshToken !== expected.refreshToken
			) {
				logger.warn(
					{ target },
					"skipping refresh token rotation - entry changed or already rotated during refresh",
				);
				return false;
			}

			const updatedEntry: CredentialEntry = {
				...currentEntry,
				credential: {
					...currentEntry.credential,
					refreshToken: newRefreshToken,
				},
			};
			CredentialEntrySchema.parse(updatedEntry);

			vault.entries[key] = this.encrypt(JSON.stringify(updatedEntry), encKey, aad);
			this.writeVault(vault);
			logger.info({ target }, "persisted rotated refresh token");
			return true;
		});
	}

	/**
	 * Get a credential entry.
	 */
	async get(protocol: Protocol, target: string): Promise<CredentialEntry | null> {
		const vault = this.readVault();
		const key = makeStorageKey(protocol, target);
		const encrypted = vault.entries[key];

		if (!encrypted) {
			return null;
		}

		try {
			const encKey = this.getEncryptionKey(vault);
			const aad = this.buildAad(key, vault.salt);
			const decrypted = this.decrypt(encrypted, encKey, aad);
			const entry = this.parseDecryptedEntry(decrypted);

			// SECURITY: Assert decrypted metadata matches requested storage key
			// (prevents cross-key ciphertext substitution, including on legacy v1 entries).
			if (entry.protocol !== protocol || entry.target !== target) {
				logger.error(
					{ protocol, target },
					"decrypted credential metadata mismatch - possible tampering",
				);
				return null;
			}

			// Check expiration
			if (entry.expiresAt && new Date(entry.expiresAt) < new Date()) {
				logger.info({ protocol, target }, "credential expired");
				return null;
			}

			return entry;
		} catch (err) {
			logger.error({ protocol, target, error: String(err) }, "failed to decrypt credential");
			return null;
		}
	}

	/**
	 * Delete a credential entry.
	 * Uses mutex to prevent concurrent modification race conditions.
	 */
	async delete(protocol: Protocol, target: string): Promise<boolean> {
		// Acquire lock for read-modify-write cycle
		const deleted = await this.mutex.withLock(() => {
			const vault = this.readVault();
			const key = makeStorageKey(protocol, target);

			if (!vault.entries[key]) {
				return false;
			}

			delete vault.entries[key];
			this.writeVault(vault);
			return true;
		});

		if (deleted) {
			logger.info({ protocol, target }, "deleted credential");
		}
		return deleted;
	}

	/**
	 * Check if a credential exists.
	 */
	async has(protocol: Protocol, target: string): Promise<boolean> {
		const vault = this.readVault();
		const key = makeStorageKey(protocol, target);
		return key in vault.entries;
	}

	/**
	 * List all credentials (without exposing secrets).
	 */
	async list(filterProtocol?: Protocol): Promise<ListEntry[]> {
		const vault = this.readVault();
		const encKey = this.getEncryptionKey(vault);
		const entries: ListEntry[] = [];

		for (const [key, encrypted] of Object.entries(vault.entries)) {
			const parsed = parseStorageKey(key);
			if (!parsed) continue;

			// Apply protocol filter
			if (filterProtocol && parsed.protocol !== filterProtocol) {
				continue;
			}

			try {
				const aad = this.buildAad(key, vault.salt);
				const decrypted = this.decrypt(encrypted, encKey, aad);
				const entry = this.parseDecryptedEntry(decrypted);

				if (entry.protocol !== parsed.protocol || entry.target !== parsed.target) {
					logger.warn({ key }, "skipping entry with mismatched protocol/target metadata");
					continue;
				}

				entries.push({
					protocol: entry.protocol,
					target: entry.target,
					label: entry.label,
					credentialType: entry.credential.type,
					createdAt: entry.createdAt,
					expiresAt: entry.expiresAt,
				});
			} catch (err) {
				logger.warn({ key, error: String(err) }, "failed to decrypt entry for listing");
			}
		}

		return entries;
	}

	// ═══════════════════════════════════════════════════════════════════════════
	// Encryption
	// ═══════════════════════════════════════════════════════════════════════════

	private getEncryptionKey(vault: EncryptedVault): Buffer {
		const salt = Buffer.from(vault.salt, "base64");

		if (this.derivedKey && this.cachedSalt && salt.equals(this.cachedSalt)) {
			return this.derivedKey;
		}

		this.derivedKey = scryptSync(this.rawKey, salt, 32);
		this.cachedSalt = salt;
		return this.derivedKey;
	}

	private buildAad(key: string, salt: string): Buffer {
		return Buffer.from(`telclaude-vault:v2:${key}:${salt}`, "utf8");
	}

	private encrypt(plaintext: string, key: Buffer, aad: Buffer): EncryptedEntry {
		const iv = randomBytes(12);
		const cipher = createCipheriv("aes-256-gcm", key, iv);
		cipher.setAAD(aad);
		const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
		const tag = cipher.getAuthTag();

		return {
			v: 2,
			iv: iv.toString("base64"),
			data: encrypted.toString("base64"),
			tag: tag.toString("base64"),
		};
	}

	private decrypt(entry: EncryptedEntry, key: Buffer, aad: Buffer): string {
		const iv = Buffer.from(entry.iv, "base64");
		const data = Buffer.from(entry.data, "base64");
		const tag = Buffer.from(entry.tag, "base64");

		const decipher = createDecipheriv("aes-256-gcm", key, iv);
		if (entry.v === 2) {
			decipher.setAAD(aad);
		} else if (entry.v !== undefined && entry.v !== 1) {
			throw new Error(`Unsupported encrypted entry version: ${String(entry.v)}`);
		}
		decipher.setAuthTag(tag);

		const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
		return decrypted.toString("utf8");
	}

	// ═══════════════════════════════════════════════════════════════════════════
	// File I/O
	// ═══════════════════════════════════════════════════════════════════════════

	/**
	 * Ensure a file has the correct permissions (0600).
	 * Returns true if permissions are correct or were corrected.
	 */
	private ensureFilePermissions(filePath: string, logOnCorrection = false): boolean {
		try {
			const stats = statSync(filePath);
			const mode = stats.mode & 0o777;
			if (mode !== 0o600) {
				chmodSync(filePath, 0o600);
				if (logOnCorrection) {
					logger.info({ filePath }, "corrected vault file permissions to 0600");
				}
			}
			return true;
		} catch {
			return false;
		}
	}

	private readVault(): EncryptedVault {
		if (!existsSync(this.filePath)) {
			const salt = randomBytes(16);
			return { version: 1, salt: salt.toString("base64"), entries: {} };
		}

		try {
			const content = readFileSync(this.filePath, "utf8");
			const vault = JSON.parse(content) as EncryptedVault;

			// Validate vault structure strictly
			if (
				(vault.version !== 1 && vault.version !== 2) ||
				typeof vault.salt !== "string" ||
				vault.salt.length === 0 ||
				vault.entries === null ||
				typeof vault.entries !== "object" ||
				Array.isArray(vault.entries)
			) {
				throw new Error("Invalid vault structure");
			}

			return vault;
		} catch (err) {
			// SECURITY: Fail CLOSED on vault read/JSON parse error.
			// Never silently return an empty vault and risk overwriting vault.json
			// or regenerating the Ed25519 master signing keypair.
			logger.error(
				{ filePath: this.filePath, error: String(err) },
				"vault file corrupted or unreadable - failing closed",
			);
			throw new Error(`Vault file corrupted: ${String(err)}. Manual recovery required.`);
		}
	}

	private writeVault(vault: EncryptedVault): void {
		const content = Buffer.from(JSON.stringify(vault, null, 2), "utf8");

		// SECURITY: Atomic durable write pattern:
		// unique temp file -> O_EXCL 0600 -> write -> fchmod -> fsync(fd) -> close -> rename -> fsync(dir).
		const tempPath = `${this.filePath}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`;
		let fd: number | null = null;
		let renamed = false;

		try {
			fd = openSync(tempPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
			let offset = 0;
			while (offset < content.length) {
				offset += writeSync(fd, content, offset, content.length - offset);
			}
			fchmodSync(fd, 0o600);
			fsyncSync(fd);
			closeSync(fd);
			fd = null;

			renameSync(tempPath, this.filePath);
			renamed = true;

			// Sync parent directory to make the rename durable across power loss
			const dirFd = openSync(dirname(this.filePath), constants.O_RDONLY);
			try {
				fsyncSync(dirFd);
			} finally {
				closeSync(dirFd);
			}
		} catch (err) {
			if (fd !== null) {
				try {
					closeSync(fd);
				} catch {
					// Ignore close error on unwind
				}
			}
			if (!renamed) {
				try {
					unlinkSync(tempPath);
				} catch {
					// Ignore cleanup error on unwind
				}
			}
			throw err;
		}

		// Verify final file permissions
		if (!this.ensureFilePermissions(this.filePath, true)) {
			logger.warn({ filePath: this.filePath }, "failed to verify vault file permissions");
		}
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Singleton
// ═══════════════════════════════════════════════════════════════════════════════

let cachedStore: VaultStore | null = null;

/**
 * Get the vault store singleton.
 */
export function getVaultStore(options?: VaultStoreOptions): VaultStore {
	if (!cachedStore) {
		cachedStore = new VaultStore(options);
	}
	return cachedStore;
}

/**
 * Reset the vault store (for testing).
 */
export function resetVaultStore(): void {
	cachedStore = null;
}
