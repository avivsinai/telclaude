/**
 * Shared AES-256-GCM encrypted file store.
 *
 * Provides a key-value store backed by an encrypted JSON file.
 * Used by both TOTP storage and secrets keychain.
 *
 * Security properties:
 * - AES-256-GCM with 12-byte random IV per entry
 * - scrypt key derivation (32-byte output) with per-file 16-byte random salt
 * - Base64 encoding for storage
 * - 0o700 directory permissions, 0o600 file permissions
 */

import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import {
	closeSync,
	constants,
	existsSync,
	fchmodSync,
	fsyncSync,
	mkdirSync,
	openSync,
	readFileSync,
	renameSync,
	unlinkSync,
	writeSync,
} from "node:fs";
import { dirname } from "node:path";

import { getChildLogger } from "../logging.js";

const logger = getChildLogger({ module: "encrypted-file-store" });

interface EncryptedEntry {
	/** Entry encryption format version. Omitted or 1 = legacy (no AAD); 2 = AAD-bound. */
	v?: 1 | 2;
	/** Base64-encoded IV */
	iv: string;
	/** Base64-encoded encrypted data */
	data: string;
	/** Base64-encoded auth tag */
	tag: string;
}

interface EncryptedFileData {
	/** Base64-encoded salt for key derivation (random, stored with file) */
	salt: string;
	secrets: Record<string, EncryptedEntry>;
}

const FORBIDDEN_SECRET_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function createEmptySecretsMap(): Record<string, EncryptedEntry> {
	return Object.create(null) as Record<string, EncryptedEntry>;
}

function isForbiddenSecretKey(key: string): boolean {
	return key.length === 0 || FORBIDDEN_SECRET_KEYS.has(key);
}

export class EncryptedFileStore {
	private readonly filePath: string;
	private readonly rawKey: string;
	private readonly aadNamespace: string;
	private derivedKey: Buffer | null = null;
	private cachedSalt: Buffer | null = null;

	constructor(filePath: string, encryptionKey: string, aadNamespace = "telclaude-totp") {
		this.filePath = filePath;
		this.rawKey = encryptionKey;
		this.aadNamespace = aadNamespace;

		const dir = dirname(filePath);
		if (!existsSync(dir)) {
			mkdirSync(dir, { recursive: true, mode: 0o700 });
		}
	}

	/**
	 * Get the derived encryption key.
	 * The salt is stored in the secrets file (generated on first use).
	 * This ensures backups can be restored anywhere with just the encryption key.
	 */
	private getEncryptionKey(fileData: EncryptedFileData): Buffer {
		const salt = Buffer.from(fileData.salt, "base64");

		if (this.derivedKey && this.cachedSalt && salt.equals(this.cachedSalt)) {
			return this.derivedKey;
		}

		this.derivedKey = scryptSync(this.rawKey, salt, 32);
		this.cachedSalt = salt;
		return this.derivedKey;
	}

	private readFile(): EncryptedFileData {
		if (!existsSync(this.filePath)) {
			const salt = randomBytes(16);
			return { salt: salt.toString("base64"), secrets: createEmptySecretsMap() };
		}

		try {
			const content = readFileSync(this.filePath, "utf8");
			const fileData = JSON.parse(content) as EncryptedFileData;

			// Validate structure before trusting it.
			if (
				!fileData.salt ||
				typeof fileData.salt !== "string" ||
				fileData.secrets === null ||
				typeof fileData.secrets !== "object" ||
				Array.isArray(fileData.secrets)
			) {
				throw new Error("Invalid encrypted file structure");
			}

			// Re-home parsed entries onto a null-prototype dictionary to block prototype pollution.
			const safeSecrets = createEmptySecretsMap();
			for (const [k, v] of Object.entries(fileData.secrets)) {
				if (isForbiddenSecretKey(k)) {
					continue;
				}
				Object.defineProperty(safeSecrets, k, {
					value: v,
					enumerable: true,
					writable: true,
					configurable: true,
				});
			}

			return { salt: fileData.salt, secrets: safeSecrets };
		} catch (err) {
			// SECURITY: Don't silently reset on corruption - a fresh empty store
			// would destroy every existing secret on the next write. Quarantine the
			// existing file for manual recovery, and only then start fresh. If the
			// rename fails, fail closed rather than risk overwriting credentials.
			const backupPath = `${this.filePath}.corrupted.${Date.now()}`;
			try {
				renameSync(this.filePath, backupPath);
				logger.error(
					{ filePath: this.filePath, backupPath, error: String(err) },
					"encrypted file corrupted, moved to backup - starting fresh",
				);
			} catch {
				logger.error(
					{ filePath: this.filePath, error: String(err) },
					"encrypted file corrupted and backup failed",
				);
				throw new Error(`Encrypted file corrupted: ${String(err)}. Manual recovery required.`);
			}

			const salt = randomBytes(16);
			return { salt: salt.toString("base64"), secrets: createEmptySecretsMap() };
		}
	}

	private writeFile(fileData: EncryptedFileData): void {
		const content = Buffer.from(JSON.stringify(fileData, null, 2), "utf8");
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
	}

	private buildAad(key: string, salt: string): Buffer {
		return Buffer.from(`${this.aadNamespace}:v2:${key}:${salt}`, "utf8");
	}

	private encrypt(plaintext: string, key: Buffer, aad: Buffer): EncryptedEntry {
		const iv = randomBytes(12); // 96-bit IV for GCM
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

	/** Store a value under the given key. */
	store(key: string, value: string): void {
		if (isForbiddenSecretKey(key)) {
			throw new Error("Invalid secret key");
		}
		const fileData = this.readFile();
		const encKey = this.getEncryptionKey(fileData);
		const aad = this.buildAad(key, fileData.salt);
		Object.defineProperty(fileData.secrets, key, {
			value: this.encrypt(value, encKey, aad),
			enumerable: true,
			writable: true,
			configurable: true,
		});
		this.writeFile(fileData);
	}

	/** Retrieve a value by key (null if not found or decryption fails). */
	get(key: string): string | null {
		if (isForbiddenSecretKey(key)) return null;
		const fileData = this.readFile();
		if (!Object.hasOwn(fileData.secrets, key)) return null;
		const entry = fileData.secrets[key];
		if (!entry) return null;

		try {
			const encKey = this.getEncryptionKey(fileData);
			const aad = this.buildAad(key, fileData.salt);
			return this.decrypt(entry, encKey, aad);
		} catch {
			return null;
		}
	}

	/** Delete a value by key. Returns true if it existed. */
	delete(key: string): boolean {
		if (isForbiddenSecretKey(key)) return false;
		const fileData = this.readFile();
		if (!Object.hasOwn(fileData.secrets, key)) return false;

		delete fileData.secrets[key];
		this.writeFile(fileData);
		return true;
	}

	/** Check if a key exists. */
	has(key: string): boolean {
		if (isForbiddenSecretKey(key)) return false;
		const fileData = this.readFile();
		return Object.hasOwn(fileData.secrets, key);
	}
}
