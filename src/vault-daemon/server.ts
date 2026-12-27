/**
 * Credential vault Unix socket server.
 *
 * Listens on a Unix socket and handles credential requests.
 * Uses newline-delimited JSON protocol.
 *
 * Security:
 * - Socket permissions default to 0600 (owner only)
 * - Socket mode can be widened explicitly for controlled shared-volume consumers
 * - Never returns raw credentials in list operations
 * - Credentials only returned via get operations
 * - No network access (Unix socket only)
 */

import crypto from "node:crypto";
import fs from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import path from "node:path";

import { getChildLogger } from "../logging.js";
import { isGenericPayloadSigningPrefix } from "../security/approval-domains.js";
import {
	clearTokenCache,
	getAccessToken,
	invalidateToken,
	startCleanupTimer,
	stopCleanupTimer,
} from "./oauth.js";
import {
	getDefaultSocketPath,
	type VaultRequest,
	VaultRequestSchema,
	type VaultResponse,
} from "./protocol.js";
import { getVaultStore, resetVaultStore, type VaultStoreOptions } from "./store.js";

const logger = getChildLogger({ module: "vault-server" });

const SIGNING_KEY_TARGET = "rpc-master";
const TOKEN_VERSION = "v3";

/**
 * Domain-separation prefix for SKILL.md signatures.
 *
 * Distinct from generic payload signing prefixes, `session-v1` (relay session
 * tokens), and `pairing-v1` (identity link codes). Ensures a
 * signature generated for one domain cannot verify in another, even though
 * the signing domains share the vault's master Ed25519 keypair.
 */
const SKILL_SIGNING_PREFIX = "skill-v1";

/**
 * Domains the generic `sign-payload`/`verify-payload` endpoint is allowed to
 * sign or verify.
 *
 * The generic endpoint signs `${prefix}\n${payload}` with the shared master
 * keypair, so a caller-controlled prefix is a domain-separation oracle: without
 * a constraint, calling `sign-payload` with `prefix="skill-v1"` would forge a
 * signature that `verify-skill` accepts (and likewise for any other domain).
 * Restricting the prefix to domains that legitimately use this endpoint
 * keeps every other domain cryptographically isolated. Domains owned by
 * dedicated endpoints or token formats — `skill-v1` (sign-skill/verify-skill),
 * the `v3` session token format (sign-token/verify-token), and `pairing-v1`
 * (identity link codes) — are intentionally excluded and must never be
 * reachable here.
 */
// ═══════════════════════════════════════════════════════════════════════════════
// Ed25519 Token Signing
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Get or auto-generate the Ed25519 signing keypair.
 * Stored as `signing:rpc-master` in the vault.
 */
async function getOrCreateSigningKeys(): Promise<{ privateKey: string; publicKey: string }> {
	const store = getVaultStore();
	const existing = await store.get("signing", SIGNING_KEY_TARGET);

	if (existing && existing.credential.type === "ed25519") {
		return {
			privateKey: existing.credential.privateKey,
			publicKey: existing.credential.publicKey,
		};
	}

	// SECURITY: get() also returns null for an entry it cannot decrypt. Generating
	// here would overwrite the original key for good.
	if (await store.has("signing", SIGNING_KEY_TARGET)) {
		throw new Error(
			`Vault entry signing:${SIGNING_KEY_TARGET} exists but is not a readable signing key. ` +
				"Restore the original VAULT_ENCRYPTION_KEY or a vault backup. If the key is lost, " +
				`remove the entry with: telclaude maintenance vault remove signing ${SIGNING_KEY_TARGET}`,
		);
	}

	// Auto-generate Ed25519 keypair
	logger.info("auto-generating Ed25519 signing keypair");
	const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519", {
		privateKeyEncoding: { type: "pkcs8", format: "der" },
		publicKeyEncoding: { type: "spki", format: "der" },
	});

	const privateKeyB64 = privateKey.toString("base64");
	const publicKeyB64 = publicKey.toString("base64");

	await store.store("signing", SIGNING_KEY_TARGET, {
		type: "ed25519",
		privateKey: privateKeyB64,
		publicKey: publicKeyB64,
	});

	return { privateKey: privateKeyB64, publicKey: publicKeyB64 };
}

/**
 * Sign a session token payload.
 * Token format: v3:{scope}:{sessionId}:{createdAt}:{expiresAt}:{signature}
 */
function signTokenPayload(privateKeyBase64: string, payload: string): string {
	const privateKey = Buffer.from(privateKeyBase64, "base64");
	const signature = crypto.sign(null, Buffer.from(payload), {
		key: privateKey,
		format: "der",
		type: "pkcs8",
	});
	return signature.toString("base64url");
}

/**
 * Verify a session token signature.
 */
function verifyTokenSignature(
	publicKeyBase64: string,
	payload: string,
	signatureBase64url: string,
): boolean {
	try {
		const publicKey = Buffer.from(publicKeyBase64, "base64");
		const signature = Buffer.from(signatureBase64url, "base64url");
		return crypto.verify(
			null,
			Buffer.from(payload),
			{ key: publicKey, format: "der", type: "spki" },
			signature,
		);
	} catch {
		return false;
	}
}

/**
 * Parse a v3 session token into its components.
 */
function parseSessionToken(token: string):
	| {
			ok: true;
			version: string;
			scope: string;
			sessionId: string;
			createdAt: number;
			expiresAt: number;
			signature: string;
			payload: string;
	  }
	| { ok: false; error: string } {
	const parts = token.split(":");
	if (parts.length !== 6) {
		return { ok: false, error: "Invalid token format: expected 6 colon-separated parts" };
	}

	const version = parts[0] ?? "";
	const scope = parts[1] ?? "";
	const sessionId = parts[2] ?? "";
	const createdAtStr = parts[3] ?? "";
	const expiresAtStr = parts[4] ?? "";
	const signature = parts[5] ?? "";

	if (version !== TOKEN_VERSION) {
		return { ok: false, error: `Invalid token version: ${version}` };
	}

	if (!scope || !sessionId || !signature) {
		return { ok: false, error: "Invalid token: missing required fields" };
	}

	const createdAt = Number(createdAtStr);
	const expiresAt = Number(expiresAtStr);

	if (!Number.isFinite(createdAt) || !Number.isFinite(expiresAt)) {
		return { ok: false, error: "Invalid token: non-numeric timestamps" };
	}

	// The signed payload is everything except the signature
	const payload = `${version}:${scope}:${sessionId}:${createdAtStr}:${expiresAtStr}`;

	return {
		ok: true,
		version,
		scope,
		sessionId,
		createdAt,
		expiresAt,
		signature,
		payload,
	};
}

// ═══════════════════════════════════════════════════════════════════════════════
// Server Types
// ═══════════════════════════════════════════════════════════════════════════════

export interface VaultSocketAcl {
	/** Allowed request types. When set, any other request type is denied. */
	allowedOps?: readonly VaultRequest["type"][];
	/** Allowed target names for target-scoped requests. When set, any other target is denied. */
	allowedTargets?: readonly string[];
}

export interface ScopedSocketConfig {
	socketPath: string;
	socketMode?: number | string;
	acl: VaultSocketAcl;
}

/**
 * Strict least-privilege ACL for the dedicated google-services vault socket.
 * Allows ONLY Google OAuth2 token fetches and Ed25519 public key reads.
 */
export const GOOGLE_SERVICES_VAULT_ACL: VaultSocketAcl = {
	allowedOps: ["get-token", "get-public-key"],
	allowedTargets: ["googleapis.com"],
};

export interface ServerOptions {
	socketPath?: string;
	socketMode?: number | string;
	storeOptions?: VaultStoreOptions;
	/** Optional ACL applied to the primary socket. */
	acl?: VaultSocketAcl;
	/**
	 * Optional additional scoped sockets. When omitted, automatically adds a
	 * dedicated google-services socket if TELCLAUDE_VAULT_GOOGLE_SOCKET is set.
	 */
	scopedSockets?: ScopedSocketConfig[];
}

export interface ServerHandle {
	isRunning: () => boolean;
	stop: () => Promise<void>;
	socketPath: string;
	scopedSocketPaths: string[];
}

type VaultServerState = {
	stopping: boolean;
	sockets: Set<Socket>;
};

type BoundListener = {
	server: Server;
	socketPath: string;
};

// ═══════════════════════════════════════════════════════════════════════════════
// Server
// ═══════════════════════════════════════════════════════════════════════════════

function resolveDefaultScopedSockets(): ScopedSocketConfig[] {
	const googleSocket = process.env.TELCLAUDE_VAULT_GOOGLE_SOCKET?.trim();
	if (!googleSocket) return [];
	return [
		{
			socketPath: googleSocket,
			socketMode: 0o600,
			acl: GOOGLE_SERVICES_VAULT_ACL,
		},
	];
}

async function listenOnSocket(
	socketPath: string,
	socketMode: number,
	state: VaultServerState,
	acl?: VaultSocketAcl,
): Promise<BoundListener> {
	// Ensure directory exists
	const socketDir = path.dirname(socketPath);
	fs.mkdirSync(socketDir, { recursive: true });

	// Remove stale socket file if it exists
	try {
		fs.unlinkSync(socketPath);
	} catch {
		// Ignore if doesn't exist
	}

	const server = createServer((socket) => {
		handleConnection(socket, state, acl);
	});

	return new Promise((resolve, reject) => {
		server.on("error", (err) => {
			logger.error({ error: String(err), socketPath }, "server error");
			reject(err);
		});

		server.listen(socketPath, () => {
			// Apply the configured socket mode after the Unix socket is created.
			try {
				fs.chmodSync(socketPath, socketMode);
				// Verify the permissions were actually set
				const stats = fs.statSync(socketPath);
				const mode = stats.mode & 0o777;
				if (mode !== socketMode) {
					throw new Error(
						`Socket permissions are ${mode.toString(8)}, expected ${socketMode.toString(8)}`,
					);
				}
			} catch (err) {
				logger.error(
					{ error: String(err), socketPath, socketMode: socketMode.toString(8) },
					"CRITICAL: failed to apply socket permissions",
				);
				server.close();
				try {
					fs.unlinkSync(socketPath);
				} catch {
					// Ignore cleanup errors
				}
				reject(new Error(`Failed to set socket permissions: ${String(err)}`));
				return;
			}

			logger.info(
				{ socketPath, socketMode: socketMode.toString(8), scoped: Boolean(acl) },
				"vault daemon listening",
			);
			resolve({ server, socketPath });
		});
	});
}

/**
 * Start the vault daemon server.
 */
export async function startServer(options: ServerOptions = {}): Promise<ServerHandle> {
	const socketPath = options.socketPath ?? getDefaultSocketPath();
	const socketMode = resolveSocketMode(options.socketMode);
	const scopedConfigs = options.scopedSockets ?? resolveDefaultScopedSockets();

	// Initialize store (validates encryption key)
	getVaultStore(options.storeOptions);

	const state: VaultServerState = { stopping: false, sockets: new Set() };
	const listeners: BoundListener[] = [];

	try {
		const primary = await listenOnSocket(socketPath, socketMode, state, options.acl);
		listeners.push(primary);

		for (const scoped of scopedConfigs) {
			const scopedMode = resolveSocketMode(scoped.socketMode ?? 0o600);
			const bound = await listenOnSocket(scoped.socketPath, scopedMode, state, scoped.acl);
			listeners.push(bound);
		}
	} catch (err) {
		await stopServer(listeners, state);
		throw err;
	}

	// Start OAuth token cleanup timer
	startCleanupTimer();

	const scopedSocketPaths = listeners.slice(1).map((l) => l.socketPath);

	return {
		isRunning: () => listeners.length > 0 && listeners.every((l) => l.server.listening),
		stop: () => stopServer(listeners, state),
		socketPath,
		scopedSocketPaths,
	};
}

function resolveSocketMode(rawMode?: number | string): number {
	const source = rawMode ?? process.env.TELCLAUDE_VAULT_SOCKET_MODE ?? "0600";

	if (typeof source === "number") {
		if (Number.isInteger(source) && source >= 0 && source <= 0o777) {
			return source;
		}
		throw new Error(`Invalid vault socket mode: ${source}`);
	}

	const normalized = source.trim();
	if (!/^[0-7]{3,4}$/.test(normalized)) {
		throw new Error(`Invalid vault socket mode: ${source}`);
	}

	const parsed = Number.parseInt(normalized, 8);
	if (!Number.isInteger(parsed) || parsed < 0 || parsed > 0o777) {
		throw new Error(`Invalid vault socket mode: ${source}`);
	}

	return parsed;
}

/**
 * Stop all listeners and clean up.
 */
async function stopServer(listeners: BoundListener[], state: VaultServerState): Promise<void> {
	state.stopping = true;

	// Stop OAuth cleanup timer
	stopCleanupTimer();

	// Clear token cache
	clearTokenCache();

	// Reset store singleton
	resetVaultStore();

	for (const socket of state.sockets) {
		socket.destroy();
	}

	await Promise.all(
		listeners.map(
			({ server, socketPath }) =>
				new Promise<void>((resolve) => {
					server.close(() => {
						try {
							fs.unlinkSync(socketPath);
						} catch {
							// Ignore if already removed
						}
						resolve();
					});
				}),
		),
	);
	logger.info("vault daemon stopped");
}

// ═══════════════════════════════════════════════════════════════════════════════
// Connection Handler
// ═══════════════════════════════════════════════════════════════════════════════

// Max request size (1MB - credentials with SSH keys can be large)
const MAX_REQUEST_SIZE = 1024 * 1024;

/**
 * Handle a new client connection.
 */
function handleConnection(socket: Socket, state: VaultServerState, acl?: VaultSocketAcl): void {
	const clientId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
	state.sockets.add(socket);
	if (!state.stopping) {
		logger.debug({ clientId }, "client connected");
	}

	let buffer: Buffer = Buffer.alloc(0);
	let closed = false;
	let queue: Promise<void> = Promise.resolve();

	socket.on("data", (chunk) => {
		if (closed) return;
		const data = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);

		// SECURITY: Check byte length BEFORE appending to prevent memory exhaustion
		if (buffer.length + data.length > MAX_REQUEST_SIZE) {
			closed = true;
			logger.warn(
				{ clientId, bufferSize: buffer.length, incomingBytes: data.length },
				"request too large, closing connection",
			);
			if (!socket.destroyed && socket.writable) {
				socket.write(`${JSON.stringify({ type: "error", error: "Request too large" })}\n`);
				socket.end();
			}
			return;
		}

		buffer = Buffer.concat([buffer, data]);

		// Extract all complete newline-delimited frames synchronously before queuing
		const lines: string[] = [];
		let newlineIdx = buffer.indexOf(0x0a);
		while (newlineIdx !== -1) {
			const lineBuf = buffer.subarray(0, newlineIdx);
			buffer = buffer.subarray(newlineIdx + 1);
			const line = lineBuf.toString("utf8");
			if (line.trim()) {
				lines.push(line);
			}
			newlineIdx = buffer.indexOf(0x0a);
		}

		if (lines.length === 0) return;

		// SECURITY: Serialize per-socket line processing so responses never interleave
		queue = queue
			.then(async () => {
				for (const line of lines) {
					if (closed || socket.destroyed) return;
					const response = await processLine(line, clientId, acl);
					if (!closed && !socket.destroyed && socket.writable) {
						socket.write(`${JSON.stringify(response)}\n`);
					}
				}
			})
			.catch((err) => {
				if (!state.stopping) {
					logger.error({ clientId, error: String(err) }, "unexpected error processing socket line");
				}
			});
	});

	socket.on("error", (err) => {
		closed = true;
		if (!state.stopping) {
			logger.debug({ clientId, error: String(err) }, "socket error");
		}
	});

	socket.on("close", () => {
		closed = true;
		state.sockets.delete(socket);
		if (!state.stopping) {
			logger.debug({ clientId }, "client disconnected");
		}
	});
}

/**
 * Process a single request line.
 */
async function processLine(
	line: string,
	clientId: string,
	acl?: VaultSocketAcl,
): Promise<VaultResponse> {
	let parsed: unknown;
	try {
		parsed = JSON.parse(line);
	} catch {
		// SECURITY: JSON parse errors can quote the request, including credentials.
		logger.warn({ clientId, error: "malformed JSON", lineLength: line.length }, "invalid request");
		return { type: "error", error: "Invalid request" };
	}

	try {
		const request = VaultRequestSchema.parse(parsed);
		return await handleRequest(request, clientId, acl);
	} catch (err) {
		// SECURITY: Never log line content - it may contain credentials
		logger.warn({ clientId, error: String(err), lineLength: line.length }, "invalid request");
		return {
			type: "error",
			error: "Invalid request",
		};
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Request Handlers
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Handle a validated request.
 */
async function handleRequest(
	request: VaultRequest,
	clientId: string,
	acl?: VaultSocketAcl,
): Promise<VaultResponse> {
	logger.debug({ clientId, requestType: request.type }, "handling request");

	if (acl) {
		if (acl.allowedOps && !acl.allowedOps.includes(request.type)) {
			logger.warn(
				{ clientId, requestType: request.type },
				"blocked request: operation not permitted by socket ACL",
			);
			return { type: "error", error: "Forbidden: operation not permitted on this socket" };
		}
		if (acl.allowedTargets && "target" in request && !acl.allowedTargets.includes(request.target)) {
			logger.warn(
				{ clientId, requestType: request.type, target: request.target },
				"blocked request: target not permitted by socket ACL",
			);
			return { type: "error", error: "Forbidden: target not permitted on this socket" };
		}
	}

	const store = getVaultStore();

	switch (request.type) {
		case "ping": {
			return { type: "pong" };
		}

		case "get": {
			// SECURITY: Private Ed25519 signing keys must NEVER leave the vault.
			if (request.protocol === "signing") {
				logger.warn({ clientId, target: request.target }, "blocked attempt to export signing key");
				return { type: "error", error: "Signing keys cannot be exported" };
			}
			const entry = await store.get(request.protocol, request.target);
			if (!entry) {
				return { type: "get", ok: false, error: "not_found" };
			}
			if (entry.credential.type === "ed25519") {
				logger.warn(
					{ clientId, protocol: request.protocol, target: request.target },
					"blocked attempt to export ed25519 credential",
				);
				return { type: "error", error: "Signing keys cannot be exported" };
			}
			return { type: "get", ok: true, entry };
		}

		case "get-token": {
			const entry = await store.get(request.protocol, request.target);
			if (!entry) {
				return { type: "get-token", ok: false, error: "Credential not found" };
			}

			if (entry.credential.type !== "oauth2") {
				return {
					type: "get-token",
					ok: false,
					error: `Credential is type '${entry.credential.type}', not 'oauth2'`,
				};
			}

			const oauthCred = entry.credential;
			const result = await getAccessToken(request.target, oauthCred, {
				onRefreshTokenRotated: async (newRefreshToken) => {
					await store.rotateOAuth2RefreshToken(
						request.protocol,
						request.target,
						{
							clientId: oauthCred.clientId,
							clientSecret: oauthCred.clientSecret,
							refreshToken: oauthCred.refreshToken,
						},
						newRefreshToken,
					);
				},
			});
			if (!result.ok) {
				return { type: "get-token", ok: false, error: result.error };
			}

			return {
				type: "get-token",
				ok: true,
				token: result.token,
				expiresAt: result.expiresAt,
			};
		}

		case "store": {
			await store.store(request.protocol, request.target, request.credential, {
				label: request.label,
				scheme: request.scheme,
				allowedPaths: request.allowedPaths,
				rateLimitPerMinute: request.rateLimitPerMinute,
				expiresAt: request.expiresAt,
			});

			// Invalidate any cached OAuth token for this target
			invalidateToken(request.target);

			return { type: "store", ok: true };
		}

		case "delete": {
			const deleted = await store.delete(request.protocol, request.target);

			// Invalidate any cached OAuth token for this target
			invalidateToken(request.target);

			return { type: "delete", ok: true, deleted };
		}

		case "list": {
			const entries = await store.list(request.protocol);
			return { type: "list", ok: true, entries };
		}

		case "sign-token": {
			const keys = await getOrCreateSigningKeys();
			const now = Date.now();
			const expiresAt = now + request.ttlMs;
			const payload = `${TOKEN_VERSION}:${request.scope}:${request.sessionId}:${now}:${expiresAt}`;
			const signature = signTokenPayload(keys.privateKey, payload);
			const token = `${payload}:${signature}`;

			logger.info(
				{ scope: request.scope, sessionId: request.sessionId, ttlMs: request.ttlMs },
				"signed session token",
			);
			return { type: "sign-token", ok: true, token, expiresAt };
		}

		case "verify-token": {
			const parsed = parseSessionToken(request.token);
			if (!parsed.ok) {
				return { type: "verify-token", ok: false, error: parsed.error };
			}

			// Check expiration
			if (parsed.expiresAt < Date.now()) {
				return { type: "verify-token", ok: false, error: "Token expired" };
			}

			const keys = await getOrCreateSigningKeys();
			const valid = verifyTokenSignature(keys.publicKey, parsed.payload, parsed.signature);
			if (!valid) {
				return { type: "verify-token", ok: false, error: "Invalid signature" };
			}

			return {
				type: "verify-token",
				ok: true,
				scope: parsed.scope,
				sessionId: parsed.sessionId,
				createdAt: parsed.createdAt,
				expiresAt: parsed.expiresAt,
			};
		}

		case "get-public-key": {
			const keys = await getOrCreateSigningKeys();
			return { type: "get-public-key", ok: true, publicKey: keys.publicKey };
		}

		case "get-secret": {
			const entry = await store.get("secret", request.target);
			if (!entry || entry.credential.type !== "opaque") {
				return { type: "get-secret", ok: false, error: "not_found" };
			}
			return { type: "get-secret", ok: true, value: entry.credential.value };
		}

		case "sign-payload": {
			if (!isGenericPayloadSigningPrefix(request.prefix)) {
				return { type: "error", error: "Unsupported signing prefix" };
			}
			const keys = await getOrCreateSigningKeys();
			const message = `${request.prefix}\n${request.payload}`;
			const signature = signTokenPayload(keys.privateKey, message);
			return { type: "sign-payload" as const, signature };
		}

		case "verify-payload": {
			if (!isGenericPayloadSigningPrefix(request.prefix)) {
				return { type: "error", error: "Unsupported signing prefix" };
			}
			const keys = await getOrCreateSigningKeys();
			const message = `${request.prefix}\n${request.payload}`;
			const valid = verifyTokenSignature(keys.publicKey, message, request.signature);
			return { type: "verify-payload" as const, valid };
		}

		case "sign-skill": {
			const keys = await getOrCreateSigningKeys();
			const message = `${SKILL_SIGNING_PREFIX}\n${request.digest}`;
			const signature = signTokenPayload(keys.privateKey, message);
			logger.info({ digestPrefix: request.digest.slice(0, 12) }, "signed skill digest");
			return { type: "sign-skill" as const, signature };
		}

		case "verify-skill": {
			const keys = await getOrCreateSigningKeys();
			const message = `${SKILL_SIGNING_PREFIX}\n${request.digest}`;
			const valid = verifyTokenSignature(keys.publicKey, message, request.signature);
			return { type: "verify-skill" as const, valid };
		}
	}
}
