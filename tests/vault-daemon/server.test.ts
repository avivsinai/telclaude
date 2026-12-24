import { once } from "node:events";
import fs from "node:fs";
import { createConnection, createServer } from "node:net";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";
import {
	CURATOR_PRODUCER_SIGNING_PREFIX,
	GOOGLE_APPROVAL_SIGNING_PREFIX,
	TELCLAUDE_MCP_OUTBOUND_APPROVAL_DOMAIN,
	TELCLAUDE_MCP_PROVIDER_APPROVAL_DOMAIN,
} from "../../src/security/approval-domains.js";
import { VaultClient } from "../../src/vault-daemon/client.js";
import type { ServerHandle } from "../../src/vault-daemon/server.js";
import { startServer } from "../../src/vault-daemon/server.js";

const cleanupDirs = new Set<string>();
const originalSocketModeEnv = process.env.TELCLAUDE_VAULT_SOCKET_MODE;

function createTempPaths() {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "telclaude-vault-server-"));
	cleanupDirs.add(dir);
	return {
		dir,
		socketPath: path.join(dir, "vault.sock"),
		vaultFilePath: path.join(dir, "vault.json"),
	};
}

afterEach(() => {
	if (originalSocketModeEnv === undefined) {
		delete process.env.TELCLAUDE_VAULT_SOCKET_MODE;
	} else {
		process.env.TELCLAUDE_VAULT_SOCKET_MODE = originalSocketModeEnv;
	}

	for (const dir of cleanupDirs) {
		fs.rmSync(dir, { recursive: true, force: true });
	}
	cleanupDirs.clear();
});

describe("vault client response errors", () => {
	it("does not expose a secret in a malformed JSON response", async () => {
		const { socketPath } = createTempPaths();
		const server = createServer((socket) => {
			socket.once("data", () => socket.end("sk-FAKE-abcdefghijkl\n"));
		});
		await new Promise<void>((resolve) => server.listen(socketPath, resolve));

		try {
			const client = new VaultClient({ socketPath, timeout: 1000 });
			await expect(client.getSecret("openai-api-key")).rejects.toThrow(
				/^Invalid response from vault: malformed JSON$/,
			);
		} finally {
			await new Promise<void>((resolve, reject) => {
				server.close((error) => (error ? reject(error) : resolve()));
			});
		}
	});
});

describe("vault daemon socket permissions", () => {
	it("defaults to 0600", async () => {
		const { socketPath, vaultFilePath } = createTempPaths();
		const handle = await startServer({
			socketPath,
			storeOptions: {
				filePath: vaultFilePath,
				encryptionKey: "test-vault-encryption-key-default-mode",
			},
		});

		try {
			const mode = fs.statSync(socketPath).mode & 0o777;
			expect(mode).toBe(0o600);
		} finally {
			await handle.stop();
		}
	});

	it("supports an explicit socket mode override", async () => {
		process.env.TELCLAUDE_VAULT_SOCKET_MODE = "0666";

		const { socketPath, vaultFilePath } = createTempPaths();
		const handle = await startServer({
			socketPath,
			storeOptions: {
				filePath: vaultFilePath,
				encryptionKey: "test-vault-encryption-key-override-mode",
			},
		});

		try {
			const mode = fs.statSync(socketPath).mode & 0o777;
			expect(mode).toBe(0o666);
		} finally {
			await handle.stop();
		}
	});

	it("destroys connected clients without stop-time disconnect debug logs", async () => {
		const debug = vi.fn();
		const logger = {
			debug,
			error: vi.fn(),
			info: vi.fn(),
			warn: vi.fn(),
		};

		vi.resetModules();
		vi.doMock("../../src/logging.js", () => ({
			getChildLogger: () => logger,
		}));

		const { startServer: startServerWithMockedLogger } = await import(
			"../../src/vault-daemon/server.js"
		);
		const { socketPath, vaultFilePath } = createTempPaths();
		const handle = await startServerWithMockedLogger({
			socketPath,
			storeOptions: {
				filePath: vaultFilePath,
				encryptionKey: "test-vault-encryption-key-stop-race",
			},
		});
		const socket = createConnection(socketPath);

		try {
			await once(socket, "connect");
			debug.mockClear();

			const closed = once(socket, "close");
			await handle.stop();
			await closed;

			expect(socket.destroyed).toBe(true);
			expect(debug.mock.calls.map((call) => call[1])).not.toContain("client disconnected");
			expect(debug.mock.calls.map((call) => call[1])).not.toContain("socket error");
		} finally {
			socket.destroy();
			if (handle.isRunning()) await handle.stop();
			vi.doUnmock("../../src/logging.js");
			vi.resetModules();
		}
	});
});

// ─────────────────────────────────────────────────────────────────────
// sign-payload / verify-payload prefix allowlist.
//
// The generic signing endpoint signs `${prefix}\n${payload}` with the shared
// master keypair, so a caller-controlled prefix is a domain-separation oracle.
// The server must only sign/verify the domains that legitimately use this
// endpoint (Google, Curator, and Hermes MCP side-effect approvals) and reject
// every other prefix — including domains owned by dedicated endpoints (`skill-v1`) or
// other token formats (`session-v1`, `pairing-v1`). These tests drive the live
// server over the Unix socket; they fail against a server that signs any
// prefix because the forbidden cases would come back with a signature instead
// of an error.
// ─────────────────────────────────────────────────────────────────────

describe("vault sign-payload prefix allowlist", () => {
	let handle: ServerHandle | undefined;
	let client: VaultClient;

	async function startVault(): Promise<void> {
		const { socketPath, vaultFilePath } = createTempPaths();
		handle = await startServer({
			socketPath,
			storeOptions: {
				filePath: vaultFilePath,
				encryptionKey: "test-vault-encryption-key-prefix-allowlist",
			},
		});
		client = new VaultClient({ socketPath, timeout: 5000 });
	}

	afterEach(async () => {
		if (handle) {
			await handle.stop();
			handle = undefined;
		}
	});

	it("signs a payload under an allowed prefix (approval-v1)", async () => {
		await startVault();

		const response = await client.signPayload("approval-payload", GOOGLE_APPROVAL_SIGNING_PREFIX);

		expect(response.type).toBe("sign-payload");
		expect(typeof response.signature).toBe("string");
		expect(response.signature.length).toBeGreaterThan(0);
	});

	it("signs a payload under the other allowed prefix (curator-producer-v1)", async () => {
		await startVault();

		const response = await client.signPayload("curator-payload", CURATOR_PRODUCER_SIGNING_PREFIX);

		expect(response.type).toBe("sign-payload");
		expect(typeof response.signature).toBe("string");
		expect(response.signature.length).toBeGreaterThan(0);
	});

	it("signs payloads under Hermes MCP provider and outbound approval domains", async () => {
		await startVault();

		const provider = await client.signPayload(
			"provider-approval-payload",
			TELCLAUDE_MCP_PROVIDER_APPROVAL_DOMAIN,
		);
		const outbound = await client.signPayload(
			"outbound-approval-payload",
			TELCLAUDE_MCP_OUTBOUND_APPROVAL_DOMAIN,
		);

		expect(provider.type).toBe("sign-payload");
		expect(outbound.type).toBe("sign-payload");
		expect(provider.type === "sign-payload" ? provider.signature : "").not.toBe(
			outbound.type === "sign-payload" ? outbound.signature : "",
		);
	});

	it("refuses to sign under a forbidden domain prefix (skill-v1) and returns no signature", async () => {
		await startVault();

		const response = await client.signPayload("skill-digest", "skill-v1");

		expect(response.type).toBe("error");
		expect(response).not.toHaveProperty("signature");
		if (response.type === "error") {
			// SECURITY: Must NOT reflect caller-supplied prefix in error message.
			expect(response.error).toBe("Unsupported signing prefix");
			expect(response.error).not.toContain("skill-v1");
		}
	});

	it("refuses to sign under an unknown prefix and returns no signature", async () => {
		await startVault();

		const response = await client.signPayload("payload", "totally-bogus-v9");

		expect(response.type).toBe("error");
		expect(response).not.toHaveProperty("signature");
	});

	it("refuses to verify under a forbidden prefix", async () => {
		await startVault();

		// First obtain a genuine approval-v1 signature for some payload.
		const signed = await client.signPayload("payload", GOOGLE_APPROVAL_SIGNING_PREFIX);
		expect(signed.type).toBe("sign-payload");
		const signature = signed.type === "sign-payload" ? signed.signature : "";

		// Presenting that signature for verification under a forbidden prefix
		// must be rejected before any cryptographic check (the oracle is
		// closed on the verify side too).
		const response = await client.verifyPayload("payload", signature, "skill-v1");

		expect(response.type).toBe("error");
		expect(response).not.toHaveProperty("valid");
	});

	it("verifies a signature it produced under an allowed prefix", async () => {
		await startVault();

		const signed = await client.signPayload("round-trip-payload", GOOGLE_APPROVAL_SIGNING_PREFIX);
		expect(signed.type).toBe("sign-payload");
		const signature = signed.type === "sign-payload" ? signed.signature : "";

		const verified = await client.verifyPayload(
			"round-trip-payload",
			signature,
			GOOGLE_APPROVAL_SIGNING_PREFIX,
		);

		expect(verified.type).toBe("verify-payload");
		if (verified.type === "verify-payload") {
			expect(verified.valid).toBe(true);
		}
	});

	it("verifies Hermes MCP side-effect signatures only under the matching approval domain", async () => {
		await startVault();

		const signed = await client.signPayload(
			"provider-round-trip-payload",
			TELCLAUDE_MCP_PROVIDER_APPROVAL_DOMAIN,
		);
		expect(signed.type).toBe("sign-payload");
		const signature = signed.type === "sign-payload" ? signed.signature : "";

		const providerVerified = await client.verifyPayload(
			"provider-round-trip-payload",
			signature,
			TELCLAUDE_MCP_PROVIDER_APPROVAL_DOMAIN,
		);
		const outboundVerified = await client.verifyPayload(
			"provider-round-trip-payload",
			signature,
			TELCLAUDE_MCP_OUTBOUND_APPROVAL_DOMAIN,
		);

		expect(providerVerified).toEqual({ type: "verify-payload", valid: true });
		expect(outboundVerified).toEqual({ type: "verify-payload", valid: false });
	});
});

describe("vault signing key isolation and scoped socket ACL", () => {
	let handle: ServerHandle | undefined;

	afterEach(async () => {
		vi.unstubAllGlobals();
		if (handle) {
			await handle.stop();
			handle = undefined;
		}
	});

	it("keeps the signing key when the vault starts once with the wrong encryption key", async () => {
		const { socketPath, vaultFilePath } = createTempPaths();
		const client = new VaultClient({ socketPath, timeout: 5000 });
		const publicKeyWith = async (encryptionKey: string) => {
			handle = await startServer({
				socketPath,
				storeOptions: { filePath: vaultFilePath, encryptionKey },
			});
			const response = await client.getPublicKey();
			await handle.stop();
			return response;
		};

		const original = await publicKeyWith("test-vault-encryption-key-original");
		expect(original).toMatchObject({ type: "get-public-key", ok: true });

		expect(await publicKeyWith("test-vault-encryption-key-mistaken")).toMatchObject({
			type: "error",
		});
		expect(await publicKeyWith("test-vault-encryption-key-original")).toEqual(original);
	});

	it("hard-forbids exporting private Ed25519 signing keys via get", async () => {
		const { socketPath, vaultFilePath } = createTempPaths();
		handle = await startServer({
			socketPath,
			storeOptions: {
				filePath: vaultFilePath,
				encryptionKey: "test-vault-encryption-key-signing-isolation",
			},
		});
		const client = new VaultClient({ socketPath, timeout: 5000 });

		// Ensure the signing keypair exists in the vault
		const pubKeyResp = await client.getPublicKey();
		expect(pubKeyResp.type).toBe("get-public-key");

		// Attempting to read signing:rpc-master over IPC must fail closed
		const exported = (await client.get("signing", "rpc-master")) as unknown as {
			type: string;
			error?: string;
			entry?: unknown;
		};
		expect(exported).toEqual({
			type: "error",
			error: "Signing keys cannot be exported",
		});
		expect(exported.entry).toBeUndefined();
	});

	it("enforces least-privilege ACL on the dedicated google-services socket", async () => {
		const { dir, socketPath, vaultFilePath } = createTempPaths();
		const googleSocketPath = path.join(dir, "google.sock");

		const fetchMock = vi.fn().mockResolvedValue({
			ok: true,
			json: async () => ({
				access_token: "google-fresh-access-token",
				token_type: "Bearer",
				expires_in: 3600,
			}),
		});
		vi.stubGlobal("fetch", fetchMock);

		const originalGoogleEnv = process.env.TELCLAUDE_VAULT_GOOGLE_SOCKET;
		process.env.TELCLAUDE_VAULT_GOOGLE_SOCKET = googleSocketPath;
		try {
			handle = await startServer({
				socketPath,
				storeOptions: {
					filePath: vaultFilePath,
					encryptionKey: "test-vault-encryption-key-google-acl",
				},
			});

			expect(handle.scopedSocketPaths).toEqual([googleSocketPath]);
			expect(fs.statSync(googleSocketPath).mode & 0o777).toBe(0o600);

			const primaryClient = new VaultClient({ socketPath, timeout: 5000 });
			const googleClient = new VaultClient({ socketPath: googleSocketPath, timeout: 5000 });

			// Seed credentials on the primary socket
			await primaryClient.store({
				protocol: "http",
				target: "googleapis.com",
				credential: {
					type: "oauth2",
					clientId: "google-client",
					clientSecret: "google-secret",
					refreshToken: "google-refresh",
					tokenEndpoint: "https://oauth2.googleapis.com/token",
				},
			});
			await primaryClient.store({
				protocol: "http",
				target: "openai-codex",
				credential: {
					type: "oauth2",
					clientId: "codex-client",
					refreshToken: "codex-refresh",
					tokenEndpoint: "https://auth.openai.com/oauth/token",
				},
			});
			await primaryClient.store({
				protocol: "http",
				target: "api.openai.com",
				credential: { type: "bearer", token: "sk-openai-secret-123456" },
			});
			await primaryClient.store({
				protocol: "secret",
				target: "telegram-bot-token",
				credential: { type: "opaque", value: "123456:telegram-secret" },
			});

			// Allowed on google socket: get-public-key and get-token(googleapis.com)
			const pubKey = await googleClient.getPublicKey();
			expect(pubKey.type).toBe("get-public-key");
			expect(pubKey.ok).toBe(true);

			const googleToken = await googleClient.getToken("googleapis.com");
			expect(googleToken.type).toBe("get-token");
			expect(googleToken.ok).toBe(true);
			if (googleToken.ok) {
				expect(googleToken.token).toBe("google-fresh-access-token");
			}

			// Denied on google socket: every other target and operation
			const codexToken = (await googleClient.getToken("openai-codex")) as unknown as {
				type: string;
				error?: string;
			};
			expect(codexToken.type).toBe("error");
			expect(codexToken.error).toContain("Forbidden");

			const openaiGet = (await googleClient.get("http", "api.openai.com")) as unknown as {
				type: string;
				error?: string;
			};
			expect(openaiGet.type).toBe("error");
			expect(openaiGet.error).toContain("Forbidden");

			const signingGet = (await googleClient.get("signing", "rpc-master")) as unknown as {
				type: string;
				error?: string;
			};
			expect(signingGet.type).toBe("error");
			expect(signingGet.error).toContain("Forbidden");

			const botSecret = (await googleClient.getSecret("telegram-bot-token")) as unknown as {
				type: string;
				error?: string;
			};
			expect(botSecret.type).toBe("error");
			expect(botSecret.error).toContain("Forbidden");

			const storeAttempt = (await googleClient.store({
				protocol: "http",
				target: "googleapis.com",
				credential: { type: "bearer", token: "hijack" },
			})) as unknown as { type: string; error?: string };
			expect(storeAttempt.type).toBe("error");
			expect(storeAttempt.error).toContain("Forbidden");

			const deleteAttempt = (await googleClient.delete("http", "googleapis.com")) as unknown as {
				type: string;
				error?: string;
			};
			expect(deleteAttempt.type).toBe("error");
			expect(deleteAttempt.error).toContain("Forbidden");

			const listAttempt = (await googleClient.list()) as unknown as {
				type: string;
				error?: string;
			};
			expect(listAttempt.type).toBe("error");
			expect(listAttempt.error).toContain("Forbidden");

			const signAttempt = (await googleClient.signPayload(
				"forged",
				GOOGLE_APPROVAL_SIGNING_PREFIX,
			)) as unknown as { type: string; error?: string };
			expect(signAttempt.type).toBe("error");
			expect(signAttempt.error).toContain("Forbidden");
		} finally {
			if (originalGoogleEnv === undefined) {
				delete process.env.TELCLAUDE_VAULT_GOOGLE_SOCKET;
			} else {
				process.env.TELCLAUDE_VAULT_GOOGLE_SOCKET = originalGoogleEnv;
			}
		}
	});

	it("persists rotated OAuth2 refresh token once inside single-flight refresh before resolving callers", async () => {
		const { socketPath, vaultFilePath } = createTempPaths();
		handle = await startServer({
			socketPath,
			storeOptions: {
				filePath: vaultFilePath,
				encryptionKey: "test-vault-encryption-key-oauth-rotation",
			},
		});
		const client = new VaultClient({ socketPath, timeout: 5000 });

		await client.store({
			protocol: "http",
			target: "openai-codex",
			credential: {
				type: "oauth2",
				clientId: "codex-client",
				refreshToken: "refresh-v1",
				tokenEndpoint: "https://auth.openai.com/oauth/token",
				tokenRequestFormat: "json",
			},
		});

		let resolveFetch!: () => void;
		const fetchGate = new Promise<void>((resolve) => {
			resolveFetch = resolve;
		});
		const fetchMock = vi.fn(async () => {
			await fetchGate;
			return {
				ok: true,
				json: async () => ({
					access_token: "access-v2",
					token_type: "Bearer",
					expires_in: 3600,
					refresh_token: "refresh-v2",
				}),
			};
		});
		vi.stubGlobal("fetch", fetchMock);

		// Fire 3 concurrent get-token calls for the same target
		const p1 = client.getToken("openai-codex");
		const p2 = client.getToken("openai-codex");
		const p3 = client.getToken("openai-codex");

		resolveFetch();
		const [r1, r2, r3] = await Promise.all([p1, p2, p3]);

		expect(fetchMock).toHaveBeenCalledTimes(1);
		for (const r of [r1, r2, r3]) {
			expect(r.ok).toBe(true);
			if (r.ok) expect(r.token).toBe("access-v2");
		}

		// The rotated refresh token must already be durably stored when callers resolve
		const stored = await client.get("http", "openai-codex");
		expect(stored.ok).toBe(true);
		if (stored.ok && stored.entry.credential.type === "oauth2") {
			expect(stored.entry.credential.refreshToken).toBe("refresh-v2");
		}
	});

	it("rejects oversized requests before buffering and serializes pipelined requests", async () => {
		const { socketPath, vaultFilePath } = createTempPaths();
		handle = await startServer({
			socketPath,
			storeOptions: {
				filePath: vaultFilePath,
				encryptionKey: "test-vault-encryption-key-framing",
			},
		});

		// 1. Oversized single chunk (> 1MB) is rejected with Request too large
		const oversizedResp = await new Promise<string>((resolve, reject) => {
			const sock = createConnection(socketPath);
			let data = "";
			sock.on("connect", () => {
				sock.write(Buffer.alloc(1024 * 1024 + 64, 0x61));
			});
			sock.on("data", (chunk) => {
				data += chunk.toString();
			});
			sock.on("close", () => resolve(data));
			sock.on("error", reject);
		});
		expect(JSON.parse(oversizedResp.trim())).toEqual({
			type: "error",
			error: "Request too large",
		});

		// 2. Pipelined requests on a single socket are processed sequentially in FIFO order
		const pipelinedResponses = await new Promise<Array<Record<string, unknown>>>(
			(resolve, reject) => {
				const sock = createConnection(socketPath);
				let buf = "";
				const results: Array<Record<string, unknown>> = [];
				sock.on("connect", () => {
					const payload = [
						JSON.stringify({
							type: "store",
							protocol: "secret",
							target: "seq-test",
							credential: { type: "opaque", value: "v1" },
						}),
						JSON.stringify({ type: "get-secret", target: "seq-test" }),
						JSON.stringify({
							type: "store",
							protocol: "secret",
							target: "seq-test",
							credential: { type: "opaque", value: "v2" },
						}),
						JSON.stringify({ type: "get-secret", target: "seq-test" }),
					].join("\n");
					sock.write(`${payload}\n`);
				});
				sock.on("data", (chunk) => {
					buf += chunk.toString();
					const lines = buf.split("\n");
					buf = lines.pop() ?? "";
					for (const line of lines) {
						if (line.trim()) results.push(JSON.parse(line));
					}
					if (results.length === 4) {
						sock.end();
						resolve(results);
					}
				});
				sock.on("error", reject);
			},
		);
		expect(pipelinedResponses).toEqual([
			{ type: "store", ok: true },
			{ type: "get-secret", ok: true, value: "v1" },
			{ type: "store", ok: true },
			{ type: "get-secret", ok: true, value: "v2" },
		]);
	});
});
