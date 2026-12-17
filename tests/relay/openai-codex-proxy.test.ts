import crypto from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const isVaultAvailableMock = vi.hoisted(() => vi.fn());
const vaultClientMock = vi.hoisted(() => ({
	getToken: vi.fn(),
	getSecret: vi.fn(),
}));
const loggerMock = vi.hoisted(() => ({
	info: vi.fn(),
	warn: vi.fn(),
	error: vi.fn(),
	debug: vi.fn(),
}));

vi.mock("../../src/logging.js", () => ({
	getChildLogger: () => loggerMock,
}));

vi.mock("../../src/vault-daemon/client.js", () => ({
	getVaultClient: () => vaultClientMock,
	isVaultAvailable: isVaultAvailableMock,
}));

import { MODEL_RELAY_OBSERVED_PEER_HEADER } from "../../src/hermes/model-relay.js";
import { generateKeyPair } from "../../src/internal-auth.js";
import { startCapabilityServer } from "../../src/relay/capabilities.js";
import {
	isOpenAiCodexProxyAllowedClientAddress,
	mintOpenAiCodexPeerBoundProxyToken,
	resetOpenAiCodexProxyState,
	verifyOpenAiCodexPeerBoundProxyToken,
} from "../../src/relay/openai-codex-proxy.js";
import {
	type OpenAiCodexRelayProof,
	openAiCodexRelayProofSignatureFailure,
	openAiCodexRelayProofTokenSha256,
} from "../../src/relay/openai-codex-relay-proof.js";

const ORIGINAL_ENV = {
	OPERATOR_RPC_RELAY_PRIVATE_KEY: process.env.OPERATOR_RPC_RELAY_PRIVATE_KEY,
	OPERATOR_RPC_RELAY_PUBLIC_KEY: process.env.OPERATOR_RPC_RELAY_PUBLIC_KEY,
	TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN: process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN,
	TELCLAUDE_HERMES_MCP_RELAY_TOKEN: process.env.TELCLAUDE_HERMES_MCP_RELAY_TOKEN,
	TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS: process.env.TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS,
};
const DEFAULT_CODEX_ACCESS_TOKEN = fakeCodexJwt("acct_123");

describe("OpenAI Codex relay proxy", () => {
	let server: ReturnType<typeof startCapabilityServer> | null = null;
	let baseUrl = "";

	beforeEach(async () => {
		const relayKeys = generateKeyPair();
		process.env.OPERATOR_RPC_RELAY_PRIVATE_KEY = relayKeys.privateKey;
		process.env.OPERATOR_RPC_RELAY_PUBLIC_KEY = relayKeys.publicKey;
		process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN = "relay-proxy-token";
		isVaultAvailableMock.mockReset().mockResolvedValue(true);
		vaultClientMock.getToken.mockReset();
		vaultClientMock.getToken.mockResolvedValue({
			ok: true,
			token: DEFAULT_CODEX_ACCESS_TOKEN,
			expiresAt: Date.now() + 3600_000,
		});
		vaultClientMock.getSecret.mockReset();
		loggerMock.info.mockReset();
		loggerMock.warn.mockReset();
		loggerMock.error.mockReset();
		loggerMock.debug.mockReset();
		server = startCapabilityServer({ port: 0, host: "127.0.0.1" });
		await once(server, "listening");
		const address = server.address() as AddressInfo;
		baseUrl = `http://127.0.0.1:${address.port}`;
	});

	afterEach(async () => {
		if (server) {
			await new Promise<void>((resolve, reject) => {
				server?.close((error) => (error ? reject(error) : resolve()));
			});
			server = null;
		}
		restoreEnv("OPERATOR_RPC_RELAY_PRIVATE_KEY");
		restoreEnv("OPERATOR_RPC_RELAY_PUBLIC_KEY");
		restoreEnv("TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN");
		restoreEnv("TELCLAUDE_HERMES_MCP_RELAY_TOKEN");
		restoreEnv("TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS");
		resetOpenAiCodexProxyState();
		vi.unstubAllGlobals();
	});

	it("proxies Codex subscription requests with relay-owned OAuth and peer evidence", async () => {
		const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			expect(String(input)).toBe(
				"https://chatgpt.com/backend-api/codex/models?client_version=1.0.0",
			);
			const headers = new Headers(init?.headers);
			expect(headers.get("authorization")).toBe(`Bearer ${DEFAULT_CODEX_ACCESS_TOKEN}`);
			expect(headers.get("cookie")).toBeNull();
			expect(headers.get("x-api-key")).toBeNull();
			expect(headers.get("openai-organization")).toBeNull();
			expect(headers.get("openai-project")).toBeNull();
			expect(headers.get("origin")).toBeNull();
			expect(headers.get("referer")).toBeNull();
			expect(headers.get("originator")).toBe("codex_cli_rs");
			expect(headers.get("user-agent")).toContain("codex_cli_rs");
			expect(headers.get("chatgpt-account-id")).toBe("acct_123");
			return new Response(JSON.stringify({ data: [{ id: "gpt-5.3-codex" }] }), {
				status: 200,
				headers: { "Content-Type": "application/json", "Set-Cookie": "raw=secret" },
			});
		});
		vi.stubGlobal("fetch", fetchSpy);

		const result = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/models?client_version=1.0.0",
			undefined,
			"GET",
			relayAuthHeaders({
				Cookie: "raw=inbound",
				"ChatGPT-Account-ID": "attacker-account",
				"OpenAI-Organization": "attacker-org",
				"OpenAI-Project": "attacker-project",
				Origin: "https://evil.example",
				Referer: "https://evil.example/session",
			}),
		);

		expect(result.status).toBe(200);
		expect(result.headers[MODEL_RELAY_OBSERVED_PEER_HEADER]).toBe("127.0.0.1");
		expect(result.headers["set-cookie"]).toBeUndefined();
		expect(result.body).toContain("gpt-5.3-codex");
		expect(fetchSpy).toHaveBeenCalledTimes(1);
		expect(
			loggerMock.info.mock.calls.some(
				([meta, message]) =>
					message === "proxying to OpenAI Codex subscription backend" &&
					(meta as { authSource?: string }).authSource === "relay-codex-vault-oauth2-refreshable",
			),
		).toBe(true);
		expect(vaultClientMock.getToken).toHaveBeenCalledWith("openai-codex");
		expect(vaultClientMock.getSecret).not.toHaveBeenCalled();
	});

	it("uses only refreshable vault OAuth for Codex subscription credentials", async () => {
		vaultClientMock.getToken.mockResolvedValue({
			ok: true,
			token: fakeCodexJwt("acct_123"),
			expiresAt: Date.now() + 3600_000,
		});
		const fetchSpy = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
			const headers = new Headers(init?.headers);
			expect(headers.get("authorization")).toMatch(/^Bearer /);
			return new Response(JSON.stringify({ data: [{ id: "gpt-5.3-codex" }] }), {
				status: 200,
				headers: { "Content-Type": "application/json" },
			});
		});
		vi.stubGlobal("fetch", fetchSpy);

		const result = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/models?client_version=1.0.0",
			undefined,
			"GET",
			relayAuthHeaders(),
		);

		expect(result.status).toBe(200);
		expect(vaultClientMock.getToken).toHaveBeenCalledWith("openai-codex");
		expect(vaultClientMock.getSecret).not.toHaveBeenCalled();
		expect(
			loggerMock.info.mock.calls.some(
				([meta, message]) =>
					message === "proxying to OpenAI Codex subscription backend" &&
					(meta as { authSource?: string }).authSource === "relay-codex-vault-oauth2-refreshable",
			),
		).toBe(true);
		expect(loggerMock.warn).not.toHaveBeenCalled();
	});

	it("records a non-secret relay proof for the latest Codex response request from the peer", async () => {
		const expectedProofToken = "HERMES_OK_RELAY_PROOF_BINDING";
		const requestBody = JSON.stringify({
			model: "gpt-5.5",
			input: `private prompt text; reply with ${expectedProofToken}`,
		});
		const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
			expect(String(input)).toBe("https://chatgpt.com/backend-api/codex/responses");
			expect(Buffer.isBuffer(init?.body)).toBe(true);
			expect((init?.body as Buffer).toString("utf8")).toBe(requestBody);
			return new Response(JSON.stringify({ output_text: "ok" }), {
				status: 200,
				headers: { "Content-Type": "application/json" },
			});
		});
		vi.stubGlobal("fetch", fetchSpy);

		const response = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/responses",
			requestBody,
			"POST",
			relayAuthHeaders(),
		);
		const proof = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/_telclaude/relay-proof/latest",
			undefined,
			"GET",
			relayAuthHeaders(),
		);

		expect(response.status).toBe(200);
		expect(proof.status).toBe(200);
		const parsed = JSON.parse(proof.body) as Record<string, unknown>;
		expect(parsed).toMatchObject({
			schemaVersion: "telclaude.hermes.cli-headless-relay-proof.v1",
			source: "telclaude-openai-codex-proxy",
			method: "POST",
			path: "/backend-api/codex/responses",
			observedPeerAddress: "127.0.0.1",
			upstreamStatus: 200,
			model: "gpt-5.5",
			requestBodySha256: `sha256:${crypto.createHash("sha256").update(requestBody).digest("hex")}`,
			proofTokenSha256: openAiCodexRelayProofTokenSha256(expectedProofToken),
		});
		expect(parsed.requestId).toEqual(expect.any(String));
		expect(parsed.observedAt).toEqual(expect.any(String));
		expect(parsed.signature).toMatchObject({
			version: "v1",
			scope: "operator",
			method: "POST",
			path: "/backend-api/codex/responses",
			signature: expect.any(String),
		});
		expect(openAiCodexRelayProofSignatureFailure(parsed as OpenAiCodexRelayProof)).toBeNull();
		expect(proof.body).not.toContain("private prompt text");
		expect(fetchSpy).toHaveBeenCalledTimes(1);
	});

	it("does not serve a stale relay proof when proof signing fails", async () => {
		const requestBody = JSON.stringify({ model: "gpt-5.5", input: "private prompt text" });
		const fetchSpy = vi.fn(async () => {
			return new Response(JSON.stringify({ output_text: "ok" }), {
				status: 200,
				headers: { "Content-Type": "application/json" },
			});
		});
		vi.stubGlobal("fetch", fetchSpy);

		const first = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/responses",
			requestBody,
			"POST",
			relayAuthHeaders(),
		);
		const firstProof = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/_telclaude/relay-proof/latest",
			undefined,
			"GET",
			relayAuthHeaders(),
		);
		delete process.env.OPERATOR_RPC_RELAY_PRIVATE_KEY;
		const second = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/responses",
			requestBody,
			"POST",
			relayAuthHeaders(),
		);
		const staleProof = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/_telclaude/relay-proof/latest",
			undefined,
			"GET",
			relayAuthHeaders(),
		);

		expect(first.status).toBe(200);
		expect(firstProof.status).toBe(200);
		expect(second.status).toBe(200);
		expect(staleProof.status).toBe(404);
		expect(fetchSpy).toHaveBeenCalledTimes(2);
	});

	it("rejects invalid relay tokens before reaching ChatGPT", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);

		const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/responses", "{}", "POST", {
			Authorization: "Bearer wrong-token",
		});

		expect(result.status).toBe(401);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects the reusable static proxy token before reaching ChatGPT", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);

		const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/responses", "{}", "POST", {
			Authorization: "Bearer relay-proxy-token",
		});

		expect(result.status).toBe(401);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects expired peer-bound relay tokens before reaching ChatGPT", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);
		const secret = process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN;
		if (!secret) throw new Error("missing test relay proxy token secret");
		const expiredToken = mintOpenAiCodexPeerBoundProxyToken({
			secret,
			peerAddress: "127.0.0.1",
			runId: "expired-test-run",
			now: new Date(Date.now() - 120_000),
			ttlMs: 1_000,
		});

		const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/responses", "{}", "POST", {
			Authorization: `Bearer ${expiredToken}`,
		});

		expect(result.status).toBe(401);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects peer-bound relay tokens for the wrong peer before reaching ChatGPT", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);
		const token = peerBoundToken({ peerAddress: "10.10.0.7", runId: "wrong-peer-test-run" });

		const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/responses", "{}", "POST", {
			Authorization: `Bearer ${token}`,
		});

		expect(result.status).toBe(401);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects future-issued peer-bound relay tokens before reaching ChatGPT", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);
		const token = peerBoundToken({
			runId: "future-issued-test-run",
			now: new Date(Date.now() + 10_000),
		});

		const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/responses", "{}", "POST", {
			Authorization: `Bearer ${token}`,
		});

		expect(result.status).toBe(401);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects peer-bound relay tokens with a bad signature before reaching ChatGPT", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);
		const token = peerBoundToken({ runId: "bad-signature-test-run" });
		const badSignatureToken = `${token.slice(0, -1)}${token.endsWith("A") ? "B" : "A"}`;

		const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/responses", "{}", "POST", {
			Authorization: `Bearer ${badSignatureToken}`,
		});

		expect(result.status).toBe(401);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects malformed peer-bound relay tokens before reaching ChatGPT", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);

		for (const token of ["", "tc-openai-codex-relay-v1.only-two-parts", "not-peer-bound"]) {
			const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/responses", "{}", "POST", {
				Authorization: `Bearer ${token}`,
			});
			expect(result.status).toBe(401);
		}
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("normalizes IPv4-mapped peer addresses for peer-bound relay tokens", () => {
		const tokenFromMappedPeer = peerBoundToken({
			peerAddress: "::ffff:127.0.0.1",
			runId: "mapped-mint-test-run",
		});
		const tokenFromIpv4Peer = peerBoundToken({
			peerAddress: "127.0.0.1",
			runId: "mapped-verify-test-run",
		});
		const secret = process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN;
		if (!secret) throw new Error("missing test relay proxy token secret");

		expect(
			verifyOpenAiCodexPeerBoundProxyToken(tokenFromMappedPeer, {
				secret,
				peerAddress: "127.0.0.1",
			}),
		).toMatchObject({ ok: true, runId: "mapped-mint-test-run", tokenScope: "run" });
		expect(
			verifyOpenAiCodexPeerBoundProxyToken(tokenFromIpv4Peer, {
				secret,
				peerAddress: "::ffff:127.0.0.1",
			}),
		).toMatchObject({ ok: true, runId: "mapped-verify-test-run", tokenScope: "run" });
	});

	it("accepts server-scoped peer-bound relay tokens without wall-clock expiry", () => {
		const secret = process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN;
		if (!secret) throw new Error("missing test relay proxy token secret");
		const token = mintOpenAiCodexPeerBoundProxyToken({
			secret,
			peerAddress: "127.0.0.1",
			runId: "gateway-run-container",
			tokenScope: "server",
			now: new Date("2026-06-03T00:00:00.000Z"),
		});

		expect(
			verifyOpenAiCodexPeerBoundProxyToken(token, {
				secret,
				peerAddress: "127.0.0.1",
				now: new Date("2126-06-03T00:00:00.000Z"),
			}),
		).toMatchObject({ ok: true, runId: "gateway-run-container", tokenScope: "server" });
	});

	it("mints peer-bound tokens via /_telclaude/mint-token without giving Hermes the HMAC secret", async () => {
		const secret = process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN;
		if (!secret) throw new Error("missing test relay proxy token secret");
		process.env.TELCLAUDE_HERMES_MCP_RELAY_TOKEN = "hermes-mcp-bootstrap-bearer";
		process.env.TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS = "127.0.0.1";

		// Entrypoint must NOT perform local HMAC signing anymore
		const entrypoint = readFileSync("docker/hermes-contained-entrypoint.sh", "utf8");
		expect(entrypoint).not.toContain("createHmac");
		expect(entrypoint).toContain("fetch_peer_bound_codex_relay_token");

		for (const tokenScope of ["run", "server"] as const) {
			const resp = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/_telclaude/mint-token",
				JSON.stringify({ tokenScope }),
				"POST",
				{ Authorization: "Bearer hermes-mcp-bootstrap-bearer" },
			);
			expect(resp.status).toBe(200);
			const body = JSON.parse(resp.body) as {
				token: string;
				tokenScope: string;
				peerAddress: string;
			};
			expect(body.tokenScope).toBe(tokenScope);
			expect(body.peerAddress).toBe("127.0.0.1");

			const payload = decodePeerBoundTokenPayload(body.token);
			expect(payload).toMatchObject({
				version: 1,
				tokenScope,
				peerAddress: "127.0.0.1",
			});
			expect(payload.runId).toEqual(expect.stringMatching(/^hermes-contained-/));
			if (tokenScope === "server") {
				expect(payload.expiresAt).toBeNull();
			} else {
				expect(typeof payload.expiresAt).toBe("number");
				expect(payload.expiresAt - payload.issuedAt).toBe(300_000);
			}
			expect(
				verifyOpenAiCodexPeerBoundProxyToken(body.token, {
					secret,
					peerAddress: "127.0.0.1",
					now: new Date(payload.issuedAt),
				}),
			).toMatchObject({ ok: true, runId: payload.runId, tokenScope });
		}

		// Negative cases on /_telclaude/mint-token:
		// 1. Wrong MCP relay token -> 401
		const wrongBearer = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/_telclaude/mint-token",
			JSON.stringify({ tokenScope: "server" }),
			"POST",
			{ Authorization: "Bearer wrong-mcp-token" },
		);
		expect(wrongBearer.status).toBe(401);

		// 2. Non-allowlisted peer -> 403
		process.env.TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS = "172.30.92.11,172.30.93.11";
		const wrongPeer = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/_telclaude/mint-token",
			JSON.stringify({ tokenScope: "server" }),
			"POST",
			{ Authorization: "Bearer hermes-mcp-bootstrap-bearer" },
		);
		expect(wrongPeer.status).toBe(403);

		// 3. Unset/empty TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS must fail closed (403)
		delete process.env.TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS;
		const unsetPeers = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/_telclaude/mint-token",
			JSON.stringify({ tokenScope: "server" }),
			"POST",
			{ Authorization: "Bearer hermes-mcp-bootstrap-bearer" },
		);
		expect(unsetPeers.status).toBe(403);

		// 4. Regression: long whitespace Authorization header must not trigger polynomial ReDoS
		process.env.TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS = "127.0.0.1";
		const start = performance.now();
		const redosRes = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/_telclaude/mint-token",
			JSON.stringify({ tokenScope: "server" }),
			"POST",
			{ Authorization: `Bearer ${" ".repeat(12000)}x` },
		);
		const elapsedMs = performance.now() - start;
		expect(redosRes.status).toBe(401);
		expect(elapsedMs).toBeLessThan(1000);
	});

	it("strips client user-agent/originator/x-forwarded-for/Connection-nominated headers, sets redirect:manual, and scrubs 4xx/5xx secrets", async () => {
		const fetchSpy = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
			expect(init?.redirect).toBe("manual");
			expect(init?.signal).toBeInstanceOf(AbortSignal);
			const headers = new Headers(init?.headers);
			expect(headers.get("user-agent")).toBe("codex_cli_rs/0.0.0 (Telclaude Relay)");
			expect(headers.get("originator")).toBe("codex_cli_rs");
			expect(headers.get("x-forwarded-for")).toBeNull();
			expect(headers.get("x-hop-smuggle")).toBeNull();
			return new Response(
				JSON.stringify({
					error: `Invalid token Bearer ${DEFAULT_CODEX_ACCESS_TOKEN} and sk-proj-leakedkey12345`,
				}),
				{ status: 401, headers: { "Content-Type": "application/json" } },
			);
		});
		vi.stubGlobal("fetch", fetchSpy);

		const result = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/models",
			undefined,
			"GET",
			relayAuthHeaders({
				"User-Agent": "attacker-spoofed-ua/9.9",
				originator: "attacker-spoofed-originator",
				"X-Forwarded-For": "203.0.113.9",
				Connection: "keep-alive, x-hop-smuggle",
				"x-hop-smuggle": "evil",
			}),
		);
		expect(result.status).toBe(401);
		expect(result.body).not.toContain(DEFAULT_CODEX_ACCESS_TOKEN);
		expect(result.body).not.toContain("sk-proj-leakedkey12345");
		expect(result.body).toContain("[REDACTED]");
	});

	it("enforces MAX_INFLIGHT before dispatching /v1/openai-codex-proxy", async () => {
		const resolvers: Array<() => void> = [];
		const fetchSpy = vi.fn(async () => {
			await new Promise<void>((resolve) => {
				resolvers.push(resolve);
			});
			return new Response(JSON.stringify({ data: [] }), {
				status: 200,
				headers: { "Content-Type": "application/json" },
			});
		});
		vi.stubGlobal("fetch", fetchSpy);

		const inFlight = Array.from({ length: 4 }, () =>
			makeRequest(baseUrl, "/v1/openai-codex-proxy/models", undefined, "GET", relayAuthHeaders()),
		);
		await vi.waitFor(() => {
			expect(resolvers).toHaveLength(4);
		});

		const fifth = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/models",
			undefined,
			"GET",
			relayAuthHeaders(),
		);
		expect(fifth.status).toBe(429);
		expect(fetchSpy).toHaveBeenCalledTimes(4);

		for (const release of resolvers) release();
		const settled = await Promise.all(inFlight);
		expect(settled.every((r) => r.status === 200)).toBe(true);
	});

	it("rejects run-scoped peer-bound relay tokens without finite expiry", () => {
		const secret = process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN;
		if (!secret) throw new Error("missing test relay proxy token secret");

		expect(() =>
			mintOpenAiCodexPeerBoundProxyToken({
				secret,
				peerAddress: "127.0.0.1",
				runId: "run-without-expiry",
				tokenScope: "run",
				ttlMs: null,
			}),
		).toThrow("run-scoped OpenAI Codex relay tokens require a finite TTL");

		const runTokenWithoutExpiry = signPeerBoundTokenPayload(
			{
				version: 1,
				tokenScope: "run",
				runId: "crafted-run-without-expiry",
				peerAddress: "127.0.0.1",
				issuedAt: Date.now(),
				expiresAt: null,
				nonce: "nonce",
			},
			secret,
		);

		expect(
			verifyOpenAiCodexPeerBoundProxyToken(runTokenWithoutExpiry, {
				secret,
				peerAddress: "127.0.0.1",
			}),
		).toEqual({ ok: false, reason: "payload is invalid" });
	});

	it("rejects multi-valued relay tokens without throwing", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);

		const wrongFirst = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/responses",
			"{}",
			"POST",
			{ "x-api-key": ["wrong-token", "relay-proxy-token"] },
		);
		const rightFirst = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/responses",
			"{}",
			"POST",
			{ "x-api-key": ["relay-proxy-token", "wrong-token"] },
		);

		expect(wrongFirst.status).toBe(401);
		expect(rightFirst.status).toBe(401);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects absolute and traversal proxy paths", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);

		const absolute = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/https://evil.example/",
			"{}",
			"POST",
			relayAuthHeaders(),
		);
		const traversal = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/v1/../models",
			"{}",
			"POST",
			relayAuthHeaders(),
		);
		const doubleEncodedTraversal = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/v1/%252e%252e/models",
			"{}",
			"POST",
			relayAuthHeaders(),
		);

		expect(absolute.status).toBe(400);
		expect(traversal.status).toBe(400);
		expect(doubleEncodedTraversal.status).toBe(400);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects methods and paths outside the Codex inference allowlist", async () => {
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);

		const deleteModels = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/models",
			undefined,
			"DELETE",
			relayAuthHeaders(),
		);
		const getResponses = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/responses",
			undefined,
			"GET",
			relayAuthHeaders(),
		);
		const postSessions = await makeRequest(
			baseUrl,
			"/v1/openai-codex-proxy/sessions",
			"{}",
			"POST",
			relayAuthHeaders(),
		);

		expect(deleteModels.status).toBe(403);
		expect(getResponses.status).toBe(403);
		expect(postSessions.status).toBe(403);
		expect(fetchSpy).not.toHaveBeenCalled();
	});

	it("rejects raw provider-like tokens from the refreshable vault credential", async () => {
		vaultClientMock.getToken.mockResolvedValue({
			ok: true,
			token: "sk-proj-rawProviderKey12345678",
			expiresAt: Date.now() + 3600_000,
		});
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);

		const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/models", undefined, "GET", {
			...relayAuthHeaders(),
		});

		expect(result.status).toBe(500);
		expect(fetchSpy).not.toHaveBeenCalled();
		expect(
			loggerMock.warn.mock.calls.some(([_meta, message]) =>
				String(message).includes("rejected raw provider-like Codex credential"),
			),
		).toBe(true);
	});

	it("fails loud without querying static vault secrets when refreshable OAuth is missing", async () => {
		vaultClientMock.getToken.mockResolvedValue({ ok: false });
		const fetchSpy = vi.fn();
		vi.stubGlobal("fetch", fetchSpy);

		const result = await makeRequest(baseUrl, "/v1/openai-codex-proxy/models", undefined, "GET", {
			...relayAuthHeaders(),
		});

		expect(result.status).toBe(500);
		expect(result.body).toContain("run vault import-codex-auth");
		expect(fetchSpy).not.toHaveBeenCalled();
		expect(vaultClientMock.getSecret).not.toHaveBeenCalled();
	});

	it("allows only loopback, RFC1918, and IPv6 ULA clients", () => {
		expect(isOpenAiCodexProxyAllowedClientAddress("127.0.0.1")).toBe(true);
		expect(isOpenAiCodexProxyAllowedClientAddress("::1")).toBe(true);
		expect(isOpenAiCodexProxyAllowedClientAddress("10.10.0.5")).toBe(true);
		expect(isOpenAiCodexProxyAllowedClientAddress("10.10.0.6")).toBe(true);
		expect(isOpenAiCodexProxyAllowedClientAddress("192.168.1.22")).toBe(true);
		expect(isOpenAiCodexProxyAllowedClientAddress("::ffff:10.10.0.6")).toBe(true);
		expect(isOpenAiCodexProxyAllowedClientAddress("fd00::10")).toBe(true);

		expect(isOpenAiCodexProxyAllowedClientAddress("100.64.1.5")).toBe(false);
		expect(isOpenAiCodexProxyAllowedClientAddress("169.254.1.5")).toBe(false);
		expect(isOpenAiCodexProxyAllowedClientAddress("fe80::1")).toBe(false);
		expect(isOpenAiCodexProxyAllowedClientAddress("8.8.8.8")).toBe(false);
	});
});

function makeRequest(
	baseUrl: string,
	requestPath: string,
	body?: string,
	method: string = "POST",
	headers: Record<string, string | string[]> = {},
): Promise<{ status: number; body: string; headers: Record<string, string> }> {
	return new Promise((resolve, reject) => {
		const url = new URL(baseUrl);
		const req = http.request(
			{
				hostname: url.hostname,
				port: Number(url.port),
				path: requestPath,
				method,
				headers: {
					"Content-Type": "application/json",
					"Content-Length": body ? Buffer.byteLength(body) : 0,
					...headers,
				},
			},
			(res) => {
				let data = "";
				res.on("data", (chunk) => {
					data += chunk.toString();
				});
				res.on("end", () => {
					resolve({
						status: res.statusCode ?? 0,
						body: data,
						headers: Object.fromEntries(
							Object.entries(res.headers).map(([key, value]) => [
								key,
								Array.isArray(value) ? value.join(",") : String(value ?? ""),
							]),
						),
					});
				});
			},
		);
		req.on("error", reject);
		if (body) req.write(body);
		req.end();
	});
}

function relayAuthHeaders(
	extra: Record<string, string | string[]> = {},
): Record<string, string | string[]> {
	return {
		Authorization: `Bearer ${peerBoundToken({ runId: "test-run" })}`,
		...extra,
	};
}

function peerBoundToken(input: { peerAddress?: string; runId: string; now?: Date }): string {
	const secret = process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN;
	if (!secret) throw new Error("missing test relay proxy token secret");
	return mintOpenAiCodexPeerBoundProxyToken({
		secret,
		peerAddress: input.peerAddress ?? "127.0.0.1",
		runId: input.runId,
		now: input.now,
	});
}

function decodePeerBoundTokenPayload(token: string): {
	version: 1;
	tokenScope: "run" | "server";
	runId: string;
	peerAddress: string;
	issuedAt: number;
	expiresAt: number | null;
	nonce: string;
} {
	const [, encodedPayload] = token.split(".");
	if (!encodedPayload) throw new Error("missing token payload");
	return JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
}

function signPeerBoundTokenPayload(payload: unknown, secret: string): string {
	const encodedPayload = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
	const signature = crypto.createHmac("sha256", secret).update(encodedPayload).digest("base64url");
	return `tc-openai-codex-relay-v1.${encodedPayload}.${signature}`;
}

function fakeCodexJwt(accountId: string): string {
	const payload = {
		"https://api.openai.com/auth": {
			chatgpt_account_id: accountId,
		},
	};
	return `header.${Buffer.from(JSON.stringify(payload)).toString("base64url")}.sig`;
}

function restoreEnv(key: keyof typeof ORIGINAL_ENV): void {
	const value = ORIGINAL_ENV[key];
	if (value === undefined) {
		delete process.env[key];
	} else {
		process.env[key] = value;
	}
}
