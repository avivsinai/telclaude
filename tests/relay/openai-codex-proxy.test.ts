import crypto from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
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
	TELCLAUDE_CODEX_UPSTREAM: process.env.TELCLAUDE_CODEX_UPSTREAM,
	TELCLAUDE_CODEX_UPSTREAM_ORIGIN: process.env.TELCLAUDE_CODEX_UPSTREAM_ORIGIN,
	TELCLAUDE_CODEX_UPSTREAM_BASE_PATH: process.env.TELCLAUDE_CODEX_UPSTREAM_BASE_PATH,
	TELCLAUDE_FLEET_LLM_VAULT_TARGET: process.env.TELCLAUDE_FLEET_LLM_VAULT_TARGET,
	TELCLAUDE_FLEET_LLM_API_KEY: process.env.TELCLAUDE_FLEET_LLM_API_KEY,
	TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET: process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET,
	TELCLAUDE_FLEET_LLM_FIRST_TOKEN_MS: process.env.TELCLAUDE_FLEET_LLM_FIRST_TOKEN_MS,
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
		// The default upstream is the fleet-llm gateway; pin the ChatGPT Codex
		// upstream for the OAuth-path tests below. The gateway suite unsets it.
		process.env.TELCLAUDE_CODEX_UPSTREAM = "chatgpt";
		delete process.env.TELCLAUDE_FLEET_LLM_API_KEY;
		delete process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET;
		delete process.env.TELCLAUDE_FLEET_LLM_FIRST_TOKEN_MS;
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
		restoreEnv("TELCLAUDE_CODEX_UPSTREAM");
		restoreEnv("TELCLAUDE_CODEX_UPSTREAM_ORIGIN");
		restoreEnv("TELCLAUDE_CODEX_UPSTREAM_BASE_PATH");
		restoreEnv("TELCLAUDE_FLEET_LLM_VAULT_TARGET");
		restoreEnv("TELCLAUDE_FLEET_LLM_API_KEY");
		restoreEnv("TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET");
		restoreEnv("TELCLAUDE_FLEET_LLM_FIRST_TOKEN_MS");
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
					message === "proxying Codex-shaped request to configured upstream" &&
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
					message === "proxying Codex-shaped request to configured upstream" &&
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
				lane: "hermes",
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
			).toMatchObject({ ok: true, runId: payload.runId, tokenScope, lane: "hermes" });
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

	describe("fleet-llm gateway upstream (default)", () => {
		beforeEach(() => {
			delete process.env.TELCLAUDE_CODEX_UPSTREAM;
			vaultClientMock.getSecret.mockResolvedValue({
				type: "get-secret",
				ok: true,
				value: "gateway-client-key",
			});
		});

		it("defaults to the fleet gateway with the vault bearer key and no ChatGPT headers", async () => {
			const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				expect(String(input)).toBe(
					"https://william.tailf815c1.ts.net/v1/fleet-llm/v1/models",
				);
				const headers = new Headers(init?.headers);
				expect(headers.get("authorization")).toBe("Bearer gateway-client-key");
				expect(headers.get("chatgpt-account-id")).toBeNull();
				expect(headers.get("originator")).toBeNull();
				expect(headers.get("user-agent")).toBeNull();
				return new Response(JSON.stringify({ data: [{ id: "local-qwen4" }] }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			});
			vi.stubGlobal("fetch", fetchSpy);

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(200);
			expect(result.body).toContain("local-qwen4");
			expect(vaultClientMock.getSecret).toHaveBeenCalledWith("fleet-llm-router");
			expect(vaultClientMock.getToken).not.toHaveBeenCalled();
		});

		it("sends only the remaining relay budget and preserves the original bytes", async () => {
			process.env.TELCLAUDE_FLEET_LLM_FIRST_TOKEN_MS = "10000";
			const body = '{ "stream":true, "model":"local-qwen4", "input":"hello" }';
			let now = 5;
			const clock = vi.spyOn(performance, "now").mockImplementation(() => now);
			vaultClientMock.getSecret.mockImplementationOnce(async () => {
				now += 101.25;
				return { type: "get-secret", ok: true, value: "gateway-client-key" };
			});
			const fetchSpy = vi.fn(
				async (_url: RequestInfo | URL, _init?: RequestInit) => new Response("{}"),
			);
			vi.stubGlobal("fetch", fetchSpy);
			try {
				const result = await makeRequest(
					baseUrl,
					"/v1/openai-codex-proxy/responses?trace=1",
					body,
					"POST",
					relayAuthHeaders({ "X-Fleet-First-Token-Ms": ["1", "2"] }, "hermes"),
				);
				expect(result.status).toBe(200);
				const init = fetchSpy.mock.calls[0]?.[1];
				expect(new Headers(init?.headers).get("x-fleet-first-token-ms")).toBe("9898");
				expect(init?.body).toEqual(Buffer.from(body));
			} finally {
				clock.mockRestore();
			}
		});

		it.each([
			["", "hermes", "gateway", "local-qwen4", true],
			["0", "hermes", "gateway", "local-qwen4", true],
			["1e4", "hermes", "gateway", "local-qwen4", true],
			["4294967296", "hermes", "gateway", "local-qwen4", true],
			["10000", "hermes", "gateway", "local-qwen4", false],
			["10000", "hermes", "gateway", "other", true],
			["10000", "cli", "gateway", "local-qwen4", true],
			["10000", "hermes", "chatgpt", "local-qwen4", true],
		] as const)(
			"drops untrusted hints for %s, %s, %s, %s, stream=%s",
			async (budget, lane, mode, model, stream) => {
				process.env.TELCLAUDE_FLEET_LLM_FIRST_TOKEN_MS = budget;
				process.env.TELCLAUDE_CODEX_UPSTREAM = mode;
				const fetchSpy = vi.fn(
					async (_url: RequestInfo | URL, _init?: RequestInit) => new Response("{}"),
				);
				vi.stubGlobal("fetch", fetchSpy);
				const result = await makeRequest(
					baseUrl,
					"/v1/openai-codex-proxy/responses",
					JSON.stringify({ model, stream }),
					"POST",
					relayAuthHeaders({ "X-Fleet-First-Token-Ms": "9" }, lane),
				);
				expect(result.status).toBe(200);
				expect(
					new Headers(fetchSpy.mock.calls[0]?.[1]?.headers).has("x-fleet-first-token-ms"),
				).toBe(false);
			},
		);

		it("maps /responses onto the gateway endpoint and keeps the logical relay proof path", async () => {
			const requestBody = JSON.stringify({ model: "local-qwen4", input: "reply ok" });
			const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				expect(String(input)).toBe(
					"https://william.tailf815c1.ts.net/v1/fleet-llm/v1/responses",
				);
				const headers = new Headers(init?.headers);
				expect(headers.get("authorization")).toBe("Bearer gateway-client-key");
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
				relayAuthHeaders(undefined, "hermes"),
			);
			const proof = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/_telclaude/relay-proof/latest",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(response.status).toBe(200);
			expect(proof.status).toBe(200);
			const parsed = JSON.parse(proof.body) as Record<string, unknown>;
			expect(parsed).toMatchObject({
				method: "POST",
				path: "/backend-api/codex/responses",
				upstreamStatus: 200,
				model: "local-qwen4",
			});
		});

		it("prefers the TELCLAUDE_FLEET_LLM_API_KEY env override over vault", async () => {
			process.env.TELCLAUDE_FLEET_LLM_API_KEY = "env-gateway-key";
			const fetchSpy = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
				const headers = new Headers(init?.headers);
				expect(headers.get("authorization")).toBe("Bearer env-gateway-key");
				return new Response(JSON.stringify({ data: [] }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			});
			vi.stubGlobal("fetch", fetchSpy);

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(200);
			expect(vaultClientMock.getSecret).not.toHaveBeenCalled();
		});

		it("honors gateway origin, base path, and vault target overrides", async () => {
			process.env.TELCLAUDE_CODEX_UPSTREAM_ORIGIN = "https://gateway.example";
			process.env.TELCLAUDE_CODEX_UPSTREAM_BASE_PATH = "/fleet/v2";
			process.env.TELCLAUDE_FLEET_LLM_VAULT_TARGET = "custom-target";
			vaultClientMock.getSecret.mockResolvedValue({
				type: "get-secret",
				ok: true,
				value: "custom-key",
			});
			const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				expect(String(input)).toBe("https://gateway.example/fleet/v2/models");
				const headers = new Headers(init?.headers);
				expect(headers.get("authorization")).toBe("Bearer custom-key");
				return new Response(JSON.stringify({ data: [] }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			});
			vi.stubGlobal("fetch", fetchSpy);

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(200);
			expect(vaultClientMock.getSecret).toHaveBeenCalledWith("custom-target");
		});

		it("fails loud when no gateway credential is provisioned", async () => {
			isVaultAvailableMock.mockResolvedValue(false);
			const fetchSpy = vi.fn();
			vi.stubGlobal("fetch", fetchSpy);

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(500);
			expect(result.body).toContain("fleet-llm gateway credential");
			expect(fetchSpy).not.toHaveBeenCalled();
		});

		it("rejects an invalid gateway origin override before calling upstream", async () => {
			process.env.TELCLAUDE_CODEX_UPSTREAM_ORIGIN = "not-a-url";
			const fetchSpy = vi.fn();
			vi.stubGlobal("fetch", fetchSpy);

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(500);
			expect(result.body).toContain("not configured correctly");
			expect(fetchSpy).not.toHaveBeenCalled();
		});
	});

	describe("lane-scoped upstream selection", () => {
		it("pins the cli lane to the ChatGPT upstream even in gateway mode", async () => {
			delete process.env.TELCLAUDE_CODEX_UPSTREAM;
			const fetchSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
				expect(String(input)).toBe(
					"https://chatgpt.com/backend-api/codex/models?client_version=1.0.0",
				);
				const headers = new Headers(init?.headers);
				expect(headers.get("authorization")).toBe(`Bearer ${DEFAULT_CODEX_ACCESS_TOKEN}`);
				return new Response(JSON.stringify({ data: [] }), {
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
				relayAuthHeaders(undefined, "cli"),
			);

			expect(result.status).toBe(200);
			expect(vaultClientMock.getToken).toHaveBeenCalledWith("openai-codex");
			expect(vaultClientMock.getSecret).not.toHaveBeenCalled();
			expect(
				loggerMock.info.mock.calls.some(
					([meta, message]) =>
						message === "proxying Codex-shaped request to configured upstream" &&
						(meta as { lane?: string; upstreamMode?: string }).lane === "cli" &&
						(meta as { lane?: string; upstreamMode?: string }).upstreamMode === "chatgpt",
				),
			).toBe(true);
		});

		it("keeps the hermes lane on the ChatGPT upstream under the chatgpt opt-in", async () => {
			// Outer beforeEach pins TELCLAUDE_CODEX_UPSTREAM=chatgpt.
			const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
				expect(String(input)).toBe(
					"https://chatgpt.com/backend-api/codex/models?client_version=1.0.0",
				);
				return new Response(JSON.stringify({ data: [] }), {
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
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(200);
			expect(vaultClientMock.getToken).toHaveBeenCalledWith("openai-codex");
			expect(vaultClientMock.getSecret).not.toHaveBeenCalled();
		});

		it("treats lane-less legacy tokens as cli so they never reach the gateway", async () => {
			delete process.env.TELCLAUDE_CODEX_UPSTREAM;
			const secret = process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN;
			if (!secret) throw new Error("missing test relay proxy token secret");
			const legacyToken = signPeerBoundTokenPayload(
				{
					version: 1,
					tokenScope: "run",
					runId: "legacy-run",
					peerAddress: "127.0.0.1",
					issuedAt: Date.now(),
					expiresAt: Date.now() + 300_000,
					nonce: "legacy-nonce",
				},
				secret,
			);
			const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
				expect(String(input)).toBe(
					"https://chatgpt.com/backend-api/codex/models?client_version=1.0.0",
				);
				return new Response(JSON.stringify({ data: [] }), {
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
				{ Authorization: `Bearer ${legacyToken}` },
			);

			expect(result.status).toBe(200);
			expect(vaultClientMock.getSecret).not.toHaveBeenCalled();
		});
	});

	describe("fleet-llm gateway Unix socket transport", () => {
		let socketDir = "";
		let socketPath = "";
		let upstreamServer: net.Server | null = null;
		let upstreamRequests: Array<{
			method: string;
			path: string;
			authorization: string | null;
			firstTokenMs?: string;
		}> = [];

		function startSocketGateway(): Promise<void> {
			upstreamServer = net.createServer((socket) => {
				let buffer = "";
				let responded = false;
				socket.on("data", (chunk) => {
					buffer += chunk.toString();
					if (responded) return;
					const headerEnd = buffer.indexOf("\r\n\r\n");
					if (headerEnd === -1) return;
					const head = buffer.slice(0, headerEnd);
					const contentLength = Number(
						head
							.split("\r\n")
							.map((line) => line.split(": "))
							.find(([name]) => name.toLowerCase() === "content-length")?.[1] ?? 0,
					);
					const needed = headerEnd + 4 + (Number.isFinite(contentLength) ? contentLength : 0);
					if (buffer.length < needed) return;
					responded = true;
					const [requestLine, ...headerLines] = head.split("\r\n");
					const [method, requestPath] = (requestLine ?? "").split(" ");
					const authorization =
						headerLines
							.map((line) => line.split(": "))
							.find(([name]) => name.toLowerCase() === "authorization")?.[1] ?? null;
					upstreamRequests.push({
						method: method ?? "",
						path: requestPath ?? "",
						authorization,
						firstTokenMs: headerLines
							.find((line) => /^x-fleet-first-token-ms:/i.test(line))
							?.split(": ")[1],
					});
					const body = JSON.stringify({ data: [{ id: "local-qwen4" }] });
					socket.end(
						`HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n` +
							`content-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n\r\n${body}`,
					);
				});
			});
			return new Promise((resolve, reject) => {
				upstreamServer?.once("error", reject);
				upstreamServer?.listen(socketPath, () => resolve());
			});
		}

		beforeEach(async () => {
			delete process.env.TELCLAUDE_CODEX_UPSTREAM;
			vaultClientMock.getSecret.mockResolvedValue({
				type: "get-secret",
				ok: true,
				value: "gateway-client-key",
			});
			socketDir = mkdtempSync(path.join(os.tmpdir(), "telclaude-gw-sock-"));
			socketPath = path.join(socketDir, "gateway.sock");
			upstreamRequests = [];
			await startSocketGateway();
		});

		afterEach(async () => {
			resetOpenAiCodexProxyState();
			if (upstreamServer) {
				await new Promise<void>((resolve) => {
					upstreamServer?.close(() => resolve());
				});
				upstreamServer = null;
			}
			rmSync(socketDir, { recursive: true, force: true });
			delete process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET;
		});

		it("dials the configured socket with the fixed /v1 base path and vault bearer", async () => {
			process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET = socketPath;

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(200);
			expect(result.body).toContain("local-qwen4");
			expect(upstreamRequests).toHaveLength(1);
			expect(upstreamRequests[0]).toMatchObject({
				method: "GET",
				path: "/v1/models",
				authorization: "Bearer gateway-client-key",
			});
			expect(vaultClientMock.getSecret).toHaveBeenCalledWith("fleet-llm-router");
			expect(vaultClientMock.getToken).not.toHaveBeenCalled();
		});

		it("sends the operator hint over the gateway socket only for generation", async () => {
			process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET = socketPath;
			process.env.TELCLAUDE_FLEET_LLM_FIRST_TOKEN_MS = "10000";
			const headers = relayAuthHeaders({ "X-Fleet-First-Token-Ms": "120000" }, "hermes");
			const prefix = "/v1/openai-codex-proxy";
			await makeRequest(baseUrl, `${prefix}/models`, undefined, "GET", headers);
			const body = JSON.stringify({ model: "local-qwen4", stream: true });
			await makeRequest(baseUrl, `${prefix}/responses`, body, "POST", headers);
			expect(upstreamRequests).toHaveLength(2);
			expect(upstreamRequests[0]?.firstTokenMs).toBeUndefined();
			const ms = Number(upstreamRequests[1]?.firstTokenMs);
			expect(ms).toBeGreaterThan(0);
			expect(ms).toBeLessThanOrEqual(10000);
		});

		it("fails closed when the configured socket is missing, without any upstream call", async () => {
			const missingPath = path.join(socketDir, "absent.sock");
			process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET = missingPath;
			const fetchSpy = vi.fn(async () => {
				throw new Error("fetch must not be called when the socket is missing");
			});
			vi.stubGlobal("fetch", fetchSpy);

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(500);
			expect(fetchSpy).not.toHaveBeenCalled();
			expect(upstreamRequests).toHaveLength(0);
			expect(
				loggerMock.error.mock.calls.some(([meta]) =>
					String((meta as { error?: string }).error ?? "").includes("socket not found"),
				),
			).toBe(true);
		});

		it("fails closed (502) when the configured path is a regular file, not a socket", async () => {
			const filePath = path.join(socketDir, "regular-file");
			writeFileSync(filePath, "not a socket", "utf8");
			process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET = filePath;

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			// existsSync passes but the connect fails; the request must fail
			// closed — never fall back to the (sandbox-blocked) HTTPS origin.
			expect(result.status).toBe(502);
			expect(upstreamRequests).toHaveLength(0);
		});

		it("keeps the cli lane on the ChatGPT upstream even with the socket configured", async () => {
			process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET = socketPath;
			const fetchSpy = vi.fn(async (input: RequestInfo | URL) => {
				expect(String(input)).toBe(
					"https://chatgpt.com/backend-api/codex/models?client_version=1.0.0",
				);
				return new Response(JSON.stringify({ data: [] }), {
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
				relayAuthHeaders(undefined, "cli"),
			);

			expect(result.status).toBe(200);
			expect(fetchSpy).toHaveBeenCalledTimes(1);
			expect(upstreamRequests).toHaveLength(0);
		});

		it("still rejects an http:// network origin when the socket is unset", async () => {
			delete process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET;
			process.env.TELCLAUDE_CODEX_UPSTREAM_ORIGIN = "http://gateway.example";
			const fetchSpy = vi.fn(async () => {
				throw new Error("fetch must not be called for an invalid origin");
			});
			vi.stubGlobal("fetch", fetchSpy);

			const result = await makeRequest(
				baseUrl,
				"/v1/openai-codex-proxy/models",
				undefined,
				"GET",
				relayAuthHeaders(undefined, "hermes"),
			);

			expect(result.status).toBe(500);
			expect(fetchSpy).not.toHaveBeenCalled();
			expect(upstreamRequests).toHaveLength(0);
		});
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
	lane: "hermes" | "cli" = "cli",
): Record<string, string | string[]> {
	return {
		Authorization: `Bearer ${peerBoundToken({ runId: "test-run", lane })}`,
		...extra,
	};
}

function peerBoundToken(input: {
	peerAddress?: string;
	runId: string;
	lane?: "hermes" | "cli";
	now?: Date;
}): string {
	const secret = process.env.TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN;
	if (!secret) throw new Error("missing test relay proxy token secret");
	return mintOpenAiCodexPeerBoundProxyToken({
		secret,
		peerAddress: input.peerAddress ?? "127.0.0.1",
		runId: input.runId,
		lane: input.lane,
		now: input.now,
	});
}

function decodePeerBoundTokenPayload(token: string): {
	version: 1;
	lane: "hermes" | "cli";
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
