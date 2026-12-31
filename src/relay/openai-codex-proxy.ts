import crypto from "node:crypto";
import { existsSync } from "node:fs";
import type http from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

import { Agent, fetch as undiciFetch } from "undici";

import { getChildLogger } from "../logging.js";
import { getVaultClient, isVaultAvailable } from "../vault-daemon/client.js";
import {
	extractOpenAiCodexRelayProofToken,
	OPENAI_CODEX_RELAY_PROOF_SCHEMA_VERSION,
	OPENAI_CODEX_RELAY_PROOF_SOURCE,
	OPENAI_CODEX_RESPONSES_PATH,
	type OpenAiCodexRelayProof,
	openAiCodexRelayProofTokenSha256,
	signOpenAiCodexRelayProof,
} from "./openai-codex-relay-proof.js";
import {
	filterRequestHeaders,
	forwardResponseHeaders,
	readBoundedErrorBody,
	scrubReflectedSecrets,
} from "./proxy-headers.js";
import { SlidingWindowRateLimiter } from "./shared-rate-limiter.js";

const logger = getChildLogger({ module: "openai-codex-proxy" });

export const PROXY_PREFIX = "/v1/openai-codex-proxy";
const PROXY_PROOF_LATEST_PATH = `${PROXY_PREFIX}/_telclaude/relay-proof/latest`;
export const PROXY_MINT_TOKEN_PATH = `${PROXY_PREFIX}/_telclaude/mint-token`;
const PEER_BOUND_PROXY_TOKEN_PREFIX = "tc-openai-codex-relay-v1";
export const OPENAI_CODEX_CONTAINED_RELAY_TOKEN_TTL_MS = 5 * 60_000;
// Upper bound for an agent-requested per-job codex relay token TTL. The agent
// requests a TTL that covers its whole work-unit (so the bearer can't expire
// mid-run); we clamp it so a token never long-outlives the job that needs it.
export const OPENAI_CODEX_RELAY_TOKEN_MAX_TTL_MS = 15 * 60_000;
// Logical Codex wire-protocol identifiers. They name the protocol surface the
// contained runtime speaks to the relay; they are NOT upstream URLs.
const CODEX_ORIGIN = "https://chatgpt.com";
const CODEX_BASE_PATH = "/backend-api/codex";
const CODEX_VAULT_TARGET = process.env.TELCLAUDE_OPENAI_CODEX_VAULT_TARGET ?? "openai-codex";

// Upstream inference selection. The contained Hermes runtime always talks to
// this proxy; the mode decides where the proxy forwards. "gateway" (default)
// forwards to the homelab fleet-llm gateway; "chatgpt" (opt-in via
// TELCLAUDE_CODEX_UPSTREAM=chatgpt) keeps the original ChatGPT Codex upstream
// (vault OAuth credential + Cloudflare hints) for operators who still run it.
export type CodexUpstreamMode = "gateway" | "chatgpt";

// Proxy lane. The mint routes are the only trustworthy lane signal: the
// bootstrap mint (contained Hermes runtimes) stamps "hermes", the agent-lane
// mint (codex CLI work units) stamps "cli". Upstream selection is lane-scoped:
// only the hermes lane may reach the fleet gateway; the cli lane always stays
// on the ChatGPT Codex upstream, the only upstream that serves gpt models.
export type CodexProxyLane = "hermes" | "cli";

// Fleet-llm gateway defaults. The gateway is served over Tailscale Serve:
// william maps /v1/fleet-llm/* to the router and strips the prefix, so the
// base path carries the Serve prefix plus the router's /v1 namespace and the
// logical /models and /responses suffixes map onto
// /v1/fleet-llm/v1/models and /v1/fleet-llm/v1/responses.
const FLEET_GATEWAY_DEFAULT_ORIGIN = "https://william.tailf815c1.ts.net";
const FLEET_GATEWAY_DEFAULT_BASE_PATH = "/v1/fleet-llm/v1";
const FLEET_GATEWAY_DEFAULT_VAULT_TARGET = "fleet-llm-router";

// Gateway-only Unix socket transport (william: fleet-llm-gateway-relay.socket).
// The relay sandbox firewall blocks CGNAT/RFC1918 egress by design, so the
// tailnet-served gateway is unreachable from this container; the host exposes a
// root-owned, group-writable Unix socket that systemd-socket-proxyd forwards to
// the loopback-only gateway. When TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET is set the
// proxy dials that socket instead of a network origin. The URL origin is a
// placeholder that is never dialed (the undici Agent connects via socketPath);
// the .invalid TLD guarantees a DNS failure if the dispatcher is ever bypassed.
// The gateway serves /v1/* directly on this path (no Tailscale Serve prefix to
// strip), so the base path is fixed.
const FLEET_GATEWAY_SOCKET_ORIGIN = "http://fleet-llm-gateway.invalid";
const FLEET_GATEWAY_SOCKET_BASE_PATH = "/v1";

type CodexUpstreamConfig = {
	mode: CodexUpstreamMode;
	/** Upstream origin (https, host only — never extended by the request path). */
	origin: string;
	/** Path prefix prepended to the logical /models|/responses suffix. */
	prefixPath: string;
	/** Vault target holding the upstream credential. */
	vaultTarget: string;
	/** Unix socket path for the gateway-only transport; unset = network origin. */
	socketPath?: string;
};

function codexUpstreamConfig(lane: CodexProxyLane): CodexUpstreamConfig {
	// The cli lane (codex CLI work units) keeps the original ChatGPT Codex
	// upstream regardless of TELCLAUDE_CODEX_UPSTREAM: the gateway serves the
	// qwen lane only, so explicit CLI models would 404 as unknown models.
	if (lane === "cli") {
		return chatgptCodexUpstreamConfig();
	}
	if (process.env.TELCLAUDE_CODEX_UPSTREAM === "chatgpt") {
		return chatgptCodexUpstreamConfig();
	}
	return fleetGatewayUpstreamConfig();
}

function chatgptCodexUpstreamConfig(): CodexUpstreamConfig {
	return {
		mode: "chatgpt",
		origin: CODEX_ORIGIN,
		prefixPath: CODEX_BASE_PATH,
		vaultTarget: CODEX_VAULT_TARGET,
	};
}

function fleetGatewayUpstreamConfig(): CodexUpstreamConfig {
	// `||` not `??`: compose passes empty strings for unset vars.
	const origin = (
		process.env.TELCLAUDE_CODEX_UPSTREAM_ORIGIN || FLEET_GATEWAY_DEFAULT_ORIGIN
	).trim();
	const basePath = (
		process.env.TELCLAUDE_CODEX_UPSTREAM_BASE_PATH || FLEET_GATEWAY_DEFAULT_BASE_PATH
	).trim();
	const vaultTarget =
		(process.env.TELCLAUDE_FLEET_LLM_VAULT_TARGET ?? "").trim() ||
		FLEET_GATEWAY_DEFAULT_VAULT_TARGET;
	// `||` not `??`: compose passes empty strings for unset vars.
	const socketPath = (process.env.TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET || "").trim();
	if (socketPath) {
		// Fail closed on a missing socket: never silently fall back to the
		// (sandbox-blocked) network origin.
		if (!existsSync(socketPath)) {
			throw new Error(
				`invalid TELCLAUDE_FLEET_LLM_GATEWAY_SOCKET: socket not found: ${socketPath}`,
			);
		}
		return {
			mode: "gateway",
			origin: FLEET_GATEWAY_SOCKET_ORIGIN,
			prefixPath: FLEET_GATEWAY_SOCKET_BASE_PATH,
			vaultTarget,
			socketPath,
		};
	}
	let parsed: URL;
	try {
		parsed = new URL(origin);
	} catch {
		throw new Error("invalid TELCLAUDE_CODEX_UPSTREAM_ORIGIN: not a URL");
	}
	if (
		parsed.protocol !== "https:" ||
		parsed.pathname !== "/" ||
		parsed.username ||
		parsed.password
	) {
		throw new Error(
			"invalid TELCLAUDE_CODEX_UPSTREAM_ORIGIN: expected an https origin without a path",
		);
	}
	if (!basePath.startsWith("/") || basePath.includes("..") || basePath.includes("//")) {
		throw new Error("invalid TELCLAUDE_CODEX_UPSTREAM_BASE_PATH: expected an absolute path");
	}
	return {
		mode: "gateway",
		origin: `https://${parsed.host}`,
		prefixPath: basePath.replace(/\/+$/, ""),
		vaultTarget,
	};
}

// One undici Agent per gateway socket path, reused across requests so the
// connection pool survives; cleared by resetOpenAiCodexProxyState() in tests.
const gatewaySocketAgents = new Map<string, Agent>();

function gatewaySocketDispatcher(socketPath: string): Agent {
	let agent = gatewaySocketAgents.get(socketPath);
	if (!agent) {
		agent = new Agent({ connect: { socketPath } });
		gatewaySocketAgents.set(socketPath, agent);
	}
	return agent;
}

const PROXY_TOKEN_ENV = "TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN";
const HERMES_MCP_RELAY_TOKEN_ENV = "TELCLAUDE_HERMES_MCP_RELAY_TOKEN";
const HERMES_ALLOWED_PEERS_ENV = "TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS";
const FIRST_TOKEN_HEADER = "x-fleet-first-token-ms";
const RATE_LIMIT_PER_MINUTE = Number(process.env.TELCLAUDE_OPENAI_CODEX_PROXY_RPM ?? 120);
const UPSTREAM_HEADERS_TIMEOUT_MS = Number(
	process.env.TELCLAUDE_OPENAI_CODEX_PROXY_HEADERS_TIMEOUT_MS ?? 60_000,
);
const UPSTREAM_STREAM_IDLE_TIMEOUT_MS = Number(
	process.env.TELCLAUDE_OPENAI_CODEX_PROXY_IDLE_TIMEOUT_MS ?? 120_000,
);
const MAX_MINT_REQUEST_BODY_BYTES = 4096;
const MODEL_RELAY_OBSERVED_PEER_HEADER = "x-telclaude-model-relay-observed-peer-address";
const RAW_MODEL_PROVIDER_CREDENTIAL_PATTERN =
	/\b(?:sk-ant|sk-proj|sk-[A-Za-z0-9])[A-Za-z0-9_-]{8,}\b/;
const CODEX_ALLOWED_REQUESTS = [
	{ method: "GET", path: `${CODEX_BASE_PATH}/models` },
	{ method: "POST", path: `${CODEX_BASE_PATH}/responses` },
] as const;
const MAX_CODEX_REQUEST_BODY_BYTES = Number(
	process.env.TELCLAUDE_OPENAI_CODEX_PROXY_BODY_LIMIT ?? 1_000_000,
);
export type OpenAiCodexPeerBoundProxyTokenScope = "run" | "server";

type CodexRelayProof = OpenAiCodexRelayProof;

type AuthHeader = {
	name: string;
	value: string;
	source: string;
	extraHeaders?: Record<string, string>;
};
type RelayOwnedCodexCredential = {
	accessToken: string;
	source: "vault-oauth2-refreshable";
};
type PeerBoundProxyTokenPayload = {
	readonly version: 1;
	readonly lane: CodexProxyLane;
	readonly tokenScope: OpenAiCodexPeerBoundProxyTokenScope;
	readonly runId: string;
	readonly peerAddress: string;
	readonly issuedAt: number;
	readonly expiresAt: number | null;
	// Uniqueness-only marker. Replay protection comes from peer binding plus expiry on run tokens.
	readonly nonce: string;
};

const rateLimiter = new SlidingWindowRateLimiter();
const latestResponseProofByPeer = new Map<string, CodexRelayProof>();

export function isOpenAiCodexProxyRequest(url: string): boolean {
	return url === PROXY_PREFIX || url.startsWith(`${PROXY_PREFIX}/`);
}

export function resetOpenAiCodexProxyState(): void {
	rateLimiter.stopCleanup();
	latestResponseProofByPeer.clear();
	for (const agent of gatewaySocketAgents.values()) {
		void agent.close();
	}
	gatewaySocketAgents.clear();
}

export async function handleOpenAiCodexProxyRequest(
	req: http.IncomingMessage,
	res: http.ServerResponse,
): Promise<void> {
	const startedAt = performance.now();
	rateLimiter.startCleanup();

	const remoteAddress = normalizeRemoteAddress(req.socket.remoteAddress ?? null);
	const observedPeerAddress = normalizeObservedPeerAddress(remoteAddress);
	if (observedPeerAddress) {
		res.setHeader(MODEL_RELAY_OBSERVED_PEER_HEADER, observedPeerAddress);
	}

	if (!isOpenAiCodexProxyAllowedClientAddress(remoteAddress)) {
		logger.warn({ remoteAddress }, "[openai-codex-proxy] blocked non-private client");
		writeJson(res, 403, { error: "Forbidden." });
		return;
	}

	if (RATE_LIMIT_PER_MINUTE > 0 && remoteAddress) {
		if (!rateLimiter.check(remoteAddress, RATE_LIMIT_PER_MINUTE)) {
			writeJson(res, 429, { error: "Rate limited." });
			return;
		}
	}

	// Bootstrap mint endpoint for contained Hermes runtimes: authenticates with
	// TELCLAUDE_HERMES_MCP_RELAY_TOKEN + peer IP allowlist so Hermes containers
	// NEVER hold the TELCLAUDE_OPENAI_CODEX_PROXY_TOKEN HMAC master secret.
	const requestPath = (req.url ?? "").split("?")[0] ?? "";
	if (requestPath === PROXY_MINT_TOKEN_PATH) {
		await handleHermesBootstrapTokenMint(req, res, observedPeerAddress);
		return;
	}

	const proxyToken = process.env[PROXY_TOKEN_ENV];
	if (!proxyToken) {
		logger.warn("[openai-codex-proxy] missing relay proxy token");
		writeJson(res, 500, { error: "Proxy token not configured." });
		return;
	}

	const incomingToken = extractProxyToken(req);
	const tokenVerification = verifyOpenAiCodexPeerBoundProxyToken(incomingToken, {
		secret: proxyToken,
		peerAddress: observedPeerAddress,
	});
	if (!tokenVerification.ok) {
		const authType = req.headers.authorization
			? "bearer"
			: req.headers["x-api-key"]
				? "x-api-key"
				: "none";
		logger.warn(
			{
				remoteAddress,
				method: req.method,
				url: req.url,
				authType,
				reason: tokenVerification.reason,
			},
			"[openai-codex-proxy] invalid proxy token",
		);
		writeJson(res, 401, { error: "Unauthorized." });
		return;
	}

	if (req.url === PROXY_PROOF_LATEST_PATH) {
		handleRelayProofRequest(req, res, observedPeerAddress);
		return;
	}

	const normalizedPath = normalizeCodexProxyPath(req.url ?? "");
	if (!normalizedPath) {
		writeJson(res, 400, { error: "Invalid OpenAI Codex API path." });
		return;
	}

	const method = (req.method ?? "POST").toUpperCase();
	if (!isAllowedCodexProxyRequest(method, normalizedPath)) {
		logger.warn(
			{ remoteAddress, method, path: normalizedPath },
			"[openai-codex-proxy] blocked unapproved Codex API request",
		);
		writeJson(res, 403, { error: "OpenAI Codex API path is not allowed." });
		return;
	}

	let upstreamConfig: CodexUpstreamConfig;
	try {
		upstreamConfig = codexUpstreamConfig(tokenVerification.lane);
	} catch (error) {
		logger.error({ error: String(error) }, "[openai-codex-proxy] invalid upstream configuration");
		writeJson(res, 500, { error: "Codex upstream is not configured correctly." });
		return;
	}

	const authHeader = await buildAuthHeader(upstreamConfig);
	if (!authHeader) {
		if (upstreamConfig.mode === "gateway") {
			logger.warn("[openai-codex-proxy] no fleet-llm gateway credential provisioned");
			writeJson(res, 500, {
				error: `no fleet-llm gateway credential provisioned - set TELCLAUDE_FLEET_LLM_API_KEY or run: telclaude vault add secret ${upstreamConfig.vaultTarget} --token <client key>`,
			});
		} else {
			logger.warn("[openai-codex-proxy] no refreshable Codex OAuth credential provisioned");
			writeJson(res, 500, {
				error: "no refreshable Codex OAuth credential provisioned - run vault import-codex-auth",
			});
		}
		return;
	}

	const targetUrl = `${upstreamConfig.origin}${upstreamConfig.prefixPath}${normalizedPath.slice(CODEX_BASE_PATH.length)}`;
	const headers = sanitizeRequestHeaders(req.headers, authHeader);
	const hasBody = !["GET", "HEAD"].includes(method);
	let requestBody: Buffer | undefined;
	if (hasBody) {
		try {
			requestBody = await readRequestBodyLimited(req, MAX_CODEX_REQUEST_BODY_BYTES);
		} catch (error) {
			logger.warn({ error: String(error) }, "[openai-codex-proxy] request body rejected");
			writeJson(res, 413, { error: "Request body too large." });
			return;
		}
	}

	logger.info(
		{
			method,
			path: normalizedPath,
			lane: tokenVerification.lane,
			upstreamMode: upstreamConfig.mode,
			authSource: authHeader.source,
		},
		"proxying Codex-shaped request to configured upstream",
	);
	const injectedSecret = authHeader.value.replace(/^Bearer\s+/i, "");
	const controller = new AbortController();
	let timedOut = false;
	const headersTimeoutId = setTimeout(() => {
		timedOut = true;
		controller.abort(new Error("Upstream headers timeout"));
	}, UPSTREAM_HEADERS_TIMEOUT_MS);
	headersTimeoutId.unref?.();

	const onClientClose = () => {
		if (!res.writableEnded) {
			controller.abort(new Error("Client disconnected"));
		}
	};
	res.once("close", onClientClose);

	const isGeneration =
		method === "POST" &&
		new URL(normalizedPath, CODEX_ORIGIN).pathname === `${CODEX_BASE_PATH}/responses`;
	const budget =
		isGeneration && tokenVerification.lane === "hermes" && upstreamConfig.mode === "gateway"
			? firstTokenBudgetMs()
			: undefined;
	const metadata = budget && requestBody ? codexRequestMetadata(requestBody) : undefined;
	if (budget && metadata?.localStream) {
		// Include time spent authenticating and buffering. An elapsed target asks
		// for the earliest placement, without cancelling an accepted generation.
		const remaining = Math.floor(budget - (performance.now() - startedAt));
		headers[FIRST_TOKEN_HEADER] = String(Math.max(1, remaining));
	}

	let upstream: Response;
	try {
		// The socket transport pairs undici's Agent with undici's own fetch:
		// Node's bundled fetch speaks the legacy dispatch-handler API and
		// rejects undici 8 dispatchers ("invalid onRequestStart method"), so
		// mixing the two fails before the socket is ever dialed. The network
		// path keeps the global fetch — unchanged behavior when the socket
		// env var is unset.
		const fetchInit: RequestInit = {
			method,
			headers,
			body: requestBody,
			// SECURITY: Never follow redirects on authenticated upstream model calls.
			redirect: "manual",
			signal: controller.signal,
			...(hasBody ? { duplex: "half" } : {}),
		};
		upstream = upstreamConfig.socketPath
			? await undiciFetch(targetUrl, {
					...fetchInit,
					dispatcher: gatewaySocketDispatcher(upstreamConfig.socketPath),
				})
			: await fetch(targetUrl, fetchInit);
	} catch (err) {
		res.off("close", onClientClose);
		logger.warn(
			{ error: scrubReflectedSecrets(String(err), [injectedSecret]) },
			"[openai-codex-proxy] upstream fetch failed",
		);
		if (timedOut) {
			writeJson(res, 504, { error: "Upstream request timed out." });
		} else {
			writeJson(res, 502, { error: "Upstream request failed." });
		}
		return;
	} finally {
		clearTimeout(headersTimeoutId);
	}

	res.statusCode = upstream.status;
	if (isGeneration && observedPeerAddress && requestBody) {
		try {
			latestResponseProofByPeer.set(
				observedPeerAddress,
				buildCodexRelayProof({
					observedPeerAddress,
					upstreamStatus: upstream.status,
					requestBody,
					model: (metadata ?? codexRequestMetadata(requestBody)).model,
				}),
			);
		} catch (error) {
			latestResponseProofByPeer.delete(observedPeerAddress);
			logger.warn(
				{ error: String(error), observedPeerAddress },
				"[openai-codex-proxy] failed to sign relay proof",
			);
		}
	}

	// SECURITY: Scrub reflected credentials from 4xx/5xx error responses before returning to client.
	if (upstream.status >= 400) {
		forwardResponseHeaders(upstream, res, { stripContentLength: true });
		if (observedPeerAddress) {
			res.setHeader(MODEL_RELAY_OBSERVED_PEER_HEADER, observedPeerAddress);
		}
		try {
			const rawBody = await readBoundedErrorBody(upstream);
			const scrubbed = scrubReflectedSecrets(rawBody, [injectedSecret, incomingToken]);
			res.setHeader("Content-Length", Buffer.byteLength(scrubbed));
			res.end(scrubbed);
		} catch (err) {
			logger.warn(
				{ error: String(err) },
				"[openai-codex-proxy] failed reading upstream error body",
			);
			if (!res.headersSent) {
				writeJson(res, 502, { error: "Upstream response failed." });
			} else {
				res.end();
			}
		} finally {
			res.off("close", onClientClose);
		}
		return;
	}

	forwardResponseHeaders(upstream, res);
	if (observedPeerAddress) {
		res.setHeader(MODEL_RELAY_OBSERVED_PEER_HEADER, observedPeerAddress);
	}

	if (!upstream.body) {
		res.off("close", onClientClose);
		res.end();
		return;
	}

	const nodeStream = Readable.fromWeb(upstream.body as import("stream/web").ReadableStream);
	// Idle watchdog: aborts only if the SSE stream stalls completely.
	let idleTimer: ReturnType<typeof setTimeout> | null = null;
	const resetIdleTimer = () => {
		if (idleTimer) clearTimeout(idleTimer);
		if (UPSTREAM_STREAM_IDLE_TIMEOUT_MS > 0 && Number.isFinite(UPSTREAM_STREAM_IDLE_TIMEOUT_MS)) {
			idleTimer = setTimeout(() => {
				controller.abort(new Error("Upstream stream idle timeout"));
				nodeStream.destroy(new Error("Upstream stream idle timeout"));
			}, UPSTREAM_STREAM_IDLE_TIMEOUT_MS);
			idleTimer.unref?.();
		}
	};
	resetIdleTimer();
	nodeStream.on("data", resetIdleTimer);

	try {
		await pipeline(nodeStream, res);
	} catch (err) {
		logger.warn({ error: String(err) }, "[openai-codex-proxy] response stream failed");
		if (!res.headersSent) {
			writeJson(res, 502, { error: "Upstream response failed." });
		} else {
			res.end();
		}
	} finally {
		if (idleTimer) clearTimeout(idleTimer);
		res.off("close", onClientClose);
	}
}

async function handleHermesBootstrapTokenMint(
	req: http.IncomingMessage,
	res: http.ServerResponse,
	observedPeerAddress: string | undefined,
): Promise<void> {
	if (req.method !== "POST") {
		writeJson(res, 405, { error: "Method not allowed." });
		return;
	}
	if (!observedPeerAddress) {
		writeJson(res, 403, { error: "Forbidden." });
		return;
	}
	const allowedPeersRaw = process.env[HERMES_ALLOWED_PEERS_ENV]?.trim();
	if (!allowedPeersRaw) {
		logger.warn(
			{ observedPeerAddress },
			"[openai-codex-proxy] blocked Hermes token mint because TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS is not configured",
		);
		writeJson(res, 403, { error: "Forbidden." });
		return;
	}
	const allowedPeers = new Set(
		allowedPeersRaw
			.split(",")
			.map((entry) => normalizeObservedPeerAddress(entry))
			.filter((entry): entry is string => Boolean(entry)),
	);
	if (allowedPeers.size === 0 || !allowedPeers.has(observedPeerAddress)) {
		logger.warn(
			{ observedPeerAddress },
			"[openai-codex-proxy] blocked Hermes token mint from non-allowlisted peer",
		);
		writeJson(res, 403, { error: "Forbidden." });
		return;
	}

	const expectedMcpToken = process.env[HERMES_MCP_RELAY_TOKEN_ENV]?.trim();
	if (!expectedMcpToken) {
		logger.warn(
			"[openai-codex-proxy] Hermes token mint requested but TELCLAUDE_HERMES_MCP_RELAY_TOKEN is not configured",
		);
		writeJson(res, 500, { error: "Hermes relay token not configured." });
		return;
	}
	const presentedToken = extractBearerToken(req.headers.authorization);
	if (!presentedToken || !constantTimeEqual(presentedToken, expectedMcpToken)) {
		logger.warn(
			{ observedPeerAddress },
			"[openai-codex-proxy] rejected Hermes token mint with invalid relay bearer",
		);
		writeJson(res, 401, { error: "Unauthorized." });
		return;
	}

	const signingSecret = process.env[PROXY_TOKEN_ENV];
	if (!signingSecret) {
		logger.warn(
			"[openai-codex-proxy] Hermes token mint requested but proxy signing secret is not configured",
		);
		writeJson(res, 500, { error: "Codex relay proxy token not configured." });
		return;
	}

	let rawBody: Buffer;
	try {
		rawBody = await readRequestBodyLimited(req, MAX_MINT_REQUEST_BODY_BYTES);
	} catch {
		writeJson(res, 413, { error: "Request body too large." });
		return;
	}

	let parsed: { tokenScope?: unknown; runId?: unknown; ttlMs?: unknown };
	try {
		parsed = JSON.parse(rawBody.toString("utf8") || "{}") as {
			tokenScope?: unknown;
			runId?: unknown;
			ttlMs?: unknown;
		};
	} catch {
		writeJson(res, 400, { error: "Invalid JSON." });
		return;
	}

	const rawScope = parsed.tokenScope ?? "run";
	if (rawScope !== "run" && rawScope !== "server") {
		writeJson(res, 400, { error: "Invalid tokenScope." });
		return;
	}
	const tokenScope: OpenAiCodexPeerBoundProxyTokenScope = rawScope;
	const runId =
		typeof parsed.runId === "string" && parsed.runId.trim()
			? parsed.runId.trim()
			: `hermes-contained-${crypto.randomUUID()}`;

	const ttlMs =
		tokenScope === "server"
			? null
			: Math.min(
					Math.max(
						typeof parsed.ttlMs === "number" && Number.isFinite(parsed.ttlMs)
							? parsed.ttlMs
							: OPENAI_CODEX_CONTAINED_RELAY_TOKEN_TTL_MS,
						60_000,
					),
					OPENAI_CODEX_RELAY_TOKEN_MAX_TTL_MS,
				);

	const token = mintOpenAiCodexPeerBoundProxyToken({
		secret: signingSecret,
		peerAddress: observedPeerAddress,
		runId,
		lane: "hermes",
		tokenScope,
		ttlMs,
	});
	logger.info(
		{ observedPeerAddress, tokenScope, runId },
		"minted peer-bound OpenAI Codex relay token for contained Hermes runtime",
	);
	writeJson(res, 200, {
		token,
		tokenScope,
		peerAddress: observedPeerAddress,
		expiresInMs: ttlMs,
	});
}

function handleRelayProofRequest(
	req: http.IncomingMessage,
	res: http.ServerResponse,
	observedPeerAddress: string | undefined,
): void {
	if (req.method !== "GET") {
		writeJson(res, 405, { error: "Method not allowed." });
		return;
	}
	if (!observedPeerAddress) {
		writeJson(res, 403, { error: "Forbidden." });
		return;
	}
	const proof = latestResponseProofByPeer.get(observedPeerAddress);
	if (!proof) {
		writeJson(res, 404, { error: "No relay proof recorded for peer." });
		return;
	}
	writeJson(res, 200, proof);
}

function buildCodexRelayProof(input: {
	observedPeerAddress: string;
	upstreamStatus: number;
	requestBody: Buffer;
	model: string;
}): CodexRelayProof {
	const proofToken = extractOpenAiCodexRelayProofToken(input.requestBody.toString("utf8"));
	return signOpenAiCodexRelayProof({
		schemaVersion: OPENAI_CODEX_RELAY_PROOF_SCHEMA_VERSION,
		source: OPENAI_CODEX_RELAY_PROOF_SOURCE,
		requestId: crypto.randomUUID(),
		method: "POST",
		path: OPENAI_CODEX_RESPONSES_PATH,
		observedPeerAddress: input.observedPeerAddress,
		upstreamStatus: input.upstreamStatus,
		model: input.model,
		requestBodySha256: `sha256:${crypto
			.createHash("sha256")
			.update(input.requestBody)
			.digest("hex")}`,
		...(proofToken ? { proofTokenSha256: openAiCodexRelayProofTokenSha256(proofToken) } : {}),
		observedAt: new Date().toISOString(),
	});
}

function firstTokenBudgetMs(): number | undefined {
	const raw = process.env.TELCLAUDE_FLEET_LLM_FIRST_TOKEN_MS?.trim();
	if (!raw || !/^[1-9]\d{0,9}$/.test(raw)) return undefined;
	const ms = Number(raw);
	return ms <= 0xffff_ffff ? ms : undefined;
}

function codexRequestMetadata(body: Buffer): { model: string; localStream: boolean } {
	try {
		const parsed = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
		for (const key of ["model", "model_slug", "modelSlug"]) {
			const value = parsed[key];
			if (typeof value === "string" && value.trim()) {
				return {
					model: value.trim(),
					localStream: parsed.model === "local-qwen4" && parsed.stream === true,
				};
			}
		}
	} catch {
		// Keep the proof non-secret and explicit if the body cannot be parsed.
	}
	return { model: "unknown", localStream: false };
}

async function readRequestBodyLimited(
	req: http.IncomingMessage,
	maxBytes: number,
): Promise<Buffer> {
	const chunks: Buffer[] = [];
	let total = 0;
	for await (const chunk of req) {
		const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
		total += buffer.length;
		if (total > maxBytes) {
			throw new Error(`request body exceeded ${maxBytes} bytes`);
		}
		chunks.push(buffer);
	}
	return Buffer.concat(chunks);
}

async function buildAuthHeader(upstream: CodexUpstreamConfig): Promise<AuthHeader | null> {
	if (upstream.mode === "gateway") {
		const credential = await getFleetGatewayCredential(upstream.vaultTarget);
		if (!credential) return null;
		return {
			name: "Authorization",
			value: `Bearer ${credential.value}`,
			source: credential.source,
			// The fleet gateway is a plain OpenAI-compatible API: no ChatGPT
			// account headers and no Cloudflare hints.
		};
	}
	const credential = await getRelayOwnedCodexCredential();
	if (!credential) return null;
	return {
		name: "Authorization",
		value: ["Bearer", credential.accessToken].join(" "),
		source: `relay-codex-${credential.source}`,
		extraHeaders: codexCloudflareHeaders(credential.accessToken),
	};
}

/**
 * Fleet-llm gateway bearer credential. Env first (bootstrap/dev), then the
 * vault "secret" credential at the configured target. Fails loud when neither
 * is provisioned — the gateway mode never falls back to the ChatGPT upstream.
 */
async function getFleetGatewayCredential(vaultTarget: string): Promise<{
	value: string;
	source: string;
} | null> {
	const fromEnv = process.env.TELCLAUDE_FLEET_LLM_API_KEY?.trim();
	if (fromEnv) {
		return { value: fromEnv, source: "env:TELCLAUDE_FLEET_LLM_API_KEY" };
	}
	if (!(await isVaultAvailable())) return null;
	try {
		const secret = await getVaultClient().getSecret(vaultTarget);
		if (!secret.ok) return null;
		const value = secret.value.trim();
		if (!value) return null;
		return { value, source: `vault-secret:${vaultTarget}` };
	} catch (error) {
		logger.warn({ error: String(error) }, "[openai-codex-proxy] vault secret lookup failed");
		return null;
	}
}

async function getRelayOwnedCodexCredential(): Promise<RelayOwnedCodexCredential | null> {
	if (!(await isVaultAvailable())) return null;
	const client = getVaultClient();
	try {
		const token = await client.getToken(CODEX_VAULT_TARGET);
		if (!token.ok) return null;
		const sanitized = sanitizeRelayOwnedCodexAccessToken(
			token.token,
			`vault-token:${CODEX_VAULT_TARGET}`,
		);
		return sanitized ? { accessToken: sanitized, source: "vault-oauth2-refreshable" } : null;
	} catch (error) {
		logger.warn({ error: String(error) }, "[openai-codex-proxy] vault token lookup failed");
		return null;
	}
}

function sanitizeRelayOwnedCodexAccessToken(
	value: string | undefined,
	source: string,
): string | null {
	const trimmed = value?.trim();
	if (!trimmed) return null;
	if (RAW_MODEL_PROVIDER_CREDENTIAL_PATTERN.test(trimmed)) {
		logger.warn({ source }, "[openai-codex-proxy] rejected raw provider-like Codex credential");
		return null;
	}
	return trimmed;
}

function codexCloudflareHeaders(accessToken: string): Record<string, string> {
	const headers: Record<string, string> = {
		"User-Agent": "codex_cli_rs/0.0.0 (Telclaude Relay)",
		originator: "codex_cli_rs",
	};
	const accountId = chatGptAccountId(accessToken);
	if (accountId) headers["ChatGPT-Account-ID"] = accountId;
	return headers;
}

function chatGptAccountId(accessToken: string): string | null {
	try {
		const parts = accessToken.split(".");
		if (parts.length < 2) return null;
		const payload = `${parts[1]}${"=".repeat((4 - ((parts[1]?.length ?? 0) % 4)) % 4)}`;
		const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Record<
			string,
			unknown
		>;
		const authClaims = claims["https://api.openai.com/auth"];
		if (typeof authClaims !== "object" || authClaims === null) return null;
		const accountId = (authClaims as Record<string, unknown>).chatgpt_account_id;
		return typeof accountId === "string" && accountId ? accountId : null;
	} catch {
		return null;
	}
}

function normalizeCodexProxyPath(url: string): string | null {
	const suffix = url.slice(PROXY_PREFIX.length);
	const targetPath = suffix.length === 0 ? "/" : suffix;
	if (
		targetPath.startsWith("http://") ||
		targetPath.startsWith("https://") ||
		targetPath.startsWith("//")
	) {
		return null;
	}
	let decodedPath = targetPath;
	try {
		for (let iteration = 0; iteration < 3; iteration += 1) {
			const nextDecodedPath = decodeURIComponent(decodedPath);
			if (nextDecodedPath === decodedPath) break;
			decodedPath = nextDecodedPath;
		}
	} catch {
		return null;
	}
	if (decodedPath.includes("..") || decodedPath.includes("\\") || decodedPath.includes("://")) {
		return null;
	}
	const normalized = new URL(`${CODEX_BASE_PATH}${targetPath}`, CODEX_ORIGIN);
	if (
		normalized.origin !== CODEX_ORIGIN ||
		!normalized.pathname.startsWith(`${CODEX_BASE_PATH}/`)
	) {
		return null;
	}
	return `${normalized.pathname}${normalized.search}`;
}

function isAllowedCodexProxyRequest(method: string, normalizedPath: string): boolean {
	let pathname: string;
	try {
		pathname = new URL(normalizedPath, CODEX_ORIGIN).pathname;
	} catch {
		return false;
	}
	return CODEX_ALLOWED_REQUESTS.some(
		(allowed) => allowed.method === method && allowed.path === pathname,
	);
}

const CODEX_EXTRA_BLOCKED_HEADERS = new Set([
	FIRST_TOKEN_HEADER,
	"chatgpt-account-id",
	"openai-organization",
	"openai-project",
	"user-agent",
	"originator",
]);

function sanitizeRequestHeaders(headers: http.IncomingHttpHeaders, authHeader: AuthHeader) {
	const filtered = filterRequestHeaders(headers, CODEX_EXTRA_BLOCKED_HEADERS);
	filtered[authHeader.name] = authHeader.value;
	if (authHeader.extraHeaders) {
		for (const [key, value] of Object.entries(authHeader.extraHeaders)) {
			filtered[key] = value;
		}
	}
	return filtered;
}

function extractProxyToken(req: http.IncomingMessage): string | null {
	return (
		extractBearerToken(req.headers.authorization) ??
		singleHeaderValue(req.headers["x-api-key"])?.trim() ??
		null
	);
}

function extractBearerToken(headerValue: string | string[] | undefined): string | null {
	const raw = singleHeaderValue(headerValue);
	if (!raw) return null;
	const trimmed = raw.trim();
	if (trimmed.length < 7) return null;
	if (trimmed.slice(0, 6).toLowerCase() !== "bearer") return null;
	const sep = trimmed.charCodeAt(6);
	if (sep !== 0x20 && sep !== 0x09) return null;
	const token = trimmed.slice(7).trim();
	return token.length > 0 ? token : null;
}

function singleHeaderValue(headerValue: string | string[] | undefined): string | null {
	if (!headerValue) return null;
	if (Array.isArray(headerValue)) return null;
	return headerValue;
}

function constantTimeEqual(a: string, b: string): boolean {
	if (a.length !== b.length) return false;
	return crypto.timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function writeJson(res: http.ServerResponse, status: number, payload: unknown): void {
	const body = JSON.stringify(payload);
	res.writeHead(status, {
		"Content-Type": "application/json; charset=utf-8",
		"Content-Length": Buffer.byteLength(body),
	});
	res.end(body);
}

function normalizeRemoteAddress(remoteAddress?: string | null): string | null {
	if (!remoteAddress) return null;
	if (remoteAddress.startsWith("::ffff:")) return remoteAddress.slice("::ffff:".length);
	return remoteAddress;
}

function normalizeObservedPeerAddress(remoteAddress?: string | null): string | undefined {
	const trimmed = remoteAddress?.trim();
	if (!trimmed) return undefined;
	if (trimmed.startsWith("::ffff:")) return trimmed.slice("::ffff:".length);
	if (trimmed === "::1") return "127.0.0.1";
	return trimmed;
}

export function isOpenAiCodexProxyAllowedClientAddress(address: string | null): boolean {
	const normalized = normalizeRemoteAddress(address)?.toLowerCase();
	if (!normalized) return false;
	if (normalized === "127.0.0.1" || normalized === "::1") return true;
	if (normalized.startsWith("10.")) return true;
	if (normalized.startsWith("192.168.")) return true;
	const octets = normalized.split(".");
	if (octets.length === 4) {
		const first = Number.parseInt(octets[0] ?? "", 10);
		const second = Number.parseInt(octets[1] ?? "", 10);
		if (first === 172 && second >= 16 && second <= 31) return true;
	}
	if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true;
	return false;
}

export function mintOpenAiCodexPeerBoundProxyToken(input: {
	readonly secret: string;
	readonly peerAddress: string;
	readonly runId: string;
	// Defaults to "cli": the conservative lane — a token without an explicit
	// hermes lane never reaches the fleet gateway upstream.
	readonly lane?: CodexProxyLane;
	readonly tokenScope?: OpenAiCodexPeerBoundProxyTokenScope;
	readonly now?: Date;
	readonly ttlMs?: number | null;
}): string {
	const now = input.now?.getTime() ?? Date.now();
	const tokenScope = input.tokenScope ?? "run";
	if (tokenScope === "run" && input.ttlMs === null) {
		throw new Error("run-scoped OpenAI Codex relay tokens require a finite TTL");
	}
	const expiresAt =
		input.ttlMs === null || (tokenScope === "server" && input.ttlMs === undefined)
			? null
			: now + (input.ttlMs ?? 60_000);
	const payload: PeerBoundProxyTokenPayload = {
		version: 1,
		lane: input.lane ?? "cli",
		tokenScope,
		runId: input.runId,
		peerAddress: normalizeObservedPeerAddress(input.peerAddress) ?? input.peerAddress,
		issuedAt: now,
		expiresAt,
		nonce: crypto.randomUUID(),
	};
	const encodedPayload = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
	const signature = signPeerBoundProxyToken(encodedPayload, input.secret);
	return `${PEER_BOUND_PROXY_TOKEN_PREFIX}.${encodedPayload}.${signature}`;
}

/**
 * Mint a short-lived, peer-bound Codex relay-proxy token for the calling agent.
 *
 * The relay is the sole holder of the HMAC signing secret (PROXY_TOKEN_ENV); the
 * agent never holds it. The token is bound to THIS request's peer address — the
 * same agent-container IP the proxy will observe on /responses (both the mint
 * route and the proxy run on the relay capabilities server, same port), so the
 * peer binding matches. The caller requests a TTL covering its whole work-unit
 * (so the bearer can't expire mid-run); we clamp it to [1m, MAX].
 *
 * Internal-auth + telegram-scope gating happen in the capabilities request
 * pipeline before this handler runs.
 */
export function handleCodexRelayTokenMint(
	req: http.IncomingMessage,
	res: http.ServerResponse,
	body: string,
): void {
	const secret = process.env[PROXY_TOKEN_ENV];
	if (!secret) {
		logger.warn(
			"[openai-codex-proxy] codex relay token mint requested but proxy token not configured",
		);
		writeJson(res, 500, { error: "Codex relay proxy token not configured." });
		return;
	}
	const peerAddress = normalizeObservedPeerAddress(req.socket.remoteAddress);
	if (!peerAddress) {
		writeJson(res, 400, { error: "Could not determine peer address for token binding." });
		return;
	}
	let parsed: { runId?: unknown; ttlMs?: unknown };
	try {
		parsed = JSON.parse(body || "{}") as { runId?: unknown; ttlMs?: unknown };
	} catch {
		writeJson(res, 400, { error: "Invalid JSON." });
		return;
	}
	const runId = typeof parsed.runId === "string" ? parsed.runId.trim() : "";
	if (!runId) {
		writeJson(res, 400, { error: "runId is required." });
		return;
	}
	const requestedTtl =
		typeof parsed.ttlMs === "number" && Number.isFinite(parsed.ttlMs)
			? parsed.ttlMs
			: OPENAI_CODEX_CONTAINED_RELAY_TOKEN_TTL_MS;
	const ttlMs = Math.min(Math.max(requestedTtl, 60_000), OPENAI_CODEX_RELAY_TOKEN_MAX_TTL_MS);
	const token = mintOpenAiCodexPeerBoundProxyToken({
		secret,
		peerAddress,
		runId,
		lane: "cli",
		tokenScope: "run",
		ttlMs,
	});
	writeJson(res, 200, { token, expiresInMs: ttlMs });
}

export function verifyOpenAiCodexPeerBoundProxyToken(
	token: string | null,
	input: {
		readonly secret: string;
		readonly peerAddress: string | undefined;
		readonly now?: Date;
	},
):
	| {
			ok: true;
			runId: string;
			tokenScope: OpenAiCodexPeerBoundProxyTokenScope;
			lane: CodexProxyLane;
	  }
	| { ok: false; reason: string } {
	if (!token) return { ok: false, reason: "missing token" };
	const parts = token.split(".");
	if (parts.length !== 3 || parts[0] !== PEER_BOUND_PROXY_TOKEN_PREFIX) {
		return { ok: false, reason: "token is not peer-bound" };
	}
	const [, encodedPayload, signature] = parts as [string, string, string];
	const expectedSignature = signPeerBoundProxyToken(encodedPayload, input.secret);
	if (!constantTimeEqual(signature, expectedSignature)) {
		return { ok: false, reason: "signature mismatch" };
	}
	let payload: Partial<PeerBoundProxyTokenPayload>;
	try {
		payload = JSON.parse(
			Buffer.from(encodedPayload, "base64url").toString("utf8"),
		) as Partial<PeerBoundProxyTokenPayload>;
	} catch {
		return { ok: false, reason: "payload is not parseable" };
	}
	if (
		payload.version !== 1 ||
		(payload.tokenScope !== "run" && payload.tokenScope !== "server") ||
		typeof payload.runId !== "string" ||
		!payload.runId.trim() ||
		typeof payload.peerAddress !== "string" ||
		!payload.peerAddress.trim() ||
		typeof payload.issuedAt !== "number" ||
		!Number.isFinite(payload.issuedAt) ||
		!(
			(typeof payload.expiresAt === "number" && Number.isFinite(payload.expiresAt)) ||
			(payload.tokenScope === "server" && payload.expiresAt === null)
		) ||
		typeof payload.nonce !== "string" ||
		!payload.nonce.trim()
	) {
		return { ok: false, reason: "payload is invalid" };
	}
	const observedPeerAddress = normalizeObservedPeerAddress(input.peerAddress);
	if (!observedPeerAddress || payload.peerAddress !== observedPeerAddress) {
		return { ok: false, reason: "peer address mismatch" };
	}
	const now = input.now?.getTime() ?? Date.now();
	if (typeof payload.expiresAt === "number" && payload.expiresAt <= now) {
		return { ok: false, reason: "token expired" };
	}
	if (payload.issuedAt > now + 5_000) return { ok: false, reason: "token issued in the future" };
	// Tokens minted before the lane field existed carry no lane; treat them as
	// "cli" so they never silently reach the fleet gateway upstream.
	const lane: CodexProxyLane = payload.lane === "hermes" ? "hermes" : "cli";
	return { ok: true, runId: payload.runId, tokenScope: payload.tokenScope, lane };
}

function signPeerBoundProxyToken(encodedPayload: string, secret: string): string {
	return crypto.createHmac("sha256", secret).update(encodedPayload).digest("base64url");
}
