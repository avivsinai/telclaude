import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

import { type Api, Bot } from "grammy";
import JSON5 from "json5";
import {
	collectProviderDoctorResults,
	type ProviderConfigInput,
	removeConfiguredProvider,
	upsertConfiguredProvider,
	upsertProviderPrivateEndpoint,
} from "../commands/providers.js";
import { loadConfig, resetConfigCache } from "../config/config.js";
import { resolveConfigPath, resolveRuntimeConfigPath } from "../config/path.js";
import { getOperatorProfile } from "../config/profiles.js";
import { getChatActiveProfileId } from "../config/sessions.js";
import { readEnv } from "../env.js";
import { readHermesPrivateRuntimeEffectiveState } from "../hermes/private-runtime-control.js";
import {
	buildInternalResponseProof,
	type InternalAuthScope,
	isInternalAuthScope,
	verifyInternalAuth,
} from "../internal-auth.js";
import { getChildLogger } from "../logging.js";
import { getMediaInboxDirSync, getMediaOutboxDirSync } from "../media/store.js";
import {
	handleMemoryPropose,
	handleMemoryQuarantine,
	handleMemorySnapshot,
	parseSnapshotBody,
	parseSnapshotQuery,
} from "../memory/rpc.js";
import { isTelegramMemorySource, telegramMemorySource } from "../memory/source.js";
import type { MemoryEntryInput } from "../memory/store.js";
import type { MemorySource, TrustLevel } from "../memory/types.js";
import {
	clearProviderSkillState,
	getCachedSchemaMarkdown,
	refreshExternalProviderSkill,
} from "../providers/provider-skill.js";
import {
	validateProviderBaseUrl,
	validateProviderBaseUrlInput,
} from "../providers/provider-validation.js";
import { getSandboxMode } from "../sandbox/index.js";
import { cachedDNSLookup, isNonOverridableBlock, isPrivateIP } from "../sandbox/network-proxy.js";
import { filterOutput } from "../security/output-filter.js";
import { generateImage } from "../services/image-generation.js";
import { getMultimediaRateLimiter } from "../services/multimedia-rate-limit.js";
import { summarizeUrl } from "../services/summarize.js";
import { transcribeAudio } from "../services/transcription.js";
import { textToSpeech } from "../services/tts.js";
import {
	createSocialClient,
	handleSocialHeartbeat,
	type SocialHeartbeatPayload,
} from "../social/index.js";
import { validateAttachmentRef } from "../storage/attachment-refs.js";
import { buildRuntimeSnapshot } from "../system-metadata.js";
import { sendAdminAlert } from "../telegram/admin-alert.js";
import { sendApprovalScopeCard } from "../telegram/cards/create-helpers.js";
import { initCardSystem } from "../telegram/cards/init.js";
import { handleAnthropicProxyRequest, isAnthropicProxyRequest } from "./anthropic-proxy.js";
import { buildAttachmentFilename, ensureDocumentsDir } from "./attachment-helpers.js";
import { mintGitProxyToken } from "./git-proxy-auth.js";
import { resolveGitProxyTokenPolicy } from "./git-proxy-policy.js";
import {
	handleCodexRelayTokenMint,
	handleOpenAiCodexProxyRequest,
	isOpenAiCodexProxyRequest,
} from "./openai-codex-proxy.js";
import { type ProviderProxyRequest, proxyProviderRequest } from "./provider-proxy.js";
import {
	handleTailscaleBrokerRequest,
	isBrokerRequestPath,
	type TailscaleBrokerOptions,
} from "./tailscale-broker.js";
import {
	handleTokenExchange,
	handleTokenRefresh,
	isScopeAutoStrict,
	isTokenManagerActive,
	verifyTokenLocally,
} from "./token-manager.js";
import {
	handleWhatsAppInboundBridgePost,
	WHATSAPP_INBOUND_BRIDGE_PATH,
	WHATSAPP_INBOUND_SIGNATURE_HEADER,
	type WhatsAppInboundBridgeHttpOptions,
} from "./whatsapp-inbound-http.js";

const logger = getChildLogger({ module: "relay-capabilities" });
const PROVIDER_ID_PATTERN = /^[a-z0-9][a-z0-9-]*$/;

type RelayProvidersPayload = {
	ok: true;
	providers: Array<{
		id: string;
		baseUrl: string;
		services: string[];
		description?: string;
	}>;
	schemaMarkdown?: string;
	providersEpoch: string;
};

function isOperatorScope(scope: InternalAuthScope): boolean {
	return scope === "operator";
}

function validateProviderId(providerId: string): string {
	const trimmed = providerId.trim();
	if (!PROVIDER_ID_PATTERN.test(trimmed)) {
		throw new Error("Provider id must use lowercase letters, digits, and hyphens only.");
	}
	return trimmed;
}

function readConfigFile(): Record<string, unknown> {
	const configPath = resolveConfigPath();
	const runtimePath = resolveRuntimeConfigPath(configPath);
	try {
		const policy = JSON5.parse(fs.readFileSync(configPath, "utf8")) as Record<string, unknown>;
		try {
			const runtime = JSON5.parse(fs.readFileSync(runtimePath, "utf8")) as Record<string, unknown>;
			return deepMerge(policy, runtime);
		} catch {
			return policy;
		}
	} catch {
		try {
			return JSON5.parse(fs.readFileSync(runtimePath, "utf8")) as Record<string, unknown>;
		} catch {
			return {};
		}
	}
}

function writeConfigFile(config: Record<string, unknown>): void {
	const configPath = resolveRuntimeConfigPath(resolveConfigPath());
	const tmpPath = `${configPath}.tmp.${process.pid}`;
	fs.writeFileSync(tmpPath, JSON.stringify(config, null, 2), "utf8");
	fs.renameSync(tmpPath, configPath);
	resetConfigCache();
}

function deepMerge(
	target: Record<string, unknown>,
	source: Record<string, unknown>,
): Record<string, unknown> {
	const result = { ...target };
	for (const key of Object.keys(source)) {
		const tVal = target[key];
		const sVal = source[key];
		if (isPlainObject(tVal) && isPlainObject(sVal)) {
			result[key] = deepMerge(tVal as Record<string, unknown>, sVal as Record<string, unknown>);
		} else {
			result[key] = sVal;
		}
	}
	return result;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function buildProvidersEpoch(
	providers: RelayProvidersPayload["providers"],
	schemaMarkdown?: string,
): string {
	return crypto
		.createHash("sha256")
		.update(JSON.stringify({ providers, schemaMarkdown: schemaMarkdown ?? null }))
		.digest("hex");
}

function getConfiguredProvidersPayload(): RelayProvidersPayload {
	const config = loadConfig();
	const providers = (config.providers ?? []).map((provider) => ({
		id: provider.id,
		baseUrl: provider.baseUrl,
		services: provider.services,
		description: provider.description,
	}));
	const schemaMarkdown = getCachedSchemaMarkdown() ?? undefined;
	return {
		ok: true,
		providers,
		schemaMarkdown,
		providersEpoch: buildProvidersEpoch(providers, schemaMarkdown),
	};
}

async function getConfiguredProvidersPayloadForRead(
	scope: InternalAuthScope,
): Promise<RelayProvidersPayload> {
	let payload = getConfiguredProvidersPayload();
	if (isOperatorScope(scope) && payload.providers.length > 0 && !payload.schemaMarkdown) {
		await refreshConfiguredProvidersRuntimeState();
		payload = getConfiguredProvidersPayload();
	}
	return payload;
}

async function refreshConfiguredProvidersRuntimeState(): Promise<void> {
	const providers = loadConfig().providers ?? [];
	if (providers.length === 0) {
		await clearProviderSkillState();
		return;
	}

	await refreshExternalProviderSkill(providers);
}

async function upsertConfiguredProviderRuntime(input: ProviderConfigInput): Promise<{
	payload: RelayProvidersPayload;
	doctorResults: Awaited<ReturnType<typeof collectProviderDoctorResults>>;
}> {
	validateProviderId(input.id);
	await validateProviderBaseUrlInput(input.baseUrl);

	const rawConfig = readConfigFile();
	upsertConfiguredProvider(rawConfig, input);
	upsertProviderPrivateEndpoint(rawConfig, input);
	writeConfigFile(rawConfig);

	await refreshConfiguredProvidersRuntimeState();
	return {
		payload: getConfiguredProvidersPayload(),
		doctorResults: await collectProviderDoctorResults(input.id),
	};
}

async function removeConfiguredProviderRuntime(providerId: string): Promise<
	| {
			ok: true;
			payload: RelayProvidersPayload;
			removedProvider: boolean;
			removedPrivateEndpoint: boolean;
	  }
	| { ok: false; providerId: string }
> {
	const normalizedId = validateProviderId(providerId);
	const configured = loadConfig().providers ?? [];
	if (!configured.some((provider) => provider.id === normalizedId)) {
		return { ok: false, providerId: normalizedId };
	}

	const rawConfig = readConfigFile();
	const removed = removeConfiguredProvider(rawConfig, normalizedId);
	writeConfigFile(rawConfig);
	await refreshConfiguredProvidersRuntimeState();
	return {
		ok: true,
		payload: getConfiguredProvidersPayload(),
		removedProvider: removed.removedProvider,
		removedPrivateEndpoint: removed.removedPrivateEndpoint,
	};
}

// ── Startup Notification Buffer ──────────────────────────────────────────
// Collects relay + agent readiness signals, then sends one consolidated
// Telegram message after a short debounce window.

type StartupEntry = { label: string; version: string; revision: string };
const startupBuffer: StartupEntry[] = [];
let startupFlushTimer: ReturnType<typeof setTimeout> | null = null;
const STARTUP_DEBOUNCE_MS = 8_000;

export function bufferStartupReady(entry: StartupEntry): void {
	startupBuffer.push(entry);
	// Reset debounce on each new entry
	if (startupFlushTimer) clearTimeout(startupFlushTimer);
	startupFlushTimer = setTimeout(flushStartupNotification, STARTUP_DEBOUNCE_MS);
}

function flushStartupNotification(): void {
	startupFlushTimer = null;
	if (startupBuffer.length === 0) return;
	const entries = startupBuffer.splice(0);
	const lines = entries.map((e) => {
		const rev = e.revision && e.revision !== "unknown" ? ` (${e.revision})` : "";
		return `${e.label}: v${e.version}${rev}`;
	});
	const config = loadConfig();
	sendAdminAlert(
		{
			level: "info",
			title: "telclaude online",
			message: lines.join("\n"),
		},
		{ fallbackChats: config.telegram?.allowedChats },
	).catch((err) => {
		logger.warn({ error: String(err) }, "failed to send startup notification");
	});
}

/**
 * Try to authenticate using a v3 session token header.
 * Returns null if no session token header present (fall through to v1/v2).
 */
function trySessionTokenAuth(
	req: http.IncomingMessage,
): import("../internal-auth.js").InternalAuthResult | null {
	const tokenHeader = req.headers["x-telclaude-session-token"];
	const authType = req.headers["x-telclaude-auth-type"];

	if (authType !== "session" && !tokenHeader) {
		return null; // No session token, fall through
	}

	const token = Array.isArray(tokenHeader) ? tokenHeader[0] : tokenHeader;
	if (!token) {
		return null;
	}

	if (!isTokenManagerActive()) {
		return {
			ok: false,
			status: 401,
			error: "Unauthorized.",
			reason: "Session token auth not available.",
		};
	}

	const result = verifyTokenLocally(token);
	if (!result.valid || !result.scope || !isInternalAuthScope(result.scope)) {
		return {
			ok: false,
			status: 401,
			error: "Unauthorized.",
			reason: result.error ?? "Invalid session token.",
		};
	}

	return {
		ok: true,
		scope: result.scope,
	};
}

const DEFAULT_BODY_LIMIT = 524288;
const DEFAULT_PROMPT_LIMIT = 8000;
const DEFAULT_TTS_LIMIT = 4000;
const DEFAULT_PATH_LIMIT = 4096;
const MAX_INFLIGHT = 4;
const DEFAULT_TRANSCRIPTION_LIMITS = { maxPerHourPerUser: 20, maxPerDayPerUser: 50 };
const MAX_ATTACHMENT_SIZE = 20 * 1024 * 1024;
const CAPABILITIES_STARTED_AT = Date.now();
// Base64 encoding adds ~33% overhead, so 20MB file = ~27MB base64
const ATTACHMENT_DELIVER_BODY_LIMIT = 30 * 1024 * 1024;
const DEFAULT_ATTACHMENT_TIMEOUT_MS = 15_000;
const MODEL_RELAY_PROBE_PATH = "/v1/models";
const MODEL_RELAY_OBSERVED_PEER_HEADER = "x-telclaude-model-relay-observed-peer-address";

type CapabilityServerOptions = {
	port?: number;
	host?: string;
	telegramApi?: Api;
	whatsappInbound?: WhatsAppInboundBridgeHttpOptions | false;
	broker?: TailscaleBrokerOptions;
};

type ImageRequest = {
	prompt: string;
	size?: "auto" | "1024x1024" | "1536x1024" | "1024x1536";
	quality?: "low" | "medium" | "high";
	userId?: string;
};

type TTSRequest = {
	text: string;
	voice?: "alloy" | "echo" | "fable" | "onyx" | "nova" | "shimmer";
	speed?: number;
	voiceMessage?: boolean;
	userId?: string;
};

type TranscriptionRequest = {
	path: string;
	language?: string;
	model?: string;
	userId?: string;
};

type SummarizeRequest = {
	url: string;
	maxCharacters?: number;
	timeoutMs?: number;
	format?: "text" | "markdown";
	userId?: string;
};

type AttachmentFetchRequest = {
	providerId: string;
	attachmentId: string;
	filename?: string;
	mimeType?: string;
	size?: number;
	inlineBase64?: string;
	userId?: string;
};

type LocalFileDeliverRequest = {
	sourcePath: string;
	filename?: string;
	userId?: string;
};

type AttachmentDeliverRequest = {
	inline: string;
	filename?: string;
	mimeType?: string;
	userId?: string;
};

type ApprovalScopeCardRequest = {
	chatId: number;
	actorId: number;
	threadId?: number;
	title: string;
	body: string;
	nonce: string;
	toolKey: string;
	riskTier: "low" | "medium" | "high";
	scopesEnabled?: Array<"once" | "session" | "always">;
	explanation?: string;
};

function writeJson(res: http.ServerResponse, status: number, payload: unknown): void {
	const body = JSON.stringify(payload);
	res.writeHead(status, {
		"Content-Type": "application/json; charset=utf-8",
		"Content-Length": Buffer.byteLength(body),
	});
	res.end(body);
}

function writeModelRelayProbeResponse(req: http.IncomingMessage, res: http.ServerResponse): void {
	const observedPeerAddress = normalizeObservedPeerAddress(req.socket.remoteAddress);
	res.writeHead(204, {
		"Content-Length": 0,
		...(observedPeerAddress ? { [MODEL_RELAY_OBSERVED_PEER_HEADER]: observedPeerAddress } : {}),
	});
	res.end();
}

function normalizeObservedPeerAddress(remoteAddress?: string | null): string | undefined {
	const trimmed = remoteAddress?.trim();
	if (!trimmed) return undefined;
	return trimmed.startsWith("::ffff:") ? trimmed.slice("::ffff:".length) : trimmed;
}

const GIT_PROXY_TOKEN_DEFAULT_TTL_MS = 60 * 60 * 1000;
const GIT_PROXY_TOKEN_MAX_TTL_MS = 12 * 60 * 60 * 1000;

function resolveGitProxyRunId(value: unknown): { ok: true; runId: string } | { ok: false } {
	if (value === undefined || value === null) return { ok: true, runId: crypto.randomUUID() };
	if (typeof value !== "string") return { ok: false };
	const runId = value.trim();
	if (!runId) return { ok: true, runId: crypto.randomUUID() };
	if (runId.length > 160 || runId.includes("\0") || runId.includes("\r") || runId.includes("\n")) {
		return { ok: false };
	}
	return { ok: true, runId };
}

function runtimeGitProxyPolicy(): ReturnType<typeof resolveGitProxyTokenPolicy> {
	const policy = resolveGitProxyTokenPolicy();
	if (!policy.permissions.includes("fetch")) {
		throw new Error("runtime git proxy token policy must include fetch permission");
	}
	return { ...policy, permissions: ["fetch"] };
}

function handleGitProxyTokenMint(
	req: http.IncomingMessage,
	res: http.ServerResponse,
	body: string,
): void {
	const secret = process.env.TELCLAUDE_GIT_PROXY_SECRET;
	if (!secret) {
		logger.warn("git proxy token mint requested but TELCLAUDE_GIT_PROXY_SECRET is not configured");
		writeJson(res, 500, { error: "Git proxy signing secret is not configured." });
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

	const requestedTtl =
		typeof parsed.ttlMs === "number" && Number.isFinite(parsed.ttlMs)
			? parsed.ttlMs
			: GIT_PROXY_TOKEN_DEFAULT_TTL_MS;
	const ttlMs = Math.min(Math.max(requestedTtl, 60_000), GIT_PROXY_TOKEN_MAX_TTL_MS);
	const runIdResult = resolveGitProxyRunId(parsed.runId);
	if (!runIdResult.ok) {
		writeJson(res, 400, { error: "Invalid runId." });
		return;
	}
	let policy: ReturnType<typeof resolveGitProxyTokenPolicy>;
	try {
		policy = runtimeGitProxyPolicy();
	} catch (err) {
		logger.warn({ error: String(err) }, "git proxy token mint policy rejected");
		writeJson(res, 500, { error: "Git proxy token policy is not usable for runtime fetch." });
		return;
	}

	const token = mintGitProxyToken({
		secret,
		peerAddress,
		sessionId: runIdResult.runId,
		ttlMs,
		...policy,
	});

	writeJson(res, 200, { token, expiresInMs: ttlMs, policy });
}

function writeRelayProvenJson(
	req: http.IncomingMessage,
	res: http.ServerResponse,
	status: number,
	requestPath: string,
	requestBody: string,
	payload: Record<string, unknown>,
	scope: InternalAuthScope,
): void {
	const unsignedBody = JSON.stringify(payload);
	const relayProof = buildInternalResponseProof(
		req.method ?? "POST",
		requestPath,
		requestBody,
		unsignedBody,
		{ scope },
	);
	writeJson(res, status, { ...payload, relayProof });
}

function parseBody(req: http.IncomingMessage, maxBytes: number): Promise<string> {
	return new Promise((resolve, reject) => {
		const chunks: Buffer[] = [];
		let received = 0;

		req.on("data", (chunk: Buffer) => {
			received += chunk.length;
			if (received <= maxBytes) {
				chunks.push(chunk);
				return;
			}
			// Read the rest without keeping it: the client gets the 413 only if the socket stays open.
			chunks.length = 0;
			if (received > maxBytes * 2) {
				reject(new Error("Body too large"));
				req.destroy();
			}
		});

		req.on("end", () => {
			if (received > maxBytes) {
				reject(new Error("Body too large"));
				return;
			}
			resolve(Buffer.concat(chunks).toString("utf-8"));
		});

		req.on("error", reject);
	});
}

function resolveImagePolicy(request: ImageRequest): {
	size: ImageRequest["size"];
	quality: ImageRequest["quality"];
} {
	const config = loadConfig();
	const imageConfig = config.imageGeneration;
	const allowedSizes: ImageRequest["size"][] = ["auto", "1024x1024", "1536x1024", "1024x1536"];
	const allowedQualities: ImageRequest["quality"][] = ["low", "medium", "high"];

	// Config override takes priority (unless "auto")
	let size: ImageRequest["size"];
	if (imageConfig?.size && imageConfig.size !== "auto") {
		size = imageConfig.size;
	} else if (allowedSizes.includes(request.size ?? "auto")) {
		size = request.size ?? imageConfig?.size ?? "1024x1024";
	} else {
		size = imageConfig?.size ?? "1024x1024";
	}

	// Config override takes priority for quality
	let quality: ImageRequest["quality"];
	if (imageConfig?.quality) {
		quality = imageConfig.quality;
	} else if (allowedQualities.includes(request.quality ?? "medium")) {
		quality = request.quality ?? "medium";
	} else {
		quality = "medium";
	}

	return { size, quality };
}

function resolveTtsPolicy(request: TTSRequest) {
	const config = loadConfig();
	const ttsConfig = config.tts;
	const allowedVoices: TTSRequest["voice"][] = [
		"alloy",
		"echo",
		"fable",
		"onyx",
		"nova",
		"shimmer",
	];

	const voice = ttsConfig?.voice ?? "alloy";
	const defaultSpeed = ttsConfig?.speed ?? 1.0;
	const voiceMessage = Boolean(request.voiceMessage);

	const requestedVoice = request.voice ?? voice;
	const safeVoice = allowedVoices.includes(requestedVoice) ? requestedVoice : voice;
	const requestedSpeed = typeof request.speed === "number" ? request.speed : undefined;
	const safeSpeed = Number.isFinite(requestedSpeed)
		? Math.min(4.0, Math.max(0.25, requestedSpeed as number))
		: defaultSpeed;

	return { voice: safeVoice, speed: safeSpeed, voiceMessage };
}

function resolveMediaPath(inputPath: string): string | null {
	const absolutePath = path.isAbsolute(inputPath)
		? inputPath
		: path.resolve(process.cwd(), inputPath);

	let realPath: string;
	try {
		const stat = fs.lstatSync(absolutePath);
		if (stat.isSymbolicLink()) {
			return null;
		}
		realPath = fs.realpathSync(absolutePath);
	} catch {
		return null;
	}

	const roots = [getMediaInboxDirSync(), getMediaOutboxDirSync()].map((root) => {
		try {
			return fs.realpathSync(root);
		} catch {
			return path.resolve(root);
		}
	});

	if (!roots.some((root) => realPath === root || realPath.startsWith(root + path.sep))) {
		return null;
	}

	try {
		const stat = fs.lstatSync(realPath);
		if (!stat.isFile()) {
			return null;
		}
	} catch {
		return null;
	}

	return realPath;
}

function parseUserId(input: unknown): { userId?: string; error?: string } {
	if (input === undefined || input === null) {
		return {};
	}
	if (typeof input !== "string") {
		return { error: "Invalid userId." };
	}
	const trimmed = input.trim();
	if (!trimmed) {
		return {};
	}
	if (trimmed.length > 128) {
		return { error: "userId too long." };
	}
	return { userId: trimmed };
}

/**
 * Get the configured workspace root for local file validation.
 * Uses TELCLAUDE_WORKSPACE env var, falling back to /workspace.
 * Does NOT use process.cwd() to avoid widening access if relay starts from /app or /.
 */
function getWorkspaceRoot(): string {
	const configured = process.env.TELCLAUDE_WORKSPACE?.trim();
	if (configured) {
		try {
			return fs.realpathSync(configured);
		} catch {
			return path.resolve(configured);
		}
	}
	// Default to /workspace (standard mount point in Docker)
	try {
		return fs.realpathSync("/workspace");
	} catch {
		return "/workspace";
	}
}

/**
 * Validate that a source path is safe to copy from.
 * Rejects paths outside allowed directories or sensitive locations.
 *
 * Security measures:
 * - Rejects symlinks (prevents symlink-to-sensitive-file attacks)
 * - Rejects hard links with nlink > 1 (prevents hardlink bypass)
 * - Uses explicit workspace root, not process.cwd()
 * - Returns fd for atomic copy (prevents TOCTOU race)
 */
function validateLocalFilePath(inputPath: string): {
	valid: boolean;
	realPath?: string;
	fd?: number;
	error?: string;
} {
	const workspaceRoot = getWorkspaceRoot();

	// Resolve to absolute path relative to workspace
	const absolutePath = path.isAbsolute(inputPath)
		? inputPath
		: path.resolve(workspaceRoot, inputPath);

	// Check for symlinks, hardlinks, and resolve real path
	let realPath: string;
	let fd: number;
	try {
		const stat = fs.lstatSync(absolutePath);
		if (stat.isSymbolicLink()) {
			return { valid: false, error: "Symlinks are not allowed" };
		}
		if (!stat.isFile()) {
			return { valid: false, error: "Path is not a file" };
		}
		// Reject hard links (nlink > 1) to prevent hardlink bypass attacks
		// A hardlink to a sensitive file would pass path checks but expose sensitive data
		if (stat.nlink > 1) {
			logger.warn({ path: absolutePath, nlink: stat.nlink }, "rejected hardlinked file");
			return { valid: false, error: "Hard-linked files are not allowed" };
		}
		realPath = fs.realpathSync(absolutePath);

		// Open file now to prevent TOCTOU race (file swapped between validation and copy)
		fd = fs.openSync(realPath, "r");
	} catch (err) {
		const msg = err instanceof Error ? err.message : String(err);
		if (msg.includes("ENOENT")) {
			return { valid: false, error: "File not found" };
		}
		return { valid: false, error: "Cannot access file" };
	}

	// Block sensitive paths
	const sensitivePatterns = [
		/\/\.ssh\//i,
		/\/\.aws\//i,
		/\/\.gnupg\//i,
		/\/\.config\//i,
		/\/\.telclaude\//i,
		/\/secrets?\//i,
		/\/credentials?\//i,
		/\/\.env$/i,
		/\/\.env\./i,
		/\/id_rsa/i,
		/\/id_ed25519/i,
		/\/\.git\/config$/i,
	];

	for (const pattern of sensitivePatterns) {
		if (pattern.test(realPath)) {
			fs.closeSync(fd);
			return { valid: false, error: "Access to sensitive paths is not allowed" };
		}
	}

	// Must be under workspace root only (not process.cwd())
	if (realPath !== workspaceRoot && !realPath.startsWith(workspaceRoot + path.sep)) {
		fs.closeSync(fd);
		return { valid: false, error: "File must be under workspace directory" };
	}

	return { valid: true, realPath, fd };
}

async function writeAttachmentBuffer(buffer: Buffer, filepath: string): Promise<void> {
	await fs.promises.writeFile(filepath, buffer, { mode: 0o600 });
}

async function streamAttachmentToFile(response: Response, filepath: string): Promise<number> {
	const contentLength = response.headers.get("content-length");
	if (contentLength) {
		const size = Number.parseInt(contentLength, 10);
		if (Number.isFinite(size) && size > MAX_ATTACHMENT_SIZE) {
			throw new Error("File too large");
		}
	}

	const body = response.body;
	if (!body) {
		throw new Error("Response has no body");
	}

	let totalBytes = 0;
	const sizeChecker = new TransformStream<Uint8Array>({
		transform(chunk, controller) {
			totalBytes += chunk.byteLength;
			if (totalBytes > MAX_ATTACHMENT_SIZE) {
				controller.error(new Error("File too large"));
				return;
			}
			controller.enqueue(chunk);
		},
	});

	const webStream = body.pipeThrough(sizeChecker);
	const nodeStream = Readable.fromWeb(webStream as import("stream/web").ReadableStream);
	const writeStream = fs.createWriteStream(filepath, { mode: 0o600 });

	try {
		await pipeline(nodeStream, writeStream);
	} catch (err) {
		try {
			await fs.promises.unlink(filepath);
		} catch {
			// Ignore cleanup failures
		}
		throw err;
	}

	return totalBytes;
}

/**
 * Build a scope-restricted memory snapshot request.
 * Social scopes see only "social" source with untrusted trust and a capped limit.
 * Telegram scope sees only the active profile's telegram source with no restrictions.
 */
function buildScopedSnapshot(
	baseSnapshot: import("../memory/rpc.js").MemorySnapshotRequest,
	scope: string,
	source: MemorySource,
): import("../memory/rpc.js").MemorySnapshotRequest {
	if (scope !== "telegram") {
		return {
			...baseSnapshot,
			sources: [source] as MemorySource[],
			sourceFamilies: undefined,
			trust: ["untrusted"] as TrustLevel[],
			limit: Math.min(baseSnapshot.limit ?? 50, 50),
		};
	}
	return {
		...baseSnapshot,
		sources: [source] as MemorySource[],
		sourceFamilies: undefined,
	};
}

function parseNumericChatId(chatId: unknown): number | null {
	if (typeof chatId === "number" && Number.isInteger(chatId)) {
		return chatId;
	}
	if (typeof chatId !== "string") {
		return null;
	}
	const trimmed = chatId.trim();
	if (!/^-?\d+$/.test(trimmed)) {
		return null;
	}
	const parsed = Number(trimmed);
	return Number.isSafeInteger(parsed) ? parsed : null;
}

function resolveMemorySourceForScope(
	scope: string,
	chatId: unknown,
): { ok: true; source: MemorySource } | { ok: false; status: number; error: string } {
	if (scope !== "telegram") {
		return { ok: true, source: "social" };
	}
	const numericChatId = parseNumericChatId(chatId);
	if (numericChatId === null) {
		return { ok: true, source: telegramMemorySource() };
	}
	const activeProfileId = getChatActiveProfileId(numericChatId);
	if (!activeProfileId) {
		return { ok: true, source: telegramMemorySource() };
	}
	const profile = getOperatorProfile(activeProfileId, loadConfig());
	if (!profile) {
		return { ok: false, status: 400, error: `unknown-profile-id: ${activeProfileId}` };
	}
	return { ok: true, source: telegramMemorySource(profile.id) };
}

function hasExplicitTelegramSourceClaim(input: unknown): boolean {
	if (!input || typeof input !== "object") {
		return false;
	}
	const source = (input as { source?: unknown }).source;
	return typeof source === "string" && isTelegramMemorySource(source);
}

/**
 * Fire-and-forget Telegram notification when an agent writes memory.
 * Runs asynchronously after the HTTP response is already sent.
 */
async function notifyMemoryActivity(
	scope: string,
	action: "wrote" | "quarantined",
	entries: Array<{ category: string; content: string }>,
): Promise<void> {
	const agent = scope === "telegram" ? "private" : "social";
	const count = entries.length;
	const noun = count === 1 ? "entry" : "entries";

	const lines = entries.slice(0, 5).map((e) => {
		const raw = e.content.length > 500 ? `${e.content.slice(0, 500)}…` : e.content;
		const snippet = filterOutput(raw).blocked ? "[redacted — secret detected]" : raw;
		return `[${e.category}] ${snippet}`;
	});
	if (count > 5) {
		lines.push(`... and ${count - 5} more`);
	}

	const config = loadConfig();
	await sendAdminAlert(
		{
			level: "info",
			title: `memory / ${agent} agent ${action}`,
			message: `${count} ${noun}:\n\n${lines.join("\n\n")}`,
		},
		{ fallbackChats: config.telegram?.allowedChats },
	);
}

let cachedTelegramApi: Promise<Api> | null = null;

async function getRelayTelegramApi(overrideApi?: Api): Promise<Api> {
	if (overrideApi) {
		return overrideApi;
	}
	if (!cachedTelegramApi) {
		cachedTelegramApi = readEnv().then(({ telegramBotToken }) => {
			initCardSystem();
			return new Bot(telegramBotToken).api;
		});
	}
	return cachedTelegramApi;
}

async function sendRelayApprovalScopeCard(
	request: ApprovalScopeCardRequest,
	overrideApi?: Api,
): Promise<{ cardId: string; messageId: number }> {
	initCardSystem();
	const api = await getRelayTelegramApi(overrideApi);
	const card = await sendApprovalScopeCard(api, request.chatId, {
		title: request.title,
		body: request.body,
		nonce: request.nonce,
		toolKey: request.toolKey,
		riskTier: request.riskTier,
		scopesEnabled: request.scopesEnabled,
		explanation: request.explanation,
		actorScope: `user:${request.actorId}`,
		threadId: request.threadId,
	});
	return { cardId: card.cardId, messageId: card.messageId };
}

export function startCapabilityServer(options: CapabilityServerOptions = {}): http.Server {
	const port = options.port ?? Number(process.env.TELCLAUDE_CAPABILITIES_PORT ?? 8790);
	const host = options.host ?? (getSandboxMode() === "docker" ? "0.0.0.0" : "127.0.0.1");

	const bodyLimit = Number(process.env.TELCLAUDE_CAP_BODY_LIMIT ?? DEFAULT_BODY_LIMIT);
	const promptLimit = Number(process.env.TELCLAUDE_CAP_PROMPT_LIMIT ?? DEFAULT_PROMPT_LIMIT);
	const ttsLimit = Number(process.env.TELCLAUDE_CAP_TTS_LIMIT ?? DEFAULT_TTS_LIMIT);
	const pathLimit = Number(process.env.TELCLAUDE_CAP_PATH_LIMIT ?? DEFAULT_PATH_LIMIT);

	const sharedRequests = { inFlight: 0 };
	const whatsAppInboundRequests = { inFlight: 0 };

	const server = http.createServer(async (req, res) => {
		if (!req.url) {
			writeJson(res, 400, { error: "Missing request URL." });
			return;
		}
		const requestPath = req.url.split("?")[0] ?? "";

		if (req.method === "GET" && requestPath === "/health") {
			writeJson(res, 200, {
				ok: true,
				service: "relay",
				runtime: buildRuntimeSnapshot(CAPABILITIES_STARTED_AT),
			});
			return;
		}

		if (req.method === "GET" && requestPath === MODEL_RELAY_PROBE_PATH) {
			writeModelRelayProbeResponse(req, res);
			return;
		}

		// Long model streams must not make the relay refuse a WhatsApp message.
		const lane =
			requestPath === WHATSAPP_INBOUND_BRIDGE_PATH ? whatsAppInboundRequests : sharedRequests;
		if (lane.inFlight >= MAX_INFLIGHT) {
			writeJson(res, 429, { error: "Too many in-flight requests." });
			return;
		}

		if (isAnthropicProxyRequest(req.url)) {
			lane.inFlight += 1;
			try {
				await handleAnthropicProxyRequest(req, res);
			} finally {
				lane.inFlight -= 1;
			}
			return;
		}

		if (isOpenAiCodexProxyRequest(req.url)) {
			lane.inFlight += 1;
			try {
				await handleOpenAiCodexProxyRequest(req, res);
			} finally {
				lane.inFlight -= 1;
			}
			return;
		}

		const isMemorySnapshotGet = req.method === "GET" && requestPath === "/v1/memory.snapshot";

		if (!isMemorySnapshotGet && req.method !== "POST") {
			writeJson(res, 405, { error: "Method not allowed." });
			return;
		}

		if (!isMemorySnapshotGet) {
			const contentType = req.headers["content-type"] ?? "";
			if (!contentType.includes("application/json")) {
				writeJson(res, 415, { error: "Content-Type must be application/json." });
				return;
			}
		}

		lane.inFlight += 1;

		try {
			const body = isMemorySnapshotGet
				? ""
				: await parseBody(
						req,
						requestPath === "/v1/attachment/deliver" || requestPath === WHATSAPP_INBOUND_BRIDGE_PATH
							? ATTACHMENT_DELIVER_BODY_LIMIT
							: bodyLimit,
					);

			if (req.method === "POST" && requestPath === WHATSAPP_INBOUND_BRIDGE_PATH) {
				const result = await handleWhatsAppInboundBridgePost({
					body,
					signatureHeader: req.headers[WHATSAPP_INBOUND_SIGNATURE_HEADER],
					options: options.whatsappInbound,
				});
				writeJson(res, result.status, result.payload);
				return;
			}

			if (req.method === "POST" && isBrokerRequestPath(requestPath)) {
				const result = await handleTailscaleBrokerRequest({
					req,
					requestPath,
					body,
					options: options.broker,
				});
				writeJson(res, result.status, result.payload);
				return;
			}

			// Try v3 session token auth first (no vault roundtrip)
			let usedSessionToken = false;
			let authResult = trySessionTokenAuth(req);
			if (authResult) {
				usedSessionToken = true;
			} else {
				// Fall back to v1/v2 auth
				authResult = verifyInternalAuth(req, body);
			}
			if (!authResult.ok) {
				logger.warn(
					{ reason: authResult.reason, url: req.url },
					"capability request failed internal auth",
				);
				writeJson(res, authResult.status, { error: authResult.error });
				return;
			}
			// Non-telegram scopes have restricted endpoint access. "operator" is
			// trusted for a narrow mutation surface used by the local CLI.
			if (authResult.scope !== "telegram") {
				const allowedPaths = new Set([
					"/v1/auth/token-exchange",
					"/v1/auth/token-refresh",
					"/v1/social.heartbeat",
					"/v1/memory.propose",
					"/v1/memory.snapshot",
					"/v1/summarize",
				]);
				if (isOperatorScope(authResult.scope)) {
					allowedPaths.add("/v1/config.providers");
					allowedPaths.add("/v1/config.providers.refresh");
					allowedPaths.add("/v1/config.providers.upsert");
					allowedPaths.add("/v1/config.providers.remove");
					allowedPaths.add("/v1/hermes.private-runtime.status");
				}
				if (!allowedPaths.has(requestPath)) {
					writeJson(res, 403, { error: "Forbidden." });
					return;
				}
			}

			// Auto-strict: once a scope exchanges a v3 token, block v1/v2 auth for that scope.
			// IMPORTANT: token-exchange/refresh remain available for bootstrap/recovery.
			const isTokenAuthEndpoint =
				requestPath === "/v1/auth/token-exchange" || requestPath === "/v1/auth/token-refresh";
			if (!isTokenAuthEndpoint && !usedSessionToken && isScopeAutoStrict(authResult.scope)) {
				writeJson(res, 401, { error: "Unauthorized." });
				return;
			}
			logger.debug(
				{ scope: authResult.scope, url: req.url, method: req.method },
				"capability request authenticated",
			);

			// ── Codex relay-proxy token mint (private agent only) ─────────────
			// The agent mints a short-lived, peer-bound token here (relay holds the
			// HMAC secret) and presents it to the openai-codex proxy. telegram-only:
			// non-telegram scopes are already rejected by the allowedPaths gate above.
			if (req.method === "POST" && requestPath === "/v1/codex-relay-token") {
				handleCodexRelayTokenMint(req, res, body);
				return;
			}

			if (req.method === "POST" && requestPath === "/v1/git-proxy-token") {
				handleGitProxyTokenMint(req, res, body);
				return;
			}

			if (requestPath === "/v1/telegram.approval-scope") {
				let parsed: ApprovalScopeCardRequest;
				try {
					parsed = JSON.parse(body) as ApprovalScopeCardRequest;
				} catch {
					writeJson(res, 400, { error: "Invalid JSON." });
					return;
				}

				if (
					!Number.isInteger(parsed.chatId) ||
					!Number.isInteger(parsed.actorId) ||
					typeof parsed.title !== "string" ||
					typeof parsed.body !== "string" ||
					typeof parsed.nonce !== "string" ||
					typeof parsed.toolKey !== "string" ||
					(parsed.riskTier !== "low" && parsed.riskTier !== "medium" && parsed.riskTier !== "high")
				) {
					writeJson(res, 400, { error: "Invalid approval card request." });
					return;
				}

				try {
					const sent = await sendRelayApprovalScopeCard(parsed, options.telegramApi);
					writeJson(res, 200, { ok: true, ...sent });
				} catch (error) {
					logger.error(
						{ chatId: parsed.chatId, actorId: parsed.actorId, error: String(error) },
						"failed to send approval scope card",
					);
					writeJson(res, 500, { error: "Failed to send approval card." });
				}
				return;
			}

			// ── Config Endpoints (sanitized, no secrets) ─────────────────────
			if (requestPath === "/v1/config.providers") {
				writeJson(res, 200, await getConfiguredProvidersPayloadForRead(authResult.scope));
				return;
			}

			if (requestPath === "/v1/config.providers.refresh") {
				if (!isOperatorScope(authResult.scope)) {
					writeJson(res, 403, { error: "Forbidden." });
					return;
				}
				await refreshConfiguredProvidersRuntimeState();
				writeJson(res, 200, getConfiguredProvidersPayload());
				return;
			}

			if (requestPath === "/v1/config.providers.upsert") {
				if (!isOperatorScope(authResult.scope)) {
					writeJson(res, 403, { error: "Forbidden." });
					return;
				}
				let typed: { provider?: ProviderConfigInput };
				try {
					typed = JSON.parse(body) as { provider?: ProviderConfigInput };
				} catch {
					writeJson(res, 400, { error: "Invalid JSON." });
					return;
				}
				if (!typed.provider || typeof typed.provider !== "object") {
					writeJson(res, 400, { error: "Missing provider payload" });
					return;
				}

				const { payload, doctorResults } = await upsertConfiguredProviderRuntime(typed.provider);
				writeJson(res, 200, { ...payload, doctorResults });
				return;
			}

			if (requestPath === "/v1/config.providers.remove") {
				if (!isOperatorScope(authResult.scope)) {
					writeJson(res, 403, { error: "Forbidden." });
					return;
				}
				let typed: { providerId?: string };
				try {
					typed = JSON.parse(body) as { providerId?: string };
				} catch {
					writeJson(res, 400, { error: "Invalid JSON." });
					return;
				}
				const providerId = typeof typed.providerId === "string" ? typed.providerId.trim() : "";
				if (!providerId) {
					writeJson(res, 400, { error: "Missing providerId" });
					return;
				}

				const result = await removeConfiguredProviderRuntime(providerId);
				if (!result.ok) {
					writeJson(res, 404, { error: `Provider '${result.providerId}' is not configured.` });
					return;
				}
				writeJson(res, 200, {
					...result.payload,
					removedProvider: result.removedProvider,
					removedPrivateEndpoint: result.removedPrivateEndpoint,
				});
				return;
			}

			if (requestPath === "/v1/hermes.private-runtime.status") {
				if (!isOperatorScope(authResult.scope)) {
					writeJson(res, 403, { error: "Forbidden." });
					return;
				}
				writeRelayProvenJson(
					req,
					res,
					200,
					requestPath,
					body,
					readHermesPrivateRuntimeEffectiveState() as unknown as Record<string, unknown>,
					authResult.scope,
				);
				return;
			}

			// ── Token Exchange & Refresh ──────────────────────────────────────
			if (requestPath === "/v1/auth/token-exchange") {
				if (!isTokenManagerActive()) {
					writeJson(res, 503, { ok: false, error: "Token manager not available" });
					return;
				}
				let exchangeBody: { scope?: string };
				try {
					exchangeBody = JSON.parse(body) as { scope?: string };
				} catch {
					writeJson(res, 400, { error: "Invalid JSON." });
					return;
				}
				if (exchangeBody.scope && exchangeBody.scope !== authResult.scope) {
					writeJson(res, 403, { ok: false, error: "Forbidden." });
					return;
				}
				const result = await handleTokenExchange(authResult.scope);
				writeJson(res, result.ok ? 200 : 500, result);
				return;
			}

			if (requestPath === "/v1/auth/token-refresh") {
				if (!isTokenManagerActive()) {
					writeJson(res, 503, { ok: false, error: "Token manager not available" });
					return;
				}
				// Rate limit token refresh requests
				const rateLimiter = getMultimediaRateLimiter();
				const refreshLimit = rateLimiter.checkLimit("token_refresh", authResult.scope, {
					maxPerHourPerUser: 60,
					maxPerDayPerUser: 500,
				});
				if (!refreshLimit.allowed) {
					writeJson(res, 429, { ok: false, error: "Token refresh rate limited." });
					return;
				}
				// Resolve the token to refresh: prefer header, fall back to body
				const sessionToken = req.headers["x-telclaude-session-token"];
				let tokenStr = Array.isArray(sessionToken) ? sessionToken[0] : sessionToken;
				if (!tokenStr) {
					let refreshBody: { token?: string };
					try {
						refreshBody = JSON.parse(body) as { token?: string };
					} catch {
						writeJson(res, 400, { error: "Invalid JSON." });
						return;
					}
					if (!refreshBody.token) {
						writeJson(res, 400, { error: "Missing token." });
						return;
					}
					tokenStr = refreshBody.token;
				}
				const result = await handleTokenRefresh(tokenStr);
				// Verify refreshed token scope matches caller's authenticated scope
				if (result.ok && result.token) {
					const refreshedPayload = verifyTokenLocally(result.token);
					if (!refreshedPayload.valid || refreshedPayload.scope !== authResult.scope) {
						writeJson(res, 403, { error: "Scope mismatch on token refresh." });
						return;
					}
				}
				rateLimiter.consume("token_refresh", authResult.scope);
				writeJson(res, result.ok ? 200 : 401, result);
				return;
			}

			if (requestPath === "/v1/social.heartbeat") {
				if (authResult.scope === "telegram") {
					writeJson(res, 403, { error: "Forbidden." });
					return;
				}
				let payload: SocialHeartbeatPayload | undefined;
				if (body.length > 0) {
					try {
						payload = JSON.parse(body) as SocialHeartbeatPayload;
					} catch {
						writeJson(res, 400, { error: "Invalid JSON." });
						return;
					}
				}

				const serviceId = payload?.serviceId ?? authResult.scope;
				const config = loadConfig();
				const serviceConfig = config.socialServices.find((s) => s.id === serviceId);
				const client = serviceConfig ? await createSocialClient(serviceConfig) : null;
				if (!client) {
					writeJson(res, 200, { ok: false, message: `${serviceId} client not configured` });
					return;
				}
				const heartbeatResult = await handleSocialHeartbeat(serviceId, client, serviceConfig);
				writeJson(res, 200, heartbeatResult);
				return;
			}
			if (isMemorySnapshotGet) {
				const url = new URL(req.url ?? "", "http://localhost");
				const snapshotRequest = parseSnapshotQuery(url.searchParams);
				if (!snapshotRequest.ok) {
					writeJson(res, snapshotRequest.status, { error: snapshotRequest.error });
					return;
				}
				const memorySource = resolveMemorySourceForScope(
					authResult.scope,
					snapshotRequest.value.chatId,
				);
				if (!memorySource.ok) {
					writeJson(res, memorySource.status, { error: memorySource.error });
					return;
				}
				const effectiveSnapshot = buildScopedSnapshot(
					snapshotRequest.value,
					authResult.scope,
					memorySource.source,
				);
				const snapshotResult = handleMemorySnapshot(effectiveSnapshot);
				if (!snapshotResult.ok) {
					writeJson(res, snapshotResult.status, { error: snapshotResult.error });
					return;
				}
				writeJson(res, 200, snapshotResult.value);
				return;
			}

			let parsed: ImageRequest &
				TTSRequest &
				TranscriptionRequest &
				SummarizeRequest &
				AttachmentFetchRequest &
				LocalFileDeliverRequest &
				AttachmentDeliverRequest & { entries?: unknown; userId?: unknown; serviceId?: string };
			try {
				parsed = JSON.parse(body) as ImageRequest &
					TTSRequest &
					TranscriptionRequest &
					SummarizeRequest &
					AttachmentFetchRequest &
					LocalFileDeliverRequest &
					AttachmentDeliverRequest & { entries?: unknown; userId?: unknown; serviceId?: string };
			} catch {
				writeJson(res, 400, { error: "Invalid JSON." });
				return;
			}
			const userIdResult = parseUserId(parsed.userId);
			if (userIdResult.error) {
				writeJson(res, 400, { error: userIdResult.error });
				return;
			}
			let userId = userIdResult.userId;
			if (authResult.scope !== "telegram") {
				const prefix = `${authResult.scope}:`;
				userId = userId?.startsWith(prefix) ? userId : `${prefix}${userId ?? "agent"}`;
			}
			const rateLimitUserId = userId ?? "agent";

			if (req.url === "/v1/memory.propose") {
				if (authResult.scope !== "telegram" && hasExplicitTelegramSourceClaim(parsed)) {
					writeJson(res, 403, {
						error: "social-token-cannot-write-telegram-profile-memory",
					});
					return;
				}
				const memorySource = resolveMemorySourceForScope(
					authResult.scope,
					(parsed as { chatId?: unknown }).chatId,
				);
				if (!memorySource.ok) {
					writeJson(res, memorySource.status, { error: memorySource.error });
					return;
				}
				const proposeResult = handleMemoryPropose(
					{
						entries: parsed.entries as MemoryEntryInput[],
						userId,
						chatId: (parsed as { chatId?: string }).chatId,
					},
					{ source: memorySource.source, userId },
				);
				if (!proposeResult.ok) {
					writeJson(res, proposeResult.status, { error: proposeResult.error });
					return;
				}
				writeJson(res, 200, proposeResult.value);
				notifyMemoryActivity(
					authResult.scope,
					"wrote",
					(parsed.entries as MemoryEntryInput[]).map((e) => ({
						category: e.category,
						content: e.content,
					})),
				).catch((err) => {
					logger.debug({ error: String(err) }, "memory activity notification failed");
				});
				return;
			}

			if (req.url === "/v1/memory.snapshot") {
				const snapshotRequest = parseSnapshotBody(parsed);
				if (!snapshotRequest.ok) {
					writeJson(res, snapshotRequest.status, { error: snapshotRequest.error });
					return;
				}
				const memorySource = resolveMemorySourceForScope(
					authResult.scope,
					snapshotRequest.value.chatId,
				);
				if (!memorySource.ok) {
					writeJson(res, memorySource.status, { error: memorySource.error });
					return;
				}
				const effectiveSnapshot = buildScopedSnapshot(
					snapshotRequest.value,
					authResult.scope,
					memorySource.source,
				);
				const snapshotResult = handleMemorySnapshot(effectiveSnapshot);
				if (!snapshotResult.ok) {
					writeJson(res, snapshotResult.status, { error: snapshotResult.error });
					return;
				}
				writeJson(res, 200, snapshotResult.value);
				return;
			}

			// SECURITY: Quarantine and promote are TELEGRAM-ONLY endpoints
			// These enable the consent-based idea bridge for social posting
			if (req.url === "/v1/memory.quarantine") {
				// Hard reject non-telegram scopes (defense-in-depth, also checked in handler)
				if (authResult.scope !== "telegram") {
					logger.warn(
						{ scope: authResult.scope },
						"rejected /v1/memory.quarantine from social scope",
					);
					writeJson(res, 403, { error: "Forbidden." });
					return;
				}
				const memorySource = resolveMemorySourceForScope(
					authResult.scope,
					(parsed as { chatId?: unknown }).chatId,
				);
				if (!memorySource.ok) {
					writeJson(res, memorySource.status, { error: memorySource.error });
					return;
				}
				const quarantineResult = handleMemoryQuarantine(
					{
						id: (parsed as { id?: string }).id ?? "",
						content: (parsed as { content?: string }).content ?? "",
						chatId: (parsed as { chatId?: string }).chatId,
					},
					{ source: memorySource.source, userId },
				);
				if (!quarantineResult.ok) {
					writeJson(res, quarantineResult.status, { error: quarantineResult.error });
					return;
				}
				writeJson(res, 200, quarantineResult.value);
				notifyMemoryActivity("telegram", "quarantined", [
					{
						category: "posts",
						content: (parsed as { content?: string }).content ?? "",
					},
				]).catch((err) => {
					logger.debug({ error: String(err) }, "memory activity notification failed");
				});
				return;
			}

			if (req.url === "/v1/image.generate") {
				if (!parsed.prompt || typeof parsed.prompt !== "string") {
					writeJson(res, 400, { error: "Missing prompt." });
					return;
				}
				if (parsed.prompt.length > promptLimit) {
					writeJson(res, 413, { error: "Prompt too long." });
					return;
				}

				const rateLimiter = getMultimediaRateLimiter();
				const config = loadConfig();
				const rateConfig = {
					maxPerHourPerUser: config.imageGeneration?.maxPerHourPerUser ?? 10,
					maxPerDayPerUser: config.imageGeneration?.maxPerDayPerUser ?? 50,
				};
				const limitResult = rateLimiter.checkLimit("image_generation", rateLimitUserId, rateConfig);
				if (!limitResult.allowed) {
					writeJson(res, 429, { error: limitResult.reason ?? "Rate limited." });
					return;
				}

				const policy = resolveImagePolicy(parsed);
				const result = await generateImage(parsed.prompt, {
					userId,
					skipRateLimit: true,
					size: policy.size,
					quality: policy.quality,
				});

				rateLimiter.consume("image_generation", rateLimitUserId);

				writeJson(res, 200, {
					path: result.path,
					bytes: result.sizeBytes,
					model: result.model,
					quality: result.quality,
				});
				return;
			}

			if (req.url === "/v1/tts.speak") {
				if (!parsed.text || typeof parsed.text !== "string") {
					writeJson(res, 400, { error: "Missing text." });
					return;
				}
				if (parsed.text.length > ttsLimit) {
					writeJson(res, 413, { error: "Text too long." });
					return;
				}

				const rateLimiter = getMultimediaRateLimiter();
				const config = loadConfig();
				const rateConfig = {
					maxPerHourPerUser: config.tts?.maxPerHourPerUser ?? 30,
					maxPerDayPerUser: config.tts?.maxPerDayPerUser ?? 100,
				};
				const limitResult = rateLimiter.checkLimit("tts", rateLimitUserId, rateConfig);
				if (!limitResult.allowed) {
					writeJson(res, 429, { error: limitResult.reason ?? "Rate limited." });
					return;
				}

				const policy = resolveTtsPolicy(parsed);
				const result = await textToSpeech(parsed.text, {
					userId,
					skipRateLimit: true,
					voice: policy.voice,
					speed: policy.speed,
					voiceMessage: policy.voiceMessage,
				});

				rateLimiter.consume("tts", rateLimitUserId);

				writeJson(res, 200, {
					path: result.path,
					bytes: result.sizeBytes,
					format: result.format,
					voice: result.voice,
					speed: result.speed,
				});
				return;
			}

			if (req.url === "/v1/transcribe") {
				const typed = parsed as TranscriptionRequest;
				if (!typed.path || typeof typed.path !== "string") {
					writeJson(res, 400, { error: "Missing path." });
					return;
				}
				if (typed.path.length > pathLimit) {
					writeJson(res, 413, { error: "Path too long." });
					return;
				}

				const resolvedPath = resolveMediaPath(typed.path);
				if (!resolvedPath) {
					writeJson(res, 400, { error: "Invalid media path." });
					return;
				}

				const rateLimiter = getMultimediaRateLimiter();
				const limitResult = rateLimiter.checkLimit(
					"transcription",
					rateLimitUserId,
					DEFAULT_TRANSCRIPTION_LIMITS,
				);
				if (!limitResult.allowed) {
					writeJson(res, 429, { error: limitResult.reason ?? "Rate limited." });
					return;
				}

				const result = await transcribeAudio(resolvedPath, {
					useRelay: false,
					language: typed.language,
					model: typed.model,
				});

				rateLimiter.consume("transcription", rateLimitUserId);

				writeJson(res, 200, {
					text: result.text,
					language: result.language,
					durationSeconds: result.durationSeconds,
				});
				return;
			}

			if (req.url === "/v1/summarize") {
				const typed = parsed as SummarizeRequest;
				if (!typed.url || typeof typed.url !== "string") {
					writeJson(res, 400, { error: "Missing url." });
					return;
				}
				if (typed.url.length > 2048) {
					writeJson(res, 413, { error: "URL too long." });
					return;
				}

				// Validate URL format
				let parsedUrl: URL;
				try {
					parsedUrl = new URL(typed.url);
				} catch {
					writeJson(res, 400, { error: "Invalid URL." });
					return;
				}
				if (!parsedUrl.protocol.startsWith("http")) {
					writeJson(res, 400, { error: "Only HTTP(S) URLs are supported." });
					return;
				}

				// Block private/metadata IPs via DNS resolution (SSRF protection)
				const hostname = parsedUrl.hostname;
				const resolvedIPs = await cachedDNSLookup(hostname);
				if (resolvedIPs) {
					for (const ip of resolvedIPs) {
						if (isNonOverridableBlock(ip) || isPrivateIP(ip)) {
							writeJson(res, 403, { error: "Private/internal URLs are not allowed." });
							return;
						}
					}
				}

				// Rate limit
				const rateLimiter = getMultimediaRateLimiter();
				const config = loadConfig();
				const rateConfig = {
					maxPerHourPerUser: config.summarize?.maxPerHourPerUser ?? 30,
					maxPerDayPerUser: config.summarize?.maxPerDayPerUser ?? 100,
				};
				const limitResult = rateLimiter.checkLimit("summarize", rateLimitUserId, rateConfig);
				if (!limitResult.allowed) {
					writeJson(res, 429, { error: limitResult.reason ?? "Rate limited." });
					return;
				}

				// Clamp user-controlled values against config caps
				const configMaxChars = config.summarize?.maxCharacters ?? 8000;
				const configTimeoutMs = config.summarize?.timeoutMs ?? 30_000;
				const maxCharacters = typed.maxCharacters
					? Math.min(Math.max(1, typed.maxCharacters), configMaxChars * 4)
					: configMaxChars;
				const timeoutMs = typed.timeoutMs
					? Math.min(Math.max(1000, typed.timeoutMs), configTimeoutMs * 4)
					: configTimeoutMs;

				const result = await summarizeUrl(typed.url, {
					maxCharacters,
					timeoutMs,
					format: typed.format,
					userId,
					skipRateLimit: true,
				});

				rateLimiter.consume("summarize", rateLimitUserId);

				writeJson(res, 200, result);
				return;
			}

			if (req.url === "/v1/attachment/fetch") {
				const typed = parsed as AttachmentFetchRequest;
				const providerId = typeof typed.providerId === "string" ? typed.providerId.trim() : "";
				if (!providerId) {
					writeJson(res, 400, { status: "error", error: "Provider not found" });
					return;
				}

				const attachmentId =
					typeof typed.attachmentId === "string" ? typed.attachmentId.trim() : "";
				if (!attachmentId) {
					writeJson(res, 400, { status: "error", error: "Missing attachment id" });
					return;
				}

				const size = typed.size;
				if (size !== undefined) {
					if (typeof size !== "number" || !Number.isFinite(size) || size < 0) {
						writeJson(res, 400, { status: "error", error: "Invalid size" });
						return;
					}
					if (size > MAX_ATTACHMENT_SIZE) {
						writeJson(res, 413, { status: "error", error: "File too large" });
						return;
					}
				}

				const config = loadConfig();
				const provider = config.providers?.find((entry) => entry.id === providerId);
				if (!provider) {
					writeJson(res, 404, { status: "error", error: "Provider not found" });
					return;
				}

				const safeFilename = buildAttachmentFilename(typed.filename, typed.mimeType);
				const documentsDir = await ensureDocumentsDir();
				const filepath = path.join(documentsDir, safeFilename);

				if (typed.inlineBase64 !== undefined) {
					if (typeof typed.inlineBase64 !== "string") {
						writeJson(res, 400, { status: "error", error: "Invalid inlineBase64" });
						return;
					}
					const inline = typed.inlineBase64.trim();
					if (!inline) {
						writeJson(res, 400, { status: "error", error: "Invalid inlineBase64" });
						return;
					}
					if (!/^[A-Za-z0-9+/=]+$/.test(inline)) {
						writeJson(res, 400, { status: "error", error: "Invalid inlineBase64" });
						return;
					}

					const buffer = Buffer.from(inline, "base64");
					if (buffer.length === 0) {
						writeJson(res, 400, { status: "error", error: "Invalid inlineBase64" });
						return;
					}
					if (buffer.length > MAX_ATTACHMENT_SIZE) {
						writeJson(res, 413, { status: "error", error: "File too large" });
						return;
					}

					try {
						await writeAttachmentBuffer(buffer, filepath);
					} catch (err) {
						logger.error({ error: String(err) }, "failed to write inline attachment");
						writeJson(res, 500, { status: "error", error: "Fetch failed" });
						return;
					}

					writeJson(res, 200, { status: "ok", path: filepath });
					return;
				}

				let fetchUrl: URL;
				try {
					const { url: base } = await validateProviderBaseUrl(provider.baseUrl);
					fetchUrl = new URL(`/v1/attachment/${encodeURIComponent(attachmentId)}`, base);
				} catch (err) {
					logger.warn({ providerId, error: String(err) }, "invalid provider URL");
					writeJson(res, 400, { status: "error", error: "Provider not found" });
					return;
				}

				const controller = new AbortController();
				const timeout = setTimeout(() => controller.abort(), DEFAULT_ATTACHMENT_TIMEOUT_MS);
				let response: Response;
				try {
					response = await fetch(fetchUrl.toString(), {
						method: "GET",
						headers: {
							accept: "*/*",
						},
						signal: controller.signal,
					});
				} catch (err) {
					const reason = err instanceof Error ? err.message : String(err);
					logger.warn({ providerId, error: reason }, "attachment fetch failed");
					writeJson(res, 502, { status: "error", error: "Fetch failed" });
					return;
				} finally {
					clearTimeout(timeout);
				}

				if (!response.ok) {
					logger.warn(
						{ providerId, status: response.status, statusText: response.statusText },
						"attachment fetch response not ok",
					);
					writeJson(res, 502, { status: "error", error: "Fetch failed" });
					return;
				}

				try {
					await streamAttachmentToFile(response, filepath);
				} catch (err) {
					const reason = err instanceof Error ? err.message : String(err);
					logger.warn({ providerId, error: reason }, "attachment stream failed");
					if (String(reason).toLowerCase().includes("too large")) {
						writeJson(res, 413, { status: "error", error: "File too large" });
						return;
					}
					writeJson(res, 502, { status: "error", error: "Fetch failed" });
					return;
				}

				writeJson(res, 200, { status: "ok", path: filepath });
				return;
			}

			if (req.url === "/v1/provider/proxy") {
				const typed = parsed as ProviderProxyRequest;
				const providerId = typeof typed.providerId === "string" ? typed.providerId.trim() : "";
				if (!providerId) {
					writeJson(res, 400, { status: "error", error: "Missing provider ID" });
					return;
				}

				const requestPath = typeof typed.path === "string" ? typed.path.trim() : "";
				if (!requestPath) {
					writeJson(res, 400, { status: "error", error: "Missing request path" });
					return;
				}

				const result = await proxyProviderRequest({
					providerId,
					path: requestPath,
					method: typeof typed.method === "string" ? typed.method : "POST",
					body: typeof typed.body === "string" ? typed.body : undefined,
					userId,
					approvalToken: typeof typed.approvalToken === "string" ? typed.approvalToken : undefined,
				});

				if (result.status === "error") {
					writeJson(res, 502, result);
					return;
				}

				writeJson(res, 200, result);
				return;
			}

			if (req.url === "/v1/attachment/validate") {
				const typed = parsed as { ref?: string; userId?: string };
				const ref = typeof typed.ref === "string" ? typed.ref.trim() : "";
				if (!ref) {
					writeJson(res, 400, { status: "error", error: "Missing ref" });
					return;
				}

				const result = validateAttachmentRef(ref, { actorUserId: userId });
				if (!result.valid) {
					writeJson(res, 404, { status: "error", error: result.reason });
					return;
				}

				writeJson(res, 200, {
					status: "ok",
					attachment: {
						ref: result.attachment.ref,
						filepath: result.attachment.filepath,
						filename: result.attachment.filename,
						mimeType: result.attachment.mimeType,
						size: result.attachment.size,
					},
				});
				return;
			}

			if (req.url === "/v1/local-file/deliver") {
				const typed = parsed as LocalFileDeliverRequest;
				const sourcePath = typeof typed.sourcePath === "string" ? typed.sourcePath.trim() : "";
				if (!sourcePath) {
					writeJson(res, 400, { status: "error", error: "Missing sourcePath" });
					return;
				}

				// Validate the source path is safe (returns fd for atomic copy)
				const validation = validateLocalFilePath(sourcePath);
				if (!validation.valid || !validation.realPath || validation.fd === undefined) {
					writeJson(res, 400, { status: "error", error: validation.error ?? "Invalid path" });
					return;
				}

				const sourceFd = validation.fd;
				try {
					// Check file size and nlink using the already-opened fd (prevents TOCTOU)
					const stat = fs.fstatSync(sourceFd);

					// Re-check nlink on the actual opened fd (covers lstat→open race)
					if (stat.nlink > 1) {
						logger.warn(
							{ path: validation.realPath, nlink: stat.nlink },
							"rejected hardlinked file (fstat)",
						);
						writeJson(res, 400, { status: "error", error: "Hard-linked files are not allowed" });
						return;
					}

					const fileSize = stat.size;
					if (fileSize > MAX_ATTACHMENT_SIZE) {
						writeJson(res, 413, { status: "error", error: "File too large" });
						return;
					}

					// Determine filename
					const originalFilename = path.basename(validation.realPath);
					const requestedFilename = typed.filename?.trim();
					const finalFilename = buildAttachmentFilename(
						requestedFilename || originalFilename,
						undefined,
					);

					// Copy to documents directory using the fd (atomic, no TOCTOU)
					const documentsDir = await ensureDocumentsDir();
					const destPath = path.join(documentsDir, finalFilename);

					// Read from fd and write to dest
					const buffer = Buffer.alloc(fileSize);
					fs.readSync(sourceFd, buffer, 0, fileSize, 0);
					await fs.promises.writeFile(destPath, buffer, { mode: 0o600 });

					logger.info(
						{ sourcePath: validation.realPath, destPath, size: fileSize },
						"delivered local file to outbox",
					);

					writeJson(res, 200, {
						status: "ok",
						path: destPath,
						filename: finalFilename,
						size: fileSize,
					});
				} catch (err) {
					logger.error(
						{ error: String(err), sourcePath: validation.realPath },
						"failed to copy local file",
					);
					writeJson(res, 500, { status: "error", error: "Copy failed" });
				} finally {
					fs.closeSync(sourceFd);
				}
				return;
			}

			if (req.url === "/v1/attachment/deliver") {
				const typed = parsed as AttachmentDeliverRequest;
				const inline = typeof typed.inline === "string" ? typed.inline.trim() : "";
				if (!inline) {
					writeJson(res, 400, { status: "error", error: "Missing inline content" });
					return;
				}

				// Validate base64 format
				if (!/^[A-Za-z0-9+/=]+$/.test(inline)) {
					writeJson(res, 400, { status: "error", error: "Invalid base64 content" });
					return;
				}

				// Decode base64
				const buffer = Buffer.from(inline, "base64");
				if (buffer.length === 0) {
					writeJson(res, 400, { status: "error", error: "Empty content" });
					return;
				}
				if (buffer.length > MAX_ATTACHMENT_SIZE) {
					writeJson(res, 413, { status: "error", error: "File too large" });
					return;
				}

				// Build filename
				const safeFilename = buildAttachmentFilename(typed.filename, typed.mimeType);
				const documentsDir = await ensureDocumentsDir();
				const destPath = path.join(documentsDir, safeFilename);

				try {
					await fs.promises.writeFile(destPath, buffer, { mode: 0o600 });
					logger.info(
						{ destPath, size: buffer.length, filename: safeFilename },
						"delivered inline attachment to outbox",
					);
					writeJson(res, 200, {
						status: "ok",
						path: destPath,
						filename: safeFilename,
						size: buffer.length,
					});
				} catch (err) {
					logger.error({ error: String(err) }, "failed to write inline attachment");
					writeJson(res, 500, { status: "error", error: "Write failed" });
				}
				return;
			}

			writeJson(res, 404, { error: "Not found." });
		} catch (err) {
			logger.error({ error: String(err) }, "capability request failed");
			if (String(err).includes("Body too large")) {
				writeJson(res, 413, { error: "Request body too large." });
			} else {
				writeJson(res, 500, { error: "Capability request failed." });
			}
		} finally {
			lane.inFlight = Math.max(0, lane.inFlight - 1);
		}
	});

	server.listen(port, host, () => {
		logger.info({ host, port }, "capability server listening");
	});

	return server;
}
