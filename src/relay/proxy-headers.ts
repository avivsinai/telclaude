/**
 * Shared request/response header filtering and error-body secret scrubbing
 * for relay proxy modules.
 *
 * Security properties:
 * - Strips standard hop-by-hop headers AND RFC 7230 §6.1 Connection-nominated headers
 * - Strips sensitive client headers (cookie, origin, referer, x-forwarded-for, etc.)
 * - Strips content-encoding because fetch() auto-decompresses, and content-length
 *   when upstream used content-encoding or when an error body is rewritten
 * - Scrubs reflected credentials (exact injected tokens, Bearer, sk-*) from 4xx/5xx bodies
 */

import type http from "node:http";

export const EXCLUDED_RESPONSE_HEADERS = new Set([
	"transfer-encoding",
	"connection",
	"keep-alive",
	"content-encoding",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"upgrade",
	"set-cookie",
]);

export const BASE_BLOCKED_REQUEST_HEADERS = new Set([
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
	"host",
	"content-length",
	"authorization",
	"x-api-key",
	"accept-encoding",
	"cookie",
	"set-cookie",
	"origin",
	"referer",
	"x-forwarded-for",
	"x-forwarded-host",
	"x-forwarded-proto",
	"forwarded",
	"x-real-ip",
]);

/**
 * Parse RFC 7230 §6.1 Connection header field values to find additional
 * hop-by-hop headers nominated for stripping by the sender.
 */
export function extractConnectionNominatedHeaders(
	connectionHeader: string | string[] | null | undefined,
): Set<string> {
	const nominated = new Set<string>();
	if (!connectionHeader) return nominated;
	const raw = Array.isArray(connectionHeader) ? connectionHeader.join(",") : connectionHeader;
	for (const token of raw.split(",")) {
		const name = token.trim().toLowerCase();
		if (name) nominated.add(name);
	}
	return nominated;
}

/**
 * Filter inbound request headers before forwarding upstream.
 * Strips hop-by-hop headers, RFC 7230 Connection-nominated headers,
 * sensitive identity/forwarding headers, and any caller-provided blocked headers.
 */
export function filterRequestHeaders(
	headers: http.IncomingHttpHeaders,
	extraBlocked?: ReadonlySet<string>,
): Record<string, string> {
	const filtered: Record<string, string> = {};
	const connectionNominated = extractConnectionNominatedHeaders(headers.connection);

	for (const [key, value] of Object.entries(headers)) {
		if (!key || value === undefined) continue;
		const lower = key.toLowerCase();
		if (BASE_BLOCKED_REQUEST_HEADERS.has(lower)) continue;
		if (connectionNominated.has(lower)) continue;
		if (extraBlocked?.has(lower)) continue;
		filtered[key] = Array.isArray(value) ? value.join(",") : value;
	}

	return filtered;
}

/**
 * Forward upstream response headers to the client response,
 * filtering out hop-by-hop, Connection-nominated, and decoded headers.
 */
export function forwardResponseHeaders(
	upstream: Response,
	res: http.ServerResponse,
	options: { stripContentLength?: boolean } = {},
): void {
	const hadContentEncoding = upstream.headers.has("content-encoding");
	const connectionNominated = extractConnectionNominatedHeaders(upstream.headers.get("connection"));
	upstream.headers.forEach((value, key) => {
		const lower = key.toLowerCase();
		if (EXCLUDED_RESPONSE_HEADERS.has(lower)) return;
		if (connectionNominated.has(lower)) return;
		// If upstream used content-encoding or we are rewriting the body, strip content-length
		if ((hadContentEncoding || options.stripContentLength) && lower === "content-length") return;
		res.setHeader(key, value);
	});
}

const DEFAULT_MAX_ERROR_BODY_BYTES = 256 * 1024;

/**
 * Read a bounded text body from an upstream 4xx/5xx response.
 */
export async function readBoundedErrorBody(
	upstream: Response,
	maxBytes = DEFAULT_MAX_ERROR_BODY_BYTES,
): Promise<string> {
	if (!upstream.body) return "";
	const reader = upstream.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	try {
		while (true) {
			const { done, value } = await reader.read();
			if (done) break;
			if (!value) continue;
			const remaining = maxBytes - total;
			if (remaining <= 0) {
				await reader.cancel().catch(() => {});
				break;
			}
			if (value.byteLength > remaining) {
				chunks.push(value.subarray(0, remaining));
				total += remaining;
				await reader.cancel().catch(() => {});
				break;
			}
			chunks.push(value);
			total += value.byteLength;
		}
	} finally {
		reader.releaseLock();
	}
	return Buffer.concat(chunks).toString("utf8");
}

/**
 * Scrub reflected credentials (exact injected tokens, Bearer headers, API keys,
 * and JSON OAuth token fields) from upstream error bodies or logs.
 */
export function scrubReflectedSecrets(
	text: string,
	injectedSecrets: readonly (string | null | undefined)[] = [],
): string {
	let scrubbed = text;
	for (const secret of injectedSecrets) {
		if (!secret || secret.length < 6) continue;
		if (scrubbed.includes(secret)) {
			scrubbed = scrubbed.replaceAll(secret, "[REDACTED]");
		}
		const encoded = encodeURIComponent(secret);
		if (encoded !== secret && scrubbed.includes(encoded)) {
			scrubbed = scrubbed.replaceAll(encoded, "[REDACTED]");
		}
	}
	scrubbed = scrubbed.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]");
	scrubbed = scrubbed.replace(/\bsk-(?:ant|proj|[A-Za-z0-9])[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]");
	scrubbed = scrubbed.replace(
		/("(?:access_token|refresh_token|client_secret|id_token)"\s*:\s*")[^"]+(")/gi,
		"$1[REDACTED]$2",
	);
	return scrubbed;
}
