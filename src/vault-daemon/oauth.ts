/**
 * OAuth2 token refresh handling.
 *
 * The vault sidecar stores refresh tokens and handles token refresh internally.
 * Connectors only see valid access tokens - they never handle refresh logic.
 *
 * NOTE: This module performs outbound HTTP to token endpoints during refresh.
 * In production, the vault container MUST allow egress to OAuth token endpoints.
 *
 * Security:
 * - Refresh tokens stored encrypted in vault
 * - Access tokens cached in memory with expiry
 * - Token refresh happens automatically before expiry
 * - Timeout enforced on token endpoint requests
 */

import { fetchWithTimeout } from "../infra/timeout.js";
import { getChildLogger } from "../logging.js";
import { sanitizeError } from "../utils.js";
import type { OAuth2Credential } from "./protocol.js";

const logger = getChildLogger({ module: "vault-oauth" });

// Token endpoint request timeout (30 seconds)
const TOKEN_REQUEST_TIMEOUT_MS = 30 * 1000;

// ═══════════════════════════════════════════════════════════════════════════════
// Token Cache
// ═══════════════════════════════════════════════════════════════════════════════

interface CachedToken {
	accessToken: string;
	expiresAt: number; // Unix timestamp (ms)
}

// In-memory cache of access tokens (keyed by target)
const tokenCache = new Map<string, CachedToken>();

// In-flight refresh deduplication (prevents thundering herd)
// Concurrent requests for the same target share a single refresh operation
const inFlightRefresh = new Map<string, Promise<GetTokenResponse>>();

// Buffer before expiry to refresh (5 minutes)
const EXPIRY_BUFFER_MS = 5 * 60 * 1000;

// ═══════════════════════════════════════════════════════════════════════════════
// Token Refresh Response
// ═══════════════════════════════════════════════════════════════════════════════

interface TokenResponse {
	access_token: string;
	token_type: string;
	expires_in?: number; // seconds
	refresh_token?: string; // Some providers return a new refresh token
	scope?: string;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Public API
// ═══════════════════════════════════════════════════════════════════════════════

export interface GetTokenResult {
	ok: true;
	token: string;
	expiresAt: number; // Unix timestamp in milliseconds
	newRefreshToken?: string; // Present if provider rotated the refresh token
}

export interface GetTokenError {
	ok: false;
	error: string;
}

export type GetTokenResponse = GetTokenResult | GetTokenError;

export interface GetAccessTokenOptions {
	/**
	 * Invoked ONCE inside the single-flight refresh before caching or resolving
	 * any waiting callers when the OAuth2 provider rotates the refresh token.
	 */
	onRefreshTokenRotated?: (newRefreshToken: string) => Promise<void>;
}

function scrubOAuthErrorText(text: string, credential: OAuth2Credential): string {
	let scrubbed = text;
	for (const secret of [credential.refreshToken, credential.clientSecret]) {
		if (secret && secret.length >= 4) {
			scrubbed = scrubbed.replaceAll(secret, "[REDACTED]");
			const encoded = encodeURIComponent(secret);
			if (encoded !== secret) {
				scrubbed = scrubbed.replaceAll(encoded, "[REDACTED]");
			}
		}
	}
	scrubbed = scrubbed.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]");
	scrubbed = scrubbed.replace(/\bsk-(?:ant|proj|[A-Za-z0-9])[A-Za-z0-9_-]{8,}\b/g, "[REDACTED]");
	return scrubbed;
}

/**
 * Get a valid access token for an OAuth2 credential.
 * Handles automatic refresh if the cached token is expired or about to expire.
 *
 * SECURITY: Uses in-flight deduplication to prevent thundering herd - concurrent
 * requests for the same target share a single refresh operation. If the provider
 * rotates refresh tokens, `onRefreshTokenRotated` executes once inside the
 * single-flight refresh before resolving callers.
 *
 * @param target - The target (host) this credential is for (used as cache key)
 * @param credential - The OAuth2 credential with refresh token
 * @param options - Optional rotation persistence hook
 * @returns The current valid access token and its expiry, plus new refresh token if rotated
 */
export async function getAccessToken(
	target: string,
	credential: OAuth2Credential,
	options?: GetAccessTokenOptions,
): Promise<GetTokenResponse> {
	const now = Date.now();

	// Check cache first
	const cached = tokenCache.get(target);
	if (cached && cached.expiresAt > now + EXPIRY_BUFFER_MS) {
		logger.debug(
			{ target, expiresIn: Math.floor((cached.expiresAt - now) / 1000) },
			"using cached token",
		);
		return {
			ok: true,
			token: cached.accessToken,
			expiresAt: cached.expiresAt,
		};
	}

	// Check if there's already a refresh in progress for this target
	const existingRefresh = inFlightRefresh.get(target);
	if (existingRefresh) {
		logger.debug({ target }, "waiting for in-flight refresh");
		return existingRefresh;
	}

	// Start a new refresh and add it to the in-flight map
	const refreshPromise = doTokenRefresh(target, credential, options?.onRefreshTokenRotated);
	inFlightRefresh.set(target, refreshPromise);

	try {
		return await refreshPromise;
	} finally {
		// Clean up the in-flight entry
		inFlightRefresh.delete(target);
	}
}

/**
 * Internal: Actually perform the token refresh.
 */
async function doTokenRefresh(
	target: string,
	credential: OAuth2Credential,
	onRefreshTokenRotated?: (newRefreshToken: string) => Promise<void>,
): Promise<GetTokenResponse> {
	const now = Date.now();
	logger.info({ target }, "refreshing OAuth2 token");

	try {
		const tokenResponse = await refreshToken(credential);

		// Calculate expiry (default 1 hour if not provided)
		const expiresInMs = (tokenResponse.expires_in ?? 3600) * 1000;
		const expiresAt = now + expiresInMs;

		// Check for refresh token rotation and persist ONCE under lock BEFORE
		// caching the access token or resolving waiting callers.
		const rotatedRefreshToken =
			tokenResponse.refresh_token && tokenResponse.refresh_token !== credential.refreshToken
				? tokenResponse.refresh_token
				: undefined;
		if (rotatedRefreshToken) {
			logger.info({ target }, "OAuth2 provider rotated refresh token");
			if (onRefreshTokenRotated) {
				await onRefreshTokenRotated(rotatedRefreshToken);
			}
		}

		// Cache the token only after any refresh token rotation is durably persisted
		tokenCache.set(target, {
			accessToken: tokenResponse.access_token,
			expiresAt,
		});

		logger.info({ target, expiresIn: tokenResponse.expires_in ?? 3600 }, "OAuth2 token refreshed");

		return {
			ok: true,
			token: tokenResponse.access_token,
			expiresAt,
			newRefreshToken: rotatedRefreshToken,
		};
	} catch (err) {
		// SECURITY: Sanitize and scrub error to prevent URL/secret leakage in logs AND returned errors
		const sanitized = scrubOAuthErrorText(sanitizeError(err), credential);
		logger.error({ target, error: sanitized }, "OAuth2 token refresh failed");
		return {
			ok: false,
			error: `Token refresh failed: ${sanitized}`,
		};
	}
}

/**
 * Invalidate a cached token (e.g., when credential is deleted).
 */
export function invalidateToken(target: string): void {
	tokenCache.delete(target);
	logger.debug({ target }, "invalidated cached token");
}

/**
 * Clear all cached tokens.
 */
export function clearTokenCache(): void {
	tokenCache.clear();
	logger.debug("cleared all cached tokens");
}

// ═══════════════════════════════════════════════════════════════════════════════
// Token Refresh
// ═══════════════════════════════════════════════════════════════════════════════

async function refreshToken(credential: OAuth2Credential): Promise<TokenResponse> {
	const payload: Record<string, string> = {
		grant_type: "refresh_token",
		client_id: credential.clientId,
		refresh_token: credential.refreshToken,
	};

	if (credential.clientSecret) {
		payload.client_secret = credential.clientSecret;
	}

	if (credential.scope) {
		payload.scope = credential.scope;
	}

	const tokenRequest =
		credential.tokenRequestFormat === "json"
			? {
					contentType: "application/json",
					body: JSON.stringify(payload),
				}
			: {
					contentType: "application/x-www-form-urlencoded",
					body: new URLSearchParams(payload).toString(),
				};

	const response = await fetchWithTimeout(
		credential.tokenEndpoint,
		{
			method: "POST",
			headers: {
				"Content-Type": tokenRequest.contentType,
			},
			body: tokenRequest.body,
			// SECURITY: Disable redirects - a redirect from a token endpoint is an error.
			// Following redirects could leak client_secret and refresh_token.
			redirect: "error",
		},
		TOKEN_REQUEST_TIMEOUT_MS,
	);

	if (!response.ok) {
		const errorText = scrubOAuthErrorText(await response.text(), credential);
		throw new Error(`Token endpoint returned ${response.status}: ${errorText}`);
	}

	const tokenResponse = (await response.json()) as TokenResponse;

	if (!tokenResponse.access_token) {
		throw new Error("Token endpoint did not return access_token");
	}

	return tokenResponse;
}

// ═══════════════════════════════════════════════════════════════════════════════
// Cleanup Timer
// ═══════════════════════════════════════════════════════════════════════════════

let cleanupTimer: NodeJS.Timeout | null = null;

/**
 * Start the token cache cleanup timer.
 * Removes expired tokens periodically.
 */
export function startCleanupTimer(): void {
	if (cleanupTimer) return;

	cleanupTimer = setInterval(() => {
		const now = Date.now();
		for (const [target, cached] of tokenCache.entries()) {
			if (cached.expiresAt <= now) {
				tokenCache.delete(target);
				logger.debug({ target }, "removed expired token from cache");
			}
		}
	}, 60 * 1000); // Every minute

	cleanupTimer.unref();
}

/**
 * Stop the token cache cleanup timer.
 */
export function stopCleanupTimer(): void {
	if (cleanupTimer) {
		clearInterval(cleanupTimer);
		cleanupTimer = null;
	}
}
