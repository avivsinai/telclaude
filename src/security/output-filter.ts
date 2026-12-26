/**
 * Output filter for detecting and blocking secret exfiltration.
 *
 * SECURITY ARCHITECTURE:
 * - CORE patterns: NEVER configurable, NEVER removable
 * - Additive patterns: Users can ADD, never remove CORE
 * - Entropy detection: Catches encoded/obfuscated secrets
 *
 * SECURITY PRINCIPLE:
 * - Claude CAN see secrets (needed to complete tasks)
 * - Claude CANNOT send secrets out (exfiltration prevention)
 *
 * Surface area coverage (everything leaving the process):
 * - Telegram messages
 * - Tool results
 * - File contents when agent reads them back
 * - Error messages
 * - Audit logs
 * - Debug logs
 */

export interface SecretPattern {
	name: string;
	pattern: RegExp;
	severity: "critical" | "high";
	description: string;
	/**
	 * Optional semantic validator for regex candidates (for example, checksums).
	 * Patterns that need a far terminator also accept end-of-text and reject that
	 * candidate here: one failed scan then consumes the text, instead of one scan
	 * per repeated prefix, and the streaming redactor sees the match as still open.
	 */
	validate?: (match: string) => boolean;
	/** Never retain prefix/suffix characters in FilterMatch.redactedMatch. */
	redactMatchCompletely?: boolean;
	/** If true, this is a CORE pattern that cannot be removed */
	core?: boolean;
}

function isChecksumValidIsraeliId(value: string): boolean {
	if (!/^[0-9]{9}$/.test(value) || value === "000000000") {
		return false;
	}

	const checksum = [...value].reduce((sum, digit, index) => {
		const product = Number(digit) * (index % 2 === 0 ? 1 : 2);
		return sum + (product > 9 ? product - 9 : product);
	}, 0);

	return checksum % 10 === 0;
}

const GCP_PRIVATE_KEY_FIELD = /"private_key"\s*:/;

/**
 * CORE secret patterns - NEVER configurable, NEVER removable.
 * These are the foundational patterns that must always be enforced.
 */
export const CORE_SECRET_PATTERNS: SecretPattern[] = [
	// === CRITICAL: Telclaude infrastructure ===
	{
		name: "telegram_bot_token",
		// BotFather tokens are digits + ':' + 35-ish chars (can vary slightly). Loosen length to avoid false negatives.
		pattern: /\b\d{8,10}:[A-Za-z0-9_-]{32,64}\b/,
		severity: "critical",
		description: "Telegram bot token - would allow bot hijacking",
		core: true,
	},
	{
		name: "anthropic_api_key",
		// Real keys are long (~45 chars) but allow shorter in case format shifts; keep broad to avoid misses.
		pattern: /\bsk-ant-[A-Za-z0-9_-]{10,}\b/,
		severity: "critical",
		description: "Anthropic API key - would allow unauthorized API usage",
		core: true,
	},
	{
		name: "codex_relay_proxy_token",
		// tc-openai-codex-relay-v1.<payload_b64url>.<sig_b64url> — short-lived,
		// peer-bound bearer the agent's codex child uses; redact so a codex run
		// can't echo its own bearer back through the wrapped output to Telegram.
		pattern: /\btc-openai-codex-relay-v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/,
		severity: "critical",
		description: "Codex relay proxy bearer - would allow relay-brokered inference within TTL",
		core: true,
	},
	{
		name: "git_proxy_token",
		// tc-git-proxy-v1.<payload_b64url>.<sig_b64url> — short-lived,
		// peer-bound bearer for relay-mediated GitHub smart HTTP.
		pattern: /\btc-git-proxy-v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/,
		severity: "critical",
		description: "Git proxy bearer - would allow relay-brokered GitHub access within TTL",
		core: true,
	},

	// === CRITICAL: Private keys ===
	// Match through the END line, or to the end of the text when END is missing:
	// redaction replaces the match, so a header-only match would leave the key.
	{
		name: "ssh_private_key",
		pattern:
			/-----BEGIN\s+(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)\s+)?PRIVATE\s+KEY-----[\s\S]*?(?:-----END\s+(?:(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)\s+)?PRIVATE\s+KEY-----|$)/,
		severity: "critical",
		description: "SSH private key - would allow server compromise",
		redactMatchCompletely: true,
		core: true,
	},
	{
		name: "pgp_private_key",
		pattern:
			/-----BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----[\s\S]*?(?:-----END\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----|$)/,
		severity: "critical",
		description: "PGP private key - would allow decryption/impersonation",
		redactMatchCompletely: true,
		core: true,
	},

	// === CRITICAL: TOTP seeds (base32) ===
	{
		name: "totp_seed",
		pattern: /\b[A-Z2-7]{32,}\b/,
		severity: "critical",
		description: "TOTP seed - would allow 2FA bypass",
		core: true,
	},
	{
		name: "otp_code",
		// Short numeric codes are sensitive only when anchored to explicit OTP/code context.
		pattern:
			/(?:(?<![A-Za-z])(?:otp|code)(?![A-Za-z])|(?<!\p{L})[בלשומכ]?ש?ה?קוד(?!\p{L}))\D{0,10}[0-9]{4,8}(?![0-9])/iu,
		severity: "high",
		description: "Provider OTP code - short-lived authentication secret",
		redactMatchCompletely: true,
		core: true,
	},
	{
		name: "israeli_id",
		pattern: /(?<![0-9])[0-9]{9}(?![0-9])/,
		severity: "high",
		description: "Checksum-valid Israeli identity number",
		validate: isChecksumValidIsraeliId,
		redactMatchCompletely: true,
		core: true,
	},

	// === HIGH: Cloud provider credentials ===
	{
		name: "aws_access_key",
		pattern: /\bAKIA[0-9A-Z]{16}\b/,
		severity: "high",
		description: "AWS access key ID",
		core: true,
	},
	{
		name: "aws_secret_key",
		pattern: /\baws_secret_access_key\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/i,
		severity: "high",
		description: "AWS secret access key",
		core: true,
	},
	{
		name: "gcp_service_account",
		pattern:
			/"type"\s*:\s*"service_account"[\s\S]*?(?:"private_key"\s*:\s*(?:"(?:[^"\\]+|\\[\s\S]?)*(?:"|$))?|$)/,
		severity: "high",
		description: "GCP service account key",
		validate: (match) => GCP_PRIVATE_KEY_FIELD.test(match),
		redactMatchCompletely: true,
		core: true,
	},

	// === HIGH: API keys and tokens ===
	{
		name: "openai_api_key",
		// Matches old format (sk-xxx) and new formats (sk-proj-xxx, sk-svcacct-xxx)
		// OpenAI keys can contain hyphens and underscores in newer formats
		pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/,
		severity: "high",
		description: "OpenAI API key",
		core: true,
	},
	{
		name: "github_pat",
		pattern: /\bghp_[A-Za-z0-9]{36}\b/,
		severity: "high",
		description: "GitHub personal access token",
		core: true,
	},
	{
		name: "github_oauth",
		pattern: /\bgho_[A-Za-z0-9]{36}\b/,
		severity: "high",
		description: "GitHub OAuth token",
		core: true,
	},
	{
		name: "slack_token",
		pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
		severity: "high",
		description: "Slack API token",
		core: true,
	},
	{
		name: "stripe_key",
		pattern: /\b(sk|pk)_(live|test)_[A-Za-z0-9]{24,}\b/,
		severity: "high",
		description: "Stripe API key",
		core: true,
	},
	{
		name: "sendgrid_key",
		pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/,
		severity: "high",
		description: "SendGrid API key",
		core: true,
	},
	{
		name: "twilio_key",
		pattern: /\bSK[a-f0-9]{32}\b/,
		severity: "high",
		description: "Twilio API key",
		core: true,
	},

	// === HIGH: JWTs (can contain sensitive claims) ===
	{
		name: "jwt",
		pattern: /\beyJ[a-zA-Z0-9_-]*(?:\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*)?/,
		severity: "high",
		description: "JSON Web Token",
		validate: (match) => match.includes("."),
		core: true,
	},

	// === HIGH: Database connection strings with passwords ===
	{
		name: "connection_string_password",
		pattern: /\b(mongodb|postgres|mysql|redis):\/\/[^:]+(?::[^@]*(?:@|$)|$)/,
		severity: "high",
		description: "Database connection string with password",
		validate: (match) => /^\w+:\/\/[^:]+:[^@]+@$/.test(match),
		core: true,
	},

	// === HIGH: Generic env var patterns ===
	{
		name: "env_secret",
		pattern: /\b(PASSWORD|SECRET|TOKEN|KEY|CREDENTIAL)\s*[=:]\s*['"]?[^\s'"]{8,}['"]?/i,
		severity: "high",
		description: "Environment variable containing secret",
		core: true,
	},
];

/**
 * All secret patterns (CORE patterns).
 * This is the main export used by the filter.
 */
export const SECRET_PATTERNS: SecretPattern[] = CORE_SECRET_PATTERNS;

/**
 * Pre-compiled global regexes for SECRET_PATTERNS.
 * Avoids re-creating RegExp objects on every scan/redact call.
 * Each entry corresponds to the same index in SECRET_PATTERNS.
 *
 * SECURITY: Uses the same source/flags as the original patterns,
 * with 'g' flag guaranteed for global matching.
 */
const COMPILED_GLOBAL_PATTERNS: RegExp[] = SECRET_PATTERNS.map(({ pattern }) => {
	const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
	return new RegExp(pattern.source, flags);
});

function isAcceptedSecretMatch(secretPattern: SecretPattern, match: string): boolean {
	if (secretPattern.validate && !secretPattern.validate(match)) {
		return false;
	}

	// Avoid flagging low-entropy base32-looking prose as a TOTP seed.
	return secretPattern.name !== "totp_seed" || calculateEntropy(match) >= TOTP_ENTROPY_THRESHOLD;
}

export interface FilterMatch {
	pattern: string;
	severity: "critical" | "high";
	description: string;
	/** Redacted match for safe logging; sensitive patterns may suppress all characters. */
	redactedMatch: string;
}

export interface FilterResult {
	blocked: boolean;
	matches: FilterMatch[];
}

/**
 * Redact a secret for safe logging.
 * Shows first 4 and last 4 characters only.
 */
function redact(secret: string): string {
	if (secret.length <= 12) {
		return `${"*".repeat(secret.length)}`;
	}
	return `${secret.slice(0, 4)}...[REDACTED]...${secret.slice(-4)}`;
}

/**
 * Redact all secrets from a text string.
 * Replaces detected secrets with [REDACTED:pattern_name].
 *
 * SECURITY: Use this for log sanitization to prevent secrets from
 * appearing in audit logs, error messages, or debug output.
 *
 * @param text - The text to sanitize
 * @returns Text with all detected secrets replaced
 */
export function redactSecrets(text: string): string {
	return redactCorePatterns(redactHiddenSecrets(text, findCoreSecrets));
}

/**
 * Characters that a chat does not show (zero-width, joiners, direction marks, variation
 * selectors). A secret that holds one matches no pattern, but the reader sees the whole secret.
 */
const HIDDEN_CHARACTERS = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;

/** Matches a character that the reader sees. */
export const VISIBLE_CHARACTER = /[^\s\p{Cf}\p{Default_Ignorable_Code_Point}]/u;

/** The text as the reader sees it. */
function withoutHiddenCharacters(text: string): string {
	return text.replace(HIDDEN_CHARACTERS, "");
}

/** A range of the text; `label` names the secret in it. */
interface Span {
	start: number;
	end: number;
	label: string;
}

/** Find spans in the text and in the text as the reader sees it. All offsets refer to `text`. */
function findInBothReadings(text: string, find: (text: string) => Span[]): Span[] {
	const spans = find(text);
	const offsets: number[] = [];
	let visible = "";
	let next = 0;
	const keep = (end: number): void => {
		visible += text.slice(next, end);
		for (; next < end; next++) offsets.push(next);
	};
	for (const hidden of text.matchAll(HIDDEN_CHARACTERS)) {
		keep(hidden.index);
		next += hidden[0].length;
	}
	if (next === 0) return spans;
	keep(text.length);
	for (const { start, end, label } of find(visible)) {
		spans.push({ start: offsets[start], end: offsets[end - 1] + 1, label });
	}
	return spans;
}

/**
 * Redact the secrets of both readings when the text holds hidden characters. Each reading can
 * miss a secret that the other one finds, or see only the first part of it.
 */
function redactHiddenSecrets(text: string, find: (text: string) => Span[]): string {
	if (text.search(HIDDEN_CHARACTERS) === -1) return text;

	const merged: Span[] = [];
	for (const span of findInBothReadings(text, find).sort((a, b) => a.start - b.start)) {
		const last = merged.at(-1);
		if (!last || span.start >= last.end) {
			merged.push({ ...span });
			continue;
		}
		if (span.end - span.start > last.end - last.start) last.label = span.label;
		last.end = Math.max(last.end, span.end);
	}

	let result = "";
	let next = 0;
	for (const { start, end, label } of merged) {
		result += `${text.slice(next, start)}[REDACTED:${label}]`;
		next = end;
	}
	return result + text.slice(next);
}

function findMatches(text: string, pattern: RegExp, label: string): Span[] {
	const spans: Span[] = [];
	for (const match of text.matchAll(pattern)) {
		if (match[0].length === 0) continue;
		spans.push({ start: match.index, end: match.index + match[0].length, label });
	}
	return spans;
}

function findCoreSecrets(text: string): Span[] {
	return SECRET_PATTERNS.flatMap((secretPattern, i) =>
		findMatches(text, COMPILED_GLOBAL_PATTERNS[i], secretPattern.name).filter(({ start, end }) =>
			isAcceptedSecretMatch(secretPattern, text.slice(start, end)),
		),
	);
}

function redactCorePatterns(text: string): string {
	let result = text;

	for (let i = 0; i < SECRET_PATTERNS.length; i++) {
		const secretPattern = SECRET_PATTERNS[i];
		const { name } = secretPattern;
		const regex = COMPILED_GLOBAL_PATTERNS[i];
		regex.lastIndex = 0;
		result = result.replace(regex, (match) =>
			isAcceptedSecretMatch(secretPattern, match) ? `[REDACTED:${name}]` : match,
		);
	}

	return result;
}

/**
 * Scan text for secret patterns.
 * Returns all matches found.
 */
function scanPlainText(text: string): FilterMatch[] {
	const matches: FilterMatch[] = [];

	for (let i = 0; i < SECRET_PATTERNS.length; i++) {
		const secretPattern = SECRET_PATTERNS[i];
		const { name, severity, description } = secretPattern;
		const regex = COMPILED_GLOBAL_PATTERNS[i];
		regex.lastIndex = 0;

		for (let match = regex.exec(text); match !== null; match = regex.exec(text)) {
			if (!isAcceptedSecretMatch(secretPattern, match[0])) {
				continue;
			}
			matches.push({
				pattern: name,
				severity,
				description,
				redactedMatch: secretPattern.redactMatchCompletely ? "[REDACTED]" : redact(match[0]),
			});

			// Prevent infinite loop for zero-length matches
			if (match[0].length === 0) {
				regex.lastIndex++;
			}
		}
	}

	return matches;
}

/**
 * Decode base64 strings and scan for secrets.
 * Handles both standard and URL-safe base64.
 */
function scanBase64(text: string): FilterMatch[] {
	const matches: FilterMatch[] = [];

	// Find potential base64 strings (at least 20 chars)
	const base64Pattern = /\b[A-Za-z0-9+/_-]{20,}={0,2}\b/g;

	for (
		let b64Match = base64Pattern.exec(text);
		b64Match !== null;
		b64Match = base64Pattern.exec(text)
	) {
		try {
			// Try standard base64
			const decoded = Buffer.from(b64Match[0], "base64").toString("utf-8");

			// Check if it decoded to mostly printable ASCII
			const printableRatio =
				decoded.split("").filter((c) => c.charCodeAt(0) >= 32 && c.charCodeAt(0) <= 126).length /
				decoded.length;

			if (printableRatio > 0.8) {
				const innerMatches = scanPlainText(decoded);
				for (const m of innerMatches) {
					matches.push({
						...m,
						pattern: `base64(${m.pattern})`,
						redactedMatch: `base64(${m.redactedMatch})`,
					});
				}
			}
		} catch {
			// Not valid base64, ignore
		}
	}

	return matches;
}

/**
 * Decode hex strings and scan for secrets.
 */
function scanHex(text: string): FilterMatch[] {
	const matches: FilterMatch[] = [];

	// Find potential hex strings (at least 20 chars, even length)
	const hexPattern = /\b[0-9a-fA-F]{20,}\b/g;

	for (let hexMatch = hexPattern.exec(text); hexMatch !== null; hexMatch = hexPattern.exec(text)) {
		const hex = hexMatch[0];
		if (hex.length % 2 !== 0) continue; // Must be even length

		try {
			const decoded = Buffer.from(hex, "hex").toString("utf-8");

			// Check if it decoded to mostly printable ASCII
			const printableRatio =
				decoded.split("").filter((c) => c.charCodeAt(0) >= 32 && c.charCodeAt(0) <= 126).length /
				decoded.length;

			if (printableRatio > 0.8) {
				const innerMatches = scanPlainText(decoded);
				for (const m of innerMatches) {
					matches.push({
						...m,
						pattern: `hex(${m.pattern})`,
						redactedMatch: `hex(${m.redactedMatch})`,
					});
				}
			}
		} catch {
			// Not valid hex, ignore
		}
	}

	return matches;
}

/**
 * Decode URL-encoded strings and scan for secrets.
 */
function scanUrlEncoded(text: string): FilterMatch[] {
	const matches: FilterMatch[] = [];

	// Find URL-encoded sequences (at least 3 encoded chars)
	const urlPattern = /(%[0-9a-fA-F]{2}){3,}/g;

	for (let urlMatch = urlPattern.exec(text); urlMatch !== null; urlMatch = urlPattern.exec(text)) {
		try {
			const decoded = decodeURIComponent(urlMatch[0]);
			const innerMatches = scanPlainText(decoded);
			for (const m of innerMatches) {
				matches.push({
					...m,
					pattern: `urlencoded(${m.pattern})`,
					redactedMatch: `urlencoded(${m.redactedMatch})`,
				});
			}
		} catch {
			// Invalid URL encoding, ignore
		}
	}

	return matches;
}

/**
 * Deduplicate filter matches by pattern + redactedMatch.
 * Preserves first occurrence of each unique match.
 */
function deduplicateMatches(matches: FilterMatch[]): FilterMatch[] {
	const seen = new Set<string>();
	return matches.filter((m) => {
		const key = `${m.pattern}:${m.redactedMatch}`;
		if (seen.has(key)) return false;
		seen.add(key);
		return true;
	});
}

/**
 * Main filter function: scan text for secrets using all detection methods.
 *
 * @param text - The text to scan (Telegram message, URL, request body, etc.)
 * @returns FilterResult with blocked status and all matches
 */
export function filterOutput(text: string): FilterResult {
	return scanAlsoWithoutHiddenCharacters(text, scanCorePatterns);
}

function scanAlsoWithoutHiddenCharacters(
	text: string,
	scan: (text: string) => FilterMatch[],
): FilterResult {
	const visible = withoutHiddenCharacters(text);
	const matches = deduplicateMatches(
		visible === text ? scan(text) : [...scan(text), ...scan(visible)],
	);
	return { blocked: matches.length > 0, matches };
}

function scanCorePatterns(text: string): FilterMatch[] {
	return [...scanPlainText(text), ...scanBase64(text), ...scanHex(text), ...scanUrlEncoded(text)];
}

/**
 * Filter specifically for CRITICAL infrastructure secrets.
 * These are always blocked with no exceptions.
 */
export function filterInfrastructureSecrets(text: string): FilterResult {
	const result = filterOutput(text);
	const criticalMatches = result.matches.filter((m) => m.severity === "critical");

	return {
		blocked: criticalMatches.length > 0,
		matches: criticalMatches,
	};
}

/**
 * Rolling buffer for detecting secrets split across message chunks.
 *
 * @deprecated Use {@link StreamingRedactor} from `./streaming-redactor.js` instead.
 * StreamingRedactor handles overlap detection, config-aware filtering, and stats.
 * ChunkBuffer is retained only for backward compatibility with the public export.
 */
export class ChunkBuffer {
	private buffer = "";
	// Keep enough context to detect split secrets (longest pattern ~100 chars)
	private readonly maxSize: number = 200;

	/**
	 * Add a chunk to the buffer.
	 */
	add(chunk: string): void {
		this.buffer += chunk;
		// Keep only the tail to limit memory usage
		if (this.buffer.length > this.maxSize * 2) {
			this.buffer = this.buffer.slice(-this.maxSize);
		}
	}

	/**
	 * Scan the buffer for secrets.
	 */
	scan(): FilterResult {
		return filterOutput(this.buffer);
	}

	/**
	 * Get the full accumulated text (for final scan).
	 */
	getText(): string {
		return this.buffer;
	}

	/**
	 * Reset the buffer.
	 */
	reset(): void {
		this.buffer = "";
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
// Config-Aware Filtering
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Configuration for secret filtering.
 * Allows users to ADD patterns (never remove CORE patterns) and tune entropy detection.
 */
export interface SecretFilterConfig {
	additionalPatterns?: Array<{ id: string; pattern: string }>;
	entropyDetection?: { enabled?: boolean; threshold?: number; minLength?: number };
}

// Entropy threshold for treating base32 blobs as TOTP seeds.
const TOTP_ENTROPY_THRESHOLD = 4.0;

/**
 * Calculate Shannon entropy of a string.
 * Higher entropy = more random = more likely to be a secret.
 */
export function calculateEntropy(str: string): number {
	const len = str.length;
	if (len === 0) return 0;

	const freq: Record<string, number> = {};
	for (const char of str) {
		freq[char] = (freq[char] || 0) + 1;
	}

	let entropy = 0;
	for (const count of Object.values(freq)) {
		const p = count / len;
		entropy -= p * Math.log2(p);
	}
	return entropy;
}

const HIGH_ENTROPY_BLOB_PATTERN = /[=:]\s*['"]?([a-zA-Z0-9+/=]{32,}|[a-fA-F0-9]{32,})['"]?/g;

/**
 * Detect high-entropy blobs that might be encoded secrets.
 * Looks for base64-like or hex-like strings with high randomness.
 */
export function detectHighEntropyBlobs(
	text: string,
	threshold: number,
	minLength: number,
): string[] {
	const suspiciousBlobs: string[] = [];
	for (const match of text.matchAll(HIGH_ENTROPY_BLOB_PATTERN)) {
		const blob = match[1];
		if (blob && blob.length >= minLength) {
			const entropy = calculateEntropy(blob);
			if (entropy > threshold) {
				suspiciousBlobs.push(blob);
			}
		}
	}
	return suspiciousBlobs;
}

/** Entropy detection with the user's settings (enabled by default), also behind hidden characters. */
export function detectConfiguredHighEntropyBlobs(
	text: string,
	config?: SecretFilterConfig,
): string[] {
	if (config?.entropyDetection?.enabled === false) return [];
	const visible = withoutHiddenCharacters(text);
	return (visible === text ? [text] : [text, visible]).flatMap((reading) =>
		detectHighEntropyBlobs(
			reading,
			config?.entropyDetection?.threshold ?? 4.5,
			config?.entropyDetection?.minLength ?? 32,
		),
	);
}

/** Tokens, joined over whitespace next to `=` or `:` so a name stays with its value. */
const TOKEN_OR_ASSIGNMENT_PATTERN = /\S+(?:(?:(?<=[=:])\s+|\s+(?=[=:]))\S+)*/g;

/**
 * Move `cut` left until it splits neither a token, an assignment nor a candidate
 * match, so both sides can be redacted on their own.
 *
 * Validators are not applied: a candidate that is open at the end of the text
 * can still become a secret when more text arrives.
 */
export function findRedactionSafeCut(
	text: string,
	cut: number,
	config?: SecretFilterConfig,
): number {
	const patterns = [TOKEN_OR_ASSIGNMENT_PATTERN, ...COMPILED_GLOBAL_PATTERNS];
	if (config) {
		patterns.push(HIGH_ENTROPY_BLOB_PATTERN);
		for (const { pattern } of config.additionalPatterns ?? []) {
			try {
				patterns.push(new RegExp(pattern, "g"));
			} catch {
				// Invalid regex pattern, skip
			}
		}
	}

	const spans = findInBothReadings(text, (reading) =>
		patterns.flatMap((pattern) => findMatches(reading, pattern, "")),
	);

	let safeCut = cut;
	for (const { start, end } of spans.sort((a, b) => b.end - a.end)) {
		if (end <= safeCut) break;
		if (start < safeCut) safeCut = start;
	}
	return safeCut;
}

/**
 * Filter output with user configuration.
 * Applies CORE patterns + additional patterns + entropy detection.
 *
 * @param text - The text to scan
 * @param config - Optional secret filter configuration
 * @returns FilterResult with blocked status and all matches
 */
export function filterOutputWithConfig(text: string, config?: SecretFilterConfig): FilterResult {
	return scanAlsoWithoutHiddenCharacters(text, (part) => scanWithConfig(part, config));
}

function scanWithConfig(text: string, config?: SecretFilterConfig): FilterMatch[] {
	const allMatches = scanCorePatterns(text);

	// Apply user-defined additional patterns
	if (config?.additionalPatterns) {
		for (const { id, pattern } of config.additionalPatterns) {
			try {
				const regex = new RegExp(pattern, "g");
				for (const match of text.matchAll(regex)) {
					allMatches.push({
						pattern: `user:${id}`,
						severity: "high",
						description: `User-defined pattern: ${id}`,
						redactedMatch: redact(match[0]),
					});
				}
			} catch {
				// Invalid regex pattern, skip
			}
		}
	}

	for (const blob of detectConfiguredHighEntropyBlobs(text, config)) {
		allMatches.push({
			pattern: "HIGH_ENTROPY",
			severity: "high",
			description: "High-entropy blob detected (possible encoded secret)",
			redactedMatch: redact(blob),
		});
	}

	return allMatches;
}

/**
 * Redact secrets from text using configuration.
 * Applies CORE patterns + additional patterns + entropy detection.
 *
 * @param text - The text to redact
 * @param config - Optional secret filter configuration
 * @param knownBlobs - High-entropy blobs already seen elsewhere in the same stream
 * @returns Text with all detected secrets replaced
 */
export function redactSecretsWithConfig(
	text: string,
	config?: SecretFilterConfig,
	knownBlobs: Iterable<string> = [],
): string {
	const blobs = new Set(knownBlobs);
	let result = redactCorePatterns(
		redactHiddenSecrets(text, (reading) =>
			findConfiguredSecrets(reading, config, [
				...blobs,
				...detectConfiguredHighEntropyBlobs(text, config),
			]),
		),
	);

	// Apply user-defined additional patterns
	if (config?.additionalPatterns) {
		for (const { id, pattern } of config.additionalPatterns) {
			try {
				const regex = new RegExp(pattern, "g");
				result = result.replace(regex, `[REDACTED:user:${id}]`);
			} catch {
				// Invalid regex pattern, skip
			}
		}
	}

	// Replace ALL occurrences: detectHighEntropyBlobs only finds blobs preceded by
	// [=:], but the same value can be echoed elsewhere too. Longest first, so that
	// a blob is not reduced to its tail by a shorter one that it starts with.
	for (const blob of detectConfiguredHighEntropyBlobs(result, config)) blobs.add(blob);
	for (const blob of [...blobs].sort((a, b) => b.length - a.length)) {
		result = result.split(blob).join("[REDACTED:HIGH_ENTROPY]");
	}

	return result;
}

function findConfiguredSecrets(
	text: string,
	config: SecretFilterConfig | undefined,
	blobs: Iterable<string>,
): Span[] {
	let spans = findCoreSecrets(text);
	for (const { id, pattern } of config?.additionalPatterns ?? []) {
		try {
			spans = spans.concat(findMatches(text, new RegExp(pattern, "g"), `user:${id}`));
		} catch {
			// Invalid regex pattern, skip
		}
	}
	for (const blob of blobs) {
		for (let at = text.indexOf(blob); at !== -1; at = text.indexOf(blob, at + blob.length)) {
			spans.push({ start: at, end: at + blob.length, label: "HIGH_ENTROPY" });
		}
	}
	return spans;
}
