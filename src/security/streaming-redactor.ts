/**
 * Streaming Redactor
 *
 * Handles secret redaction across chunk boundaries when streaming to Telegram.
 *
 * Problem: Secrets can straddle chunk boundaries:
 *   Chunk 1: "Here's the key: ghp_abc12345"
 *   Chunk 2: "6789abcdef..."
 *   Neither chunk individually matches the pattern.
 *
 * Solution: Keep the raw tail in a buffer and redact only the part that is
 * emitted. Text is held back while it can still be part of a secret. A buffer
 * that was already redacted cannot recognize the rest of a key that arrives later.
 */

import { getChildLogger } from "../logging.js";
import {
	detectConfiguredHighEntropyBlobs,
	filterOutput,
	filterOutputWithConfig,
	findRedactionSafeCut,
	redactSecrets,
	redactSecretsWithConfig,
	type SecretFilterConfig,
	withoutHiddenCharacters,
} from "./output-filter.js";

const logger = getChildLogger({ module: "streaming-redactor" });

/**
 * Longest open match that is scanned again on each chunk. Past this size the
 * redactor fails closed: it emits nothing more until flush() redacts the whole
 * remainder at once. No text is lost and none is released unscanned.
 */
const MAX_LIVE_HOLD = 8192;

// ═══════════════════════════════════════════════════════════════════════════════
// Types
// ═══════════════════════════════════════════════════════════════════════════════

export interface RedactionStats {
	chunksProcessed: number;
	secretsRedacted: number;
	patternsMatched: string[];
}

// ═══════════════════════════════════════════════════════════════════════════════
// Streaming Redactor
// ═══════════════════════════════════════════════════════════════════════════════

export class StreamingRedactor {
	/** Raw, not yet redacted text. */
	private buffer = "";
	private readonly knownBlobs = new Set<string>();
	private readonly OVERLAP_SIZE: number;
	private readonly secretFilterConfig?: SecretFilterConfig;
	private stats: RedactionStats = {
		chunksProcessed: 0,
		secretsRedacted: 0,
		patternsMatched: [],
	};

	/**
	 * Create a streaming redactor.
	 *
	 * @param overlapSize - Non-whitespace characters to keep in buffer, so that the
	 *                      start of a pattern is still there when the rest arrives.
	 * @param secretFilterConfig - Optional config for additional patterns and entropy detection.
	 */
	constructor(overlapSize = 100, secretFilterConfig?: SecretFilterConfig) {
		this.OVERLAP_SIZE = overlapSize;
		this.secretFilterConfig = secretFilterConfig;
	}

	/**
	 * Process a chunk of text.
	 *
	 * @param chunk - New chunk to process
	 * @returns Safe text to emit (may be empty if buffering)
	 */
	processChunk(chunk: string): string {
		this.stats.chunksProcessed++;

		const holdExceeded = this.buffer.length > MAX_LIVE_HOLD;
		this.buffer += chunk;
		if (holdExceeded) return "";

		// Whitespace and hidden characters do not use up the overlap: patterns such as
		// `PASSWORD = value` allow any amount of them.
		let cut = this.buffer.length;
		for (let kept = 0; cut > 0 && kept < this.OVERLAP_SIZE; ) {
			const end = cut--;
			if (cut > 0 && /[\uDC00-\uDFFF]/.test(this.buffer[cut])) cut--;
			if (withoutHiddenCharacters(this.buffer.slice(cut, end)).trim()) kept++;
		}
		cut = findRedactionSafeCut(this.buffer, cut, this.secretFilterConfig);
		if (cut === 0) return "";

		if (this.secretFilterConfig) {
			for (const blob of detectConfiguredHighEntropyBlobs(this.buffer, this.secretFilterConfig)) {
				this.knownBlobs.add(blob);
			}
		}
		const toEmit = this.redact(this.buffer.slice(0, cut));
		this.buffer = this.buffer.slice(cut);
		return toEmit;
	}

	/**
	 * Flush remaining buffer on stream end.
	 *
	 * @returns Final text to emit
	 */
	flush(): string {
		const final = this.redact(this.buffer);
		this.buffer = "";
		return final;
	}

	private redact(text: string): string {
		const filterResult = this.secretFilterConfig
			? filterOutputWithConfig(text, this.secretFilterConfig)
			: filterOutput(text);
		if (filterResult.blocked) {
			this.stats.secretsRedacted += filterResult.matches.length;
			for (const match of filterResult.matches) {
				if (!this.stats.patternsMatched.includes(match.pattern)) {
					this.stats.patternsMatched.push(match.pattern);
				}
			}
			logger.warn(
				{ patterns: filterResult.matches.map((m) => m.pattern) },
				"secrets redacted in stream",
			);
		}
		return this.secretFilterConfig
			? redactSecretsWithConfig(text, this.secretFilterConfig, this.knownBlobs)
			: redactSecrets(text);
	}

	/**
	 * Reset the redactor state.
	 */
	reset(): void {
		this.buffer = "";
		this.knownBlobs.clear();
		this.stats = {
			chunksProcessed: 0,
			secretsRedacted: 0,
			patternsMatched: [],
		};
	}

	/**
	 * Get redaction statistics.
	 */
	getStats(): RedactionStats {
		return { ...this.stats };
	}

	/**
	 * Check if there's pending content in the buffer.
	 */
	hasPending(): boolean {
		return this.buffer.length > 0;
	}

	/**
	 * Get buffer size for monitoring.
	 */
	getBufferSize(): number {
		return this.buffer.length;
	}
}

/**
 * Create a streaming redactor with default settings.
 */
export function createStreamingRedactor(
	overlapSize?: number,
	secretFilterConfig?: SecretFilterConfig,
): StreamingRedactor {
	return new StreamingRedactor(overlapSize, secretFilterConfig);
}

// Re-export SecretFilterConfig for convenience
export type { SecretFilterConfig } from "./output-filter.js";
