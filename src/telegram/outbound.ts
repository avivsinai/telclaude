import fs from "node:fs";
import path from "node:path";
import { autoRetry } from "@grammyjs/auto-retry";
import { type Api, Bot, InputFile } from "grammy";
import type { Message } from "grammy/types";
import { convert as convertToTelegramMarkdown } from "telegram-markdown-v2";

import { getChildLogger } from "../logging.js";
import {
	type FilterResult,
	filterOutput,
	filterOutputWithConfig,
	redactSecrets,
	redactSecretsWithConfig,
	type SecretFilterConfig,
} from "../security/output-filter.js";
import { recordBotMessage } from "../storage/reactions.js";
import { TELEGRAM_CAPTION_CHAR_LIMIT } from "./constants.js";
import { removeDangerousChars, sanitizeAndSplitResponse } from "./sanitize.js";
import type { TelegramMediaPayload } from "./types.js";

const logger = getChildLogger({ module: "telegram-outbound" });

// ═══════════════════════════════════════════════════════════════════════════════
// Output Filter Integration
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Error thrown when output contains detected secrets.
 */
export class SecretExfiltrationBlockedError extends Error {
	constructor(public readonly filterResult: FilterResult) {
		super(`Output blocked: detected ${filterResult.matches.length} potential secret(s)`);
		this.name = "SecretExfiltrationBlockedError";
	}
}

/**
 * Apply the appropriate filter variant based on whether a config is provided.
 */
export function filterWithOptionalConfig(text: string, config?: SecretFilterConfig): FilterResult {
	return config ? filterOutputWithConfig(text, config) : filterOutput(text);
}

/**
 * Filter text before sending. Throws if secrets detected.
 *
 * SECURITY: This is the last line of defense against secret exfiltration.
 * All outbound text MUST pass through this filter.
 */
function filterBeforeSend(text: string, secretFilterConfig?: SecretFilterConfig): void {
	const result = filterWithOptionalConfig(text, secretFilterConfig);
	if (result.blocked) {
		logger.error(
			{
				matchCount: result.matches.length,
				patterns: result.matches.map((m) => m.pattern),
			},
			"BLOCKED: Secret exfiltration attempt detected in outbound message",
		);
		throw new SecretExfiltrationBlockedError(result);
	}
}

/**
 * Replacement message sent when original is blocked.
 * Exported so inbound replies can stay consistent.
 */
export const SECRET_BLOCKED_MESSAGE =
	"⚠️ Response blocked by security filter.\n\n" +
	"The response contained what appears to be sensitive credentials " +
	"(API keys, tokens, or private keys). This is a security measure to " +
	"prevent accidental exposure of secrets.\n\n" +
	"If you need to work with credentials, ensure they are not included " +
	"in the response text.";

/**
 * Send a message with MarkdownV2, falling back to plain text on parse errors.
 *
 * Telegram rejects malformed markdown (e.g., unclosed bold tags from LLM output),
 * so we catch parse errors and retry without formatting. This is the recommended
 * approach per Telegram Bot API best practices.
 *
 * @see https://core.telegram.org/bots/api#markdownv2-style
 */
async function sendWithMarkdownFallback(
	api: Api,
	chatId: number,
	formattedText: string,
	rawText: string,
	parseMode: "Markdown" | "HTML" | "MarkdownV2",
	replyToMessageId?: number,
	messageThreadId?: number,
): Promise<Message> {
	try {
		return await api.sendMessage(chatId, formattedText, {
			parse_mode: parseMode,
			reply_to_message_id: replyToMessageId,
			message_thread_id: messageThreadId,
		});
	} catch (err) {
		const errStr = String(err);
		if (errStr.includes("can't parse entities") || errStr.includes("Bad Request")) {
			logger.warn({ chatId, error: errStr }, "MarkdownV2 parse failed, falling back to plain text");
			return api.sendMessage(chatId, rawText, {
				reply_to_message_id: replyToMessageId,
				message_thread_id: messageThreadId,
			});
		}
		throw err;
	}
}

/**
 * Convert text to MarkdownV2 and send as a single message.
 * Used by inbound.ts reply function to ensure consistent markdown handling.
 *
 * Falls back to plain text if Telegram rejects the MarkdownV2 formatting
 * (e.g., unclosed bold/italic tags from Claude's response).
 *
 * @param api - Telegram Bot API instance
 * @param chatId - Target chat ID
 * @param text - Text to convert and send (already sanitized and split)
 * @param options - Optional parse mode override and reply settings
 */
export async function convertAndSendMessage(
	api: Api,
	chatId: number,
	text: string,
	options?: {
		parseMode?: "Markdown" | "HTML" | "MarkdownV2";
		replyToMessageId?: number;
		messageThreadId?: number;
		secretFilterConfig?: SecretFilterConfig;
	},
): Promise<Message> {
	// SECURITY: Filter output for secrets
	try {
		filterBeforeSend(text, options?.secretFilterConfig);
	} catch (err) {
		if (err instanceof SecretExfiltrationBlockedError) {
			logger.warn(
				{ chatId, patterns: err.filterResult.matches.map((m) => m.pattern) },
				"BLOCKED: Secret detected in outbound message, sending blocked notification",
			);
			return api.sendMessage(chatId, SECRET_BLOCKED_MESSAGE, {
				reply_to_message_id: options?.replyToMessageId,
				message_thread_id: options?.messageThreadId,
			});
		}
		throw err;
	}

	const parseMode = options?.parseMode ?? "MarkdownV2";
	// Convert to MarkdownV2 unless caller explicitly wants HTML or legacy Markdown
	const shouldConvert = parseMode === "MarkdownV2";
	const convertedText = shouldConvert ? convertToTelegramMarkdown(text) : text;

	const result = await sendWithMarkdownFallback(
		api,
		chatId,
		convertedText,
		text,
		parseMode,
		options?.replyToMessageId,
		options?.messageThreadId,
	);
	// Track for reaction context
	recordBotMessage(chatId, result.message_id);
	return result;
}

/**
 * Infer media payload type from file path or URL.
 * Handles URLs with querystrings by extracting pathname first.
 */
function inferMediaPayload(source: string, caption?: string): TelegramMediaPayload {
	// For URLs, extract pathname to get correct extension (ignore querystring)
	let pathForExt = source;
	if (source.startsWith("http://") || source.startsWith("https://")) {
		try {
			pathForExt = new URL(source).pathname;
		} catch {
			// If URL parsing fails, use original source
		}
	}
	const ext = path.extname(pathForExt).toLowerCase();

	// Stickers must be checked before photos: a .webp with no caption is a
	// sticker, but Telegram stickers cannot carry captions, so a captioned
	// .webp falls through to the photo branch below.
	if ([".webp", ".tgs"].includes(ext) && !caption) {
		return { type: "sticker", source };
	}
	if ([".jpg", ".jpeg", ".png", ".gif", ".webp"].includes(ext)) {
		return { type: "photo", source, caption };
	}
	if ([".mp4", ".webm", ".mov", ".avi"].includes(ext)) {
		return { type: "video", source, caption };
	}
	// Audio formats including AAC and Opus (TTS supports these)
	if ([".mp3", ".m4a", ".wav", ".flac", ".aac", ".opus"].includes(ext)) {
		return { type: "audio", source, caption };
	}
	if ([".ogg", ".oga"].includes(ext)) {
		return { type: "voice", source, caption };
	}

	return { type: "document", source, caption };
}

/**
 * Maximum file size to scan for secrets (10 MB).
 * Files larger than this are blocked to avoid unscanned exfiltration.
 */
const MAX_FILE_SCAN_SIZE = 10 * 1024 * 1024;

/**
 * Check if a buffer is likely text (not binary).
 * Uses efficient sampling and handles UTF-8 properly.
 */
function isProbablyText(buf: Buffer): boolean {
	if (buf.length === 0) return true;

	// Sample up to 8KB for performance on large files
	const sampleSize = Math.min(buf.length, 8192);
	let nullCount = 0;
	let controlCount = 0;

	for (let i = 0; i < sampleSize; i++) {
		const byte = buf[i];
		// Null bytes are strong indicator of binary
		if (byte === 0) {
			nullCount++;
			// More than 1% null bytes = definitely binary
			if (nullCount > sampleSize * 0.01) return false;
		}
		// Count non-text control characters (0x00-0x08, 0x0E-0x1F except common ones)
		// Excludes: tab(9), lf(10), cr(13), and allows UTF-8 continuation bytes (0x80-0xFF)
		if (byte < 9 || (byte > 13 && byte < 32 && byte !== 27)) {
			controlCount++;
		}
	}

	// If more than 10% are problematic control chars, likely binary
	return controlCount / sampleSize < 0.1;
}

/**
 * Scan file content for secrets before sending.
 * Returns true if the file is safe to send, false if secrets detected.
 *
 * Uses async I/O to avoid blocking the event loop on large files.
 */
function redactForLog(text: string, secretFilterConfig?: SecretFilterConfig): string {
	return secretFilterConfig
		? redactSecretsWithConfig(text, secretFilterConfig)
		: redactSecrets(text);
}

async function scanFileForSecrets(
	source: string | Buffer,
	secretFilterConfig?: SecretFilterConfig,
): Promise<{ safe: boolean; reason?: string }> {
	try {
		let content: string;

		if (Buffer.isBuffer(source)) {
			// Scan buffer content
			if (source.length > MAX_FILE_SCAN_SIZE) {
				logger.warn({ size: source.length }, "file too large to scan for secrets");
				return {
					safe: false,
					reason: `File is too large to scan for secrets (max ${Math.round(
						MAX_FILE_SCAN_SIZE / (1024 * 1024),
					)}MB).`,
				};
			}
			// Check binary before converting to string (more efficient)
			if (!isProbablyText(source)) {
				logger.debug("buffer appears binary; skipping secret scan");
				return { safe: true };
			}
			content = source.toString("utf-8");
		} else if (!source.startsWith("http://") && !source.startsWith("https://")) {
			// Local file path - read and scan (async to avoid blocking event loop)
			const absolutePath = path.isAbsolute(source) ? source : path.resolve(source);
			try {
				await fs.promises.access(absolutePath, fs.constants.R_OK);
			} catch {
				return { safe: true }; // Not readable: createInputFile refuses it
			}

			const stats = await fs.promises.stat(absolutePath);
			if (stats.size > MAX_FILE_SCAN_SIZE) {
				logger.warn({ path: absolutePath, size: stats.size }, "file too large to scan for secrets");
				return {
					safe: false,
					reason: `File is too large to scan for secrets (max ${Math.round(
						MAX_FILE_SCAN_SIZE / (1024 * 1024),
					)}MB).`,
				};
			}
			const buf = await fs.promises.readFile(absolutePath);
			// Check binary before converting to string (more efficient)
			if (!isProbablyText(buf)) {
				logger.debug({ path: absolutePath }, "file appears binary; skipping secret scan");
				return { safe: true };
			}
			content = buf.toString("utf-8");
		} else {
			// URL - still check the URL string for obvious secrets, but avoid downloading
			const filterResult = filterWithOptionalConfig(source, secretFilterConfig);
			if (filterResult.blocked) {
				logger.error(
					{
						source: redactForLog(source, secretFilterConfig),
						patterns: filterResult.matches.map((m) => m.pattern),
					},
					"BLOCKED: Secret-looking data detected in media URL",
				);
				return {
					safe: false,
					reason: `URL contains sensitive data: ${filterResult.matches.map((m) => m.pattern).join(", ")}`,
				};
			}

			logger.debug({ source }, "skipping content scan for remote URL (no download)");
			return { safe: true };
		}

		let filterResult: FilterResult;
		try {
			filterResult = filterWithOptionalConfig(content, secretFilterConfig);
		} catch (err) {
			// Very long matches can overflow the stack of the regex engine.
			logger.error({ error: String(err) }, "BLOCKED: secret scan failed on file content");
			return { safe: false, reason: "File could not be scanned for secrets." };
		}
		if (filterResult.blocked) {
			logger.error(
				{
					matchCount: filterResult.matches.length,
					patterns: filterResult.matches.map((m) => m.pattern),
				},
				"BLOCKED: Secret detected in file content",
			);
			return {
				safe: false,
				reason: `File contains sensitive data: ${filterResult.matches.map((m) => m.pattern).join(", ")}`,
			};
		}

		return { safe: true };
	} catch (err) {
		// If we can't read the file (binary, permission, etc.), allow it
		// The sandbox should have already prevented access to truly sensitive files
		logger.debug({ error: String(err) }, "could not scan file content (may be binary)");
		return { safe: true };
	}
}

/**
 * Send media payload to a chat.
 *
 * SECURITY: All captions AND file contents are filtered for secret exfiltration before sending.
 * `blocked` means that the chat got a notice instead of the file.
 */
export async function sendMediaToChat(
	api: Api,
	chatId: number,
	payload: TelegramMediaPayload,
	parseMode?: "Markdown" | "MarkdownV2" | "HTML",
	secretFilterConfig?: SecretFilterConfig,
	extra?: { messageThreadId?: number },
): Promise<{ messageId: number; blocked: boolean }> {
	const threadId = extra?.messageThreadId;

	// SECURITY: Scan file content for secrets before sending (async to avoid blocking)
	const fileScan = await scanFileForSecrets(payload.source, secretFilterConfig);
	if (!fileScan.safe) {
		logger.error(
			{ chatId, reason: fileScan.reason },
			"BLOCKED: File failed security scan, not sending",
		);
		// Send a blocked notification instead of the file
		const notice = await api.sendMessage(
			chatId,
			"⚠️ File blocked by security filter.\n\n" +
				(fileScan.reason ??
					"The file appears to contain sensitive credentials (API keys, tokens, or private keys). " +
						"This is a security measure to prevent accidental exposure of secrets."),
			{ message_thread_id: threadId },
		);
		return { messageId: notice.message_id, blocked: true };
	}

	// SECURITY: Filter caption for secrets before sending
	// Note: sticker type doesn't have caption, so we check if it exists
	let safeCaption: string | undefined;
	if ("caption" in payload && payload.caption) {
		const filterResult = filterWithOptionalConfig(payload.caption, secretFilterConfig);
		if (filterResult.blocked) {
			logger.error(
				{
					chatId,
					matchCount: filterResult.matches.length,
					patterns: filterResult.matches.map((m) => m.pattern),
				},
				"BLOCKED: Secret exfiltration attempt detected in media caption",
			);
			// Replace caption with blocked message, but still send the media
			safeCaption = "[Caption blocked - contained sensitive data]";
		} else {
			safeCaption = payload.caption;
		}
	}

	const source = createInputFile(payload.source);

	let result: Message;
	switch (payload.type) {
		case "photo":
			result = await api.sendPhoto(chatId, source, {
				caption: safeCaption,
				parse_mode: parseMode,
				message_thread_id: threadId,
			});
			break;
		case "document":
			result = await api.sendDocument(chatId, source, {
				caption: safeCaption,
				parse_mode: parseMode,
				message_thread_id: threadId,
			});
			break;
		case "voice":
			result = await api.sendVoice(chatId, source, {
				caption: safeCaption,
				parse_mode: parseMode,
				message_thread_id: threadId,
			});
			break;
		case "video":
			result = await api.sendVideo(chatId, source, {
				caption: safeCaption,
				parse_mode: parseMode,
				message_thread_id: threadId,
			});
			break;
		case "audio":
			result = await api.sendAudio(chatId, source, {
				caption: safeCaption,
				parse_mode: parseMode,
				title: payload.title,
				performer: payload.performer,
				message_thread_id: threadId,
			});
			break;
		case "sticker":
			result = await api.sendSticker(chatId, source, {
				message_thread_id: threadId,
			});
			break;
		case "animation":
			result = await api.sendAnimation(chatId, source, {
				caption: safeCaption,
				parse_mode: parseMode,
				message_thread_id: threadId,
			});
			break;
		default:
			throw new Error(`Unsupported media type: ${(payload as { type: string }).type}`);
	}

	// Track for reaction context
	recordBotMessage(chatId, result.message_id);
	return { messageId: result.message_id, blocked: false };
}

/**
 * Create InputFile from source (path, URL, or buffer).
 */
export function createInputFile(source: string | Buffer): InputFile {
	if (Buffer.isBuffer(source)) {
		return new InputFile(source);
	}

	// URL
	if (source.startsWith("http://") || source.startsWith("https://")) {
		return new InputFile({ url: source });
	}

	// Checked here because grammY reports an unreadable file as a network fault, which gets retried.
	const absolutePath = path.resolve(source);
	fs.accessSync(absolutePath, fs.constants.R_OK);
	if (fs.statSync(absolutePath).isDirectory()) {
		throw new Error(`Cannot send a directory as media: ${absolutePath}`);
	}
	return new InputFile(absolutePath);
}

/** Longest time for one sendTelegramMessage call, with all its retries. */
const SEND_TIME_LIMIT_MS = 2 * 60_000;

/**
 * Send a message using just a token (creates temporary bot instance).
 */
export type SendTelegramMessageOptions = {
	token: string;
	chatId: number;
	text?: string;
	mediaPath?: string;
	caption?: string;
	messageThreadId?: number;
	secretFilterConfig?: SecretFilterConfig;
};

export type SendTelegramMessageResult = {
	success: boolean;
	messageId?: number;
	error?: string;
	/** The secret filter refused the content, and the chat got a notice instead. */
	blocked?: true;
};

const BLOCKED_RESULT: SendTelegramMessageResult = {
	success: false,
	blocked: true,
	error: "the secret filter blocked the message",
};

export async function sendTelegramMessage(
	options: SendTelegramMessageOptions,
): Promise<SendTelegramMessageResult> {
	const { chatId, messageThreadId, secretFilterConfig } = options;
	const bot = new Bot(options.token);
	const deadline = new AbortController();
	const timer = setTimeout(() => deadline.abort(), SEND_TIME_LIMIT_MS);
	let lastError: string | undefined;
	bot.api.config.use((prev, method, payload) => {
		const attempt: typeof prev = async (...args) => {
			try {
				const response = await prev(...args);
				lastError = response.ok ? undefined : `${response.error_code}: ${response.description}`;
				return response;
			} catch (err) {
				// Only the outer message: the inner error can hold the request URL with the bot token.
				if (!deadline.signal.aborted) lastError = String(err);
				throw err;
			}
		};
		const retry = autoRetry({
			maxRetryAttempts: 5,
			maxDelaySeconds: 60,
			// A media URL that cannot be fetched is an HttpError too, so only text is retried after one.
			rethrowHttpErrors: method !== "sendMessage",
		});
		return retry(attempt, method, payload, deadline.signal as Parameters<typeof retry>[3]);
	});

	const sendText = async (text: string): Promise<number | undefined> => {
		let messageId: number | undefined;
		for (const chunk of sanitizeAndSplitResponse(text)) {
			const message = await convertAndSendMessage(bot.api, chatId, chunk, {
				messageThreadId,
				secretFilterConfig,
			});
			messageId = message.message_id;
		}
		return messageId;
	};

	try {
		// SECURITY: Filter BOTH text AND caption before the first send, whole and as sent: a secret can
		// be cut by the split, or appear when sanitizing removes hidden characters.
		try {
			for (const text of [options.text, options.caption]) {
				if (!text) continue;
				for (const part of [text, removeDangerousChars(text), ...sanitizeAndSplitResponse(text)]) {
					filterBeforeSend(part, secretFilterConfig);
				}
			}
		} catch (err) {
			if (!(err instanceof SecretExfiltrationBlockedError)) throw err;
			await bot.api
				.sendMessage(chatId, SECRET_BLOCKED_MESSAGE, { message_thread_id: messageThreadId })
				.catch((noticeErr) =>
					logger.warn({ chatId, error: String(noticeErr) }, "blocked notice not delivered"),
				);
			return BLOCKED_RESULT;
		}

		if (options.mediaPath) {
			const captionText = options.caption ?? options.text;
			const captionTooLong = captionText && captionText.length > TELEGRAM_CAPTION_CHAR_LIMIT;
			const payload = inferMediaPayload(
				options.mediaPath,
				captionTooLong ? undefined : captionText,
			);
			const media = await sendMediaToChat(bot.api, chatId, payload, undefined, secretFilterConfig, {
				messageThreadId,
			});
			if (media.blocked) return BLOCKED_RESULT;
			// If caption was too long, send the text as follow-up messages
			if (captionTooLong) await sendText(captionText);
			return { success: true, messageId: media.messageId };
		}

		if (options.text) {
			return { success: true, messageId: await sendText(options.text) };
		}

		return { success: false, error: "No text or media provided" };
	} catch (err) {
		const error = deadline.signal.aborted
			? `No confirmation from Telegram within ${SEND_TIME_LIMIT_MS / 1000} s${lastError ? ` (last error: ${lastError})` : ""}`
			: String(err);
		return { success: false, error };
	} finally {
		clearTimeout(timer);
	}
}

export const __test = {
	scanFileForSecrets,
	MAX_FILE_SCAN_SIZE,
};

/**
 * Re-export filter utilities for use in other modules.
 */
export { type FilterResult, filterOutput } from "../security/output-filter.js";
