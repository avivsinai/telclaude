/**
 * Telegram Streaming Response Manager
 *
 * Provides real-time streaming of Claude responses to Telegram using editMessageText.
 *
 * Best practices implemented (per Telegram docs and grammY guidelines):
 * - Debounced updates (1.5s minimum interval) to avoid rate limits
 * - Uses grammY's auto-retry transformer for 429 error handling
 * - Graceful fallback from MarkdownV2 to plain text on parse errors
 * - Handles "message is not modified" errors silently
 * - Shows typing indicator during generation gaps
 * - Inline keyboards for post-response actions
 *
 * Rate limits reference (Telegram Bot API FAQ):
 * - Global: ~30 requests/second
 * - Per-chat: ~20 messages/minute in groups
 * - editMessageText shares limits with sendMessage
 *
 * @see https://core.telegram.org/bots/faq#my-bot-is-hitting-limits-how-do-i-avoid-this
 * @see https://grammy.dev/plugins/auto-retry
 */

import type { Api } from "grammy";
import { InlineKeyboard } from "grammy";
import type { Message } from "grammy/types";
import { convert as convertToTelegramMarkdown } from "telegram-markdown-v2";

import { getChildLogger } from "../logging.js";
import type { SecretFilterConfig } from "../security/output-filter.js";
import { moveChatTurnPlaceholder } from "../storage/chat-turns.js";
import { recordBotMessage } from "../storage/reactions.js";
import { MAX_STREAMING_UPDATE_LENGTH } from "./constants.js";
import { createDraftStreamLoop, type DraftStreamLoop } from "./draft-stream-loop.js";
import { filterWithOptionalConfig } from "./outbound.js";
import { computeBackoff, DEFAULT_RECONNECT_POLICY } from "./reconnect.js";
import { cutMessage, sanitizeAndSplitResponse } from "./sanitize.js";
import {
	createStatusReactionController,
	type StatusReactionController,
	type StatusReactionOptions,
} from "./status-reactions.js";
import { createTypingController, type TypingController } from "./typing.js";

const logger = getChildLogger({ module: "telegram-streaming" });

/**
 * Streaming configuration options.
 */
export interface StreamingConfig {
	/**
	 * Minimum interval between message edits in milliseconds.
	 * Telegram rate limits: ~30 req/s global, 20 msg/min per chat.
	 * Default: 1500ms (safe for most use cases)
	 */
	minUpdateIntervalMs?: number;

	/**
	 * Maximum interval between updates.
	 * Forces an update even with minimal changes to show progress.
	 * Default: 5000ms
	 */
	maxUpdateIntervalMs?: number;

	/**
	 * Minimum characters accumulated before triggering an update.
	 * Prevents rapid updates on token-by-token streaming.
	 * Default: 50 characters
	 */
	minCharsForUpdate?: number;

	/**
	 * Initial message shown while waiting for first tokens.
	 * Default: "🤔 Thinking..."
	 */
	initialMessage?: string;

	/**
	 * Show inline keyboard after response completes.
	 * Default: true
	 */
	showInlineKeyboard?: boolean;

	/**
	 * Secret filter configuration for output filtering.
	 */
	secretFilterConfig?: SecretFilterConfig;

	/**
	 * Show typing indicator between updates.
	 * Provides feedback during long generation gaps.
	 * Default: true
	 */
	showTypingIndicator?: boolean;

	/**
	 * Forum topic thread ID. When set, all messages and typing actions
	 * are sent to this specific thread within a supergroup forum.
	 */
	messageThreadId?: number;

	/**
	 * Enable status reactions on the bot's reply message.
	 * When true (or an options object), emoji reactions show agent progress
	 * (queued → thinking → coding/searching/web → done/error).
	 * Default: false
	 */
	statusReactions?: boolean | StatusReactionOptions;
}

const DEFAULT_CONFIG: Required<
	Omit<StreamingConfig, "secretFilterConfig" | "messageThreadId" | "statusReactions">
> = {
	minUpdateIntervalMs: 1500,
	maxUpdateIntervalMs: 5000,
	minCharsForUpdate: 50,
	initialMessage: "🤔 Thinking...",
	showInlineKeyboard: false, // Disabled by default - can be noisy on mobile
	showTypingIndicator: true,
};

/**
 * Creates a compact inline keyboard for responses.
 * Single row, icon-only for mobile-friendly display.
 */
export function createCompactKeyboard(): InlineKeyboard {
	return new InlineKeyboard()
		.text("🔄", "action:new")
		.text("🔊", "action:tts")
		.text("❓", "action:help");
}

/** What the user got to see when a streamed turn ended. */
export type StreamDelivery = "delivered" | "blocked" | "failed";

/**
 * Streaming response manager for a single message.
 *
 * Handles the lifecycle of a streaming response:
 * 1. start() - Sends initial "Thinking..." message
 * 2. append() - Accumulates content with debounced updates
 * 3. finish() - Finalizes with complete response and keyboard
 *
 * @example
 * ```typescript
 * const streamer = new StreamingResponse(api, chatId);
 * await streamer.start();
 *
 * for await (const chunk of claudeResponse) {
 *   await streamer.append(chunk.content);
 * }
 *
 * const delivery = await streamer.finish(finalText);
 * ```
 */
export class StreamingResponse {
	private readonly api: Api;
	private readonly chatId: number;
	private readonly config: Required<
		Omit<StreamingConfig, "secretFilterConfig" | "messageThreadId" | "statusReactions">
	> & {
		secretFilterConfig?: SecretFilterConfig;
	};
	private readonly messageThreadId?: number;
	/** Baseline update interval, restored after a successful edit unwinds 429 backoff. */
	private readonly baseUpdateIntervalMs: number;

	private messageId: number | null = null;
	private content = "";
	private lastUpdateTime = 0;
	private lastSentContent = "";
	private readonly streamLoop: DraftStreamLoop;
	private forceUpdateTimer: NodeJS.Timeout | null = null;
	private isFinished = false;
	private hasSucceeded = false;
	private typingController: TypingController | null = null;
	private consecutiveErrors = 0;
	private useMarkdown = true; // Fall back to plain text after parse errors
	private reactionController: StatusReactionController | null = null;
	private readonly statusReactionsConfig: false | StatusReactionOptions;

	/** Offset into this.content where the current streaming message starts. */
	private rolledContentOffset = 0;
	/** Code fence line that reopens the block a rollover cut through, or "". */
	private reopenedFence = "";
	/** Message IDs of finalized rollover messages (for tracking). */
	private readonly finalizedMessageIds: number[] = [];

	constructor(api: Api, chatId: number, config: StreamingConfig = {}) {
		this.api = api;
		this.chatId = chatId;
		const { messageThreadId, statusReactions, ...rest } = config;
		this.messageThreadId = messageThreadId;
		this.statusReactionsConfig =
			statusReactions === true
				? {}
				: statusReactions === false || !statusReactions
					? false
					: statusReactions;
		this.config = { ...DEFAULT_CONFIG, ...rest };
		this.baseUpdateIntervalMs = this.config.minUpdateIntervalMs;
		this.streamLoop = createDraftStreamLoop({
			throttleMs: this.config.minUpdateIntervalMs,
			isStopped: () => this.isFinished,
			sendOrEditStreamMessage: async () => {
				const now = Date.now();
				const timeSinceLastUpdate = now - this.lastUpdateTime;
				const contentDelta = this.content.length - this.lastSentContent.length;
				const shouldUpdateNow =
					timeSinceLastUpdate >= this.config.minUpdateIntervalMs &&
					contentDelta >= this.config.minCharsForUpdate;
				const mustUpdateNow =
					timeSinceLastUpdate >= this.config.maxUpdateIntervalMs && contentDelta > 0;

				if (!shouldUpdateNow && !mustUpdateNow) {
					return false;
				}

				await this.doUpdate();
				return true;
			},
		});
	}

	/**
	 * Start the streaming response by sending the initial message.
	 * Also starts a typing indicator interval if configured.
	 */
	async start(): Promise<Message> {
		const message = await this.api.sendMessage(this.chatId, this.config.initialMessage, {
			message_thread_id: this.messageThreadId,
		});
		this.messageId = message.message_id;
		this.lastUpdateTime = Date.now();

		// Track for reaction context
		recordBotMessage(this.chatId, message.message_id);

		// Create status reaction controller if enabled
		if (this.statusReactionsConfig !== false) {
			this.reactionController = createStatusReactionController(
				this.api,
				this.chatId,
				message.message_id,
				this.statusReactionsConfig,
			);
			this.reactionController.setQueued();
		}

		// Start typing indicator if enabled
		if (this.config.showTypingIndicator) {
			this.startTypingIndicator();
		}

		logger.debug({ chatId: this.chatId, messageId: this.messageId }, "streaming response started");
		return message;
	}

	/**
	 * Start debounced typing indicator.
	 * Uses a 200ms debounce to avoid flicker on fast responses.
	 * Once fired, repeats every 4s (Telegram typing expires after 5s).
	 */
	private startTypingIndicator(): void {
		this.typingController = createTypingController(this.api, this.chatId, {
			messageThreadId: this.messageThreadId,
		});
		this.typingController.start();
	}

	/**
	 * Stop the typing indicator. Idempotent; finish() and abort() call it too.
	 */
	stopTypingIndicator(): void {
		if (this.typingController) {
			this.typingController.stop();
			this.typingController = null;
		}
	}

	/**
	 * Append content to the streaming response.
	 * Updates are debounced to avoid rate limits.
	 */
	async append(chunk: string): Promise<void> {
		if (this.isFinished) {
			logger.warn({ chatId: this.chatId }, "attempted to append to finished stream");
			return;
		}

		this.content += chunk;
		await this.scheduleUpdate();
	}

	/**
	 * Get the current accumulated content.
	 */
	getContent(): string {
		return this.content;
	}

	/** Text of the current streaming message, which starts after the last rollover. */
	private currentMessageContent(): string {
		return this.reopenedFence + this.content.slice(this.rolledContentOffset);
	}

	/**
	 * Get the message ID of the streaming message.
	 */
	getMessageId(): number | null {
		return this.messageId;
	}

	/**
	 * Get the status reaction controller, if enabled.
	 * Callers use this to signal agent state transitions (thinking, tool use, etc.).
	 */
	getReactionController(): StatusReactionController | null {
		return this.reactionController;
	}

	/**
	 * Schedule a debounced update to Telegram.
	 * Implements intelligent batching to minimize API calls.
	 */
	private async scheduleUpdate(): Promise<void> {
		this.streamLoop.update(this.content);
		this.ensureForceUpdateTimer();
	}

	private clearForceUpdateTimer(): void {
		if (this.forceUpdateTimer) {
			clearTimeout(this.forceUpdateTimer);
			this.forceUpdateTimer = null;
		}
	}

	private ensureForceUpdateTimer(): void {
		if (this.isFinished || this.forceUpdateTimer || this.content === this.lastSentContent) {
			return;
		}
		const elapsed = Date.now() - this.lastUpdateTime;
		const delay = Math.max(this.config.maxUpdateIntervalMs - elapsed, 100);
		this.forceUpdateTimer = setTimeout(() => {
			this.forceUpdateTimer = null;
			this.streamLoop
				.flush()
				.catch((err) => {
					logger.error({ error: String(err) }, "forced streaming flush failed");
				})
				.finally(() => {
					this.ensureForceUpdateTimer();
				});
		}, delay);
	}

	/**
	 * Perform the actual message edit.
	 * Handles rate limits, parse errors, and "message not modified" gracefully.
	 *
	 * When content exceeds MAX_STREAMING_UPDATE_LENGTH, rolls over to a new
	 * message instead of truncating the beginning.
	 */
	private async doUpdate(): Promise<void> {
		if (!this.messageId || this.content === this.lastSentContent) {
			return;
		}

		// Do not show content that finish() will block, for example an encoded secret.
		const filterResult = filterWithOptionalConfig(this.content, this.config.secretFilterConfig);

		if (filterResult.blocked) {
			logger.debug(
				{ chatId: this.chatId },
				"secrets detected during streaming, live update skipped",
			);
			this.lastUpdateTime = Date.now(); // Counts as an update, so new text waits for the usual interval
			return;
		}

		// Content for the current streaming message (from rollover offset)
		const currentContent = this.currentMessageContent();

		// If current message content exceeds the limit, roll over to a new message
		if (currentContent.length > MAX_STREAMING_UPDATE_LENGTH) {
			await this.rollOverToNewMessage(currentContent);
			return;
		}

		// Add streaming indicator
		const streamingContent = `${currentContent}\n\n⏳ _generating..._`;

		try {
			// Convert to MarkdownV2 if we haven't fallen back to plain text
			let textToSend: string;
			let parseMode: "MarkdownV2" | undefined;

			if (this.useMarkdown) {
				textToSend = convertToTelegramMarkdown(streamingContent);
				parseMode = "MarkdownV2";
			} else {
				textToSend = `${currentContent}\n\n⏳ generating...`;
				parseMode = undefined;
			}

			await this.api.editMessageText(this.chatId, this.messageId, textToSend, {
				parse_mode: parseMode,
			});

			this.lastSentContent = this.content;
			this.lastUpdateTime = Date.now();
			this.consecutiveErrors = 0; // Reset error counter on success
			this.config.minUpdateIntervalMs = this.baseUpdateIntervalMs; // Unwind any 429 backoff
			this.clearForceUpdateTimer();

			logger.debug(
				{
					chatId: this.chatId,
					messageId: this.messageId,
					contentLength: this.content.length,
				},
				"streaming update sent",
			);
		} catch (err) {
			await this.handleUpdateError(err, currentContent);
		}
	}

	/**
	 * Finalize the current streaming message and start a new one for continuation.
	 * This preserves the beginning of the response instead of truncating it.
	 *
	 * State transitions are atomic: offset and finalized list are only committed
	 * after the continuation message is successfully created. On failure, the
	 * current message ID remains valid for future edits (degraded tail-truncation).
	 */
	private async rollOverToNewMessage(currentContent: string): Promise<void> {
		if (!this.messageId) return;

		const {
			head: finalizeContent,
			cut,
			reopen,
		} = cutMessage(currentContent, MAX_STREAMING_UPDATE_LENGTH);

		// SECURITY: Filter the chunk BEFORE finalizing — once sent, it cannot be recalled.
		const filterResult = filterWithOptionalConfig(finalizeContent, this.config.secretFilterConfig);
		if (filterResult.blocked) {
			logger.warn(
				{ chatId: this.chatId, patterns: filterResult.matches.map((m) => m.pattern) },
				"secrets detected in rollover chunk — aborting rollover",
			);
			// Replace the current message with a warning and stop streaming
			await this.replaceWithBlockedWarning(this.messageId);
			this.isFinished = true;
			return;
		}

		// Finalize the current message (no "generating..." indicator).
		// Successful finalization is a prerequisite for rollover — if both edits
		// fail, abort and fall back to normal update-error handling.
		let finalized = false;
		let finalizeError: unknown;
		try {
			const finalizeText = this.useMarkdown
				? convertToTelegramMarkdown(finalizeContent)
				: finalizeContent;

			await this.api.editMessageText(this.chatId, this.messageId, finalizeText, {
				parse_mode: this.useMarkdown ? "MarkdownV2" : undefined,
			});
			finalized = true;
		} catch {
			// If MarkdownV2 fails, try plain text
			try {
				await this.api.editMessageText(this.chatId, this.messageId, finalizeContent);
				finalized = true;
			} catch (fallbackErr) {
				finalizeError = fallbackErr;
				logger.error({ error: String(fallbackErr) }, "rollover finalization failed");
			}
		}

		if (!finalized) {
			// Cannot finalize current message — abort rollover, degrade to tail-truncation.
			// Pass the real error so handleUpdateError can detect 429/parse errors.
			const cappedContent =
				currentContent.length > MAX_STREAMING_UPDATE_LENGTH
					? `...\n${currentContent.slice(-(MAX_STREAMING_UPDATE_LENGTH - 50))}`
					: currentContent;
			await this.handleUpdateError(finalizeError, cappedContent);
			return;
		}

		// Save pre-rollover state so we can revert on continuation failure
		const prevMessageId = this.messageId;
		const prevOffset = this.rolledContentOffset;
		const prevFence = this.reopenedFence;

		// Tentatively advance state
		this.finalizedMessageIds.push(this.messageId);
		this.rolledContentOffset += cut - this.reopenedFence.length;
		this.reopenedFence = reopen;

		// Send a new message for the continuation
		const continuationContent = this.currentMessageContent();
		const streamingContent = `${continuationContent}\n\n⏳ _generating..._`;
		try {
			const textToSend = this.useMarkdown
				? convertToTelegramMarkdown(streamingContent)
				: `${continuationContent}\n\n⏳ generating...`;

			const newMessage = await this.api.sendMessage(this.chatId, textToSend, {
				parse_mode: this.useMarkdown ? "MarkdownV2" : undefined,
				message_thread_id: this.messageThreadId,
			});

			this.messageId = newMessage.message_id;
			recordBotMessage(this.chatId, newMessage.message_id);
			moveChatTurnPlaceholder(this.chatId, prevMessageId, newMessage.message_id);

			this.lastSentContent = this.content;
			this.lastUpdateTime = Date.now();
			this.consecutiveErrors = 0;
			this.config.minUpdateIntervalMs = this.baseUpdateIntervalMs; // Unwind any 429 backoff
			this.clearForceUpdateTimer();

			logger.info(
				{
					chatId: this.chatId,
					messageId: this.messageId,
					rolledMessages: this.finalizedMessageIds.length,
					contentLength: this.content.length,
				},
				"streaming rolled over to new message",
			);
		} catch (err) {
			// Revert state — keep editing the current (finalized) message as fallback.
			// Route through handleUpdateError for plain-text fallback and 429 backoff.
			// Cap content to streaming limit so the plain-text retry fits in one message.
			this.finalizedMessageIds.pop();
			this.rolledContentOffset = prevOffset;
			this.reopenedFence = prevFence;
			this.messageId = prevMessageId;
			const fallbackContent = this.currentMessageContent();
			const cappedContent =
				fallbackContent.length > MAX_STREAMING_UPDATE_LENGTH
					? `...\n${fallbackContent.slice(-(MAX_STREAMING_UPDATE_LENGTH - 50))}`
					: fallbackContent;
			await this.handleUpdateError(err, cappedContent);
		}
	}

	/**
	 * Handle errors during message update.
	 * Implements graceful degradation and backoff strategies.
	 */
	private async handleUpdateError(err: unknown, displayContent: string): Promise<void> {
		const errStr = String(err);
		this.consecutiveErrors++;

		// Rate limit: 429 Too Many Requests
		// grammY's auto-retry should handle this, but we add defensive logic
		if (errStr.includes("429") || errStr.includes("Too Many Requests")) {
			const retryAfter = this.parseRetryAfter(errStr);
			logger.warn(
				{ chatId: this.chatId, retryAfter, errors: this.consecutiveErrors },
				"rate limited, increasing interval",
			);

			// Exponential backoff with jitter (capped at 10s)
			const backoff = computeBackoff(
				{ ...DEFAULT_RECONNECT_POLICY, initialMs: this.config.minUpdateIntervalMs, maxMs: 10_000 },
				this.consecutiveErrors,
			);
			this.config.minUpdateIntervalMs = backoff;
			return;
		}

		// "Message is not modified" - content hasn't changed meaningfully
		if (errStr.includes("message is not modified")) {
			// This is expected when content hasn't visually changed - ignore silently
			return;
		}

		// Parse error - markdown formatting issue
		if (errStr.includes("can't parse entities") || errStr.includes("Bad Request")) {
			logger.warn(
				{ chatId: this.chatId, error: errStr },
				"markdown parse error, falling back to plain text",
			);

			this.useMarkdown = false;

			// Retry immediately with plain text
			if (this.messageId) {
				try {
					await this.api.editMessageText(
						this.chatId,
						this.messageId,
						`${displayContent}\n\n⏳ generating...`,
					);
					this.lastSentContent = this.content;
					this.lastUpdateTime = Date.now();
					this.clearForceUpdateTimer();
				} catch (fallbackErr) {
					logger.error({ error: String(fallbackErr) }, "plain text fallback also failed");
				}
			}
			return;
		}

		// Unknown error
		logger.error(
			{ error: errStr, chatId: this.chatId, errors: this.consecutiveErrors },
			"streaming update failed",
		);

		// If we have too many consecutive errors, pause and set a recovery timer
		if (this.consecutiveErrors >= 3) {
			logger.warn(
				{ chatId: this.chatId },
				"too many consecutive errors, pausing streaming updates (60s recovery)",
			);
			this.config.minUpdateIntervalMs = 30000; // Effectively pause updates

			// Recovery timer: reset error counter after 60s so updates can resume
			setTimeout(() => {
				if (!this.isFinished) {
					this.consecutiveErrors = 0;
					this.config.minUpdateIntervalMs = DEFAULT_CONFIG.minUpdateIntervalMs;
					logger.debug({ chatId: this.chatId }, "streaming error recovery: counters reset");
				}
			}, 60_000);
		}
	}

	/**
	 * Parse retry-after value from rate limit error.
	 */
	private parseRetryAfter(errStr: string): number {
		const match = errStr.match(/retry after (\d+)/i);
		return match ? Number.parseInt(match[1], 10) * 1000 : 5000;
	}

	/**
	 * Finish the streaming response with final content and optional keyboard.
	 *
	 * @param finalText - Text to show when nothing was streamed; streamed text wins
	 * @param options.keyboard - Custom keyboard, or null to disable
	 */
	async finish(
		finalText: string,
		options?: { keyboard?: InlineKeyboard | null },
	): Promise<StreamDelivery> {
		this.stopTypingIndicator();
		this.clearForceUpdateTimer();

		// Flush pending content BEFORE marking finished — flush() exits early when isStopped() is true.
		await this.streamLoop.flush();
		this.streamLoop.stop();
		await this.streamLoop.waitForInFlight();

		this.isFinished = true;
		this.hasSucceeded = true;

		if (!this.messageId) {
			logger.warn({ chatId: this.chatId }, "cannot finish stream - no message ID");
			return "failed";
		}

		if (!this.content.trim()) {
			this.content = finalText;
		}

		// Filter final content for secrets — check the FULL content across all messages.
		// Note: rollover chunks are pre-filtered in rollOverToNewMessage(), so this
		// catches secrets that only appear when chunks are concatenated.
		const filterResult = filterWithOptionalConfig(this.content, this.config.secretFilterConfig);

		if (filterResult.blocked) {
			logger.warn(
				{ chatId: this.chatId, patterns: filterResult.matches.map((m) => m.pattern) },
				"secrets detected in final streaming content",
			);
			// Delete previously finalized rollover messages
			for (const msgId of this.finalizedMessageIds) {
				try {
					await this.api.deleteMessage(this.chatId, msgId);
				} catch (err) {
					// A part of the blocked answer stays visible; operators must know.
					logger.error(
						{ chatId: this.chatId, messageId: msgId, error: String(err) },
						"failed to delete finalized rollover message of blocked streaming answer",
					);
				}
			}
			// Replace the current message with a warning
			await this.replaceWithBlockedWarning(this.messageId);
			return "blocked";
		}

		// Only finalize the remaining content from the current message (after rollover offset).
		// Previous rollover messages are already finalized.
		const hasRemaining = this.content.slice(this.rolledContentOffset).trim() !== "";

		// Split remaining content for Telegram's message limit
		const chunks = hasRemaining ? sanitizeAndSplitResponse(this.currentMessageContent()) : [];

		// Determine keyboard to use
		const keyboard =
			options?.keyboard !== null && this.config.showInlineKeyboard
				? (options?.keyboard ?? createCompactKeyboard())
				: undefined;

		try {
			if (chunks.length === 0) {
				// The rollover messages already hold the whole answer.
				await this.api.deleteMessage(this.chatId, this.messageId).catch(() => {});
			}
			for (const [i, chunk] of chunks.entries()) {
				const replyMarkup = i === chunks.length - 1 ? keyboard : undefined;
				// First chunk replaces the current streaming message
				if (i === 0 && (await this.editFinalChunk(this.messageId, chunk, replyMarkup))) {
					continue;
				}
				const sent = await this.withPlainTextFallback(chunk, (text, parseMode) =>
					this.api.sendMessage(this.chatId, text, {
						parse_mode: parseMode,
						reply_markup: replyMarkup,
						message_thread_id: this.messageThreadId,
					}),
				);
				// Track for reaction context
				recordBotMessage(this.chatId, sent.message_id);
				if (i === 0) {
					// The new message replaces the streaming message that could not be edited.
					await this.api.deleteMessage(this.chatId, this.messageId).catch(() => {});
				}
			}
		} catch (err) {
			logger.error({ chatId: this.chatId, error: String(err) }, "streaming finish failed");
			await this.api
				.sendMessage(
					this.chatId,
					"⚠️ The full answer could not be delivered. Ask me to repeat it.",
					{
						message_thread_id: this.messageThreadId,
					},
				)
				.catch(() => {});
			await this.reactionController?.setError();
			return "failed";
		}

		logger.info(
			{
				chatId: this.chatId,
				messageId: this.messageId,
				contentLength: this.content.length,
				chunks: chunks.length,
				rolledMessages: this.finalizedMessageIds.length,
				usedMarkdown: this.useMarkdown,
			},
			"streaming response finished",
		);

		// Signal successful completion via status reaction
		await this.reactionController?.setDone();

		return "delivered";
	}

	/**
	 * Replace a blocked message with a warning. When Telegram rejects the edit, the message is
	 * deleted and the warning is sent as a new one.
	 */
	private async replaceWithBlockedWarning(messageId: number): Promise<void> {
		const warning =
			"⚠️ Response blocked by security filter.\n\n" +
			"The response contained what appears to be sensitive credentials.";
		try {
			await this.api.editMessageText(this.chatId, messageId, warning);
			return;
		} catch (err) {
			if (String(err).includes("message is not modified")) return;
			logger.warn(
				{ chatId: this.chatId, error: String(err) },
				"warning edit rejected, deleting the blocked message",
			);
		}
		try {
			await this.api.deleteMessage(this.chatId, messageId);
		} catch (err) {
			logger.error(
				{ chatId: this.chatId, messageId, error: String(err) },
				"blocked message could not be replaced or deleted and may still be visible",
			);
		}
		try {
			const sent = await this.api.sendMessage(this.chatId, warning, {
				message_thread_id: this.messageThreadId,
			});
			this.messageId = sent.message_id;
		} catch (err) {
			logger.warn({ chatId: this.chatId, error: String(err) }, "blocked warning not sent");
		}
	}

	/**
	 * Put the final text in the streaming message.
	 * Returns false when Telegram rejects the edit, so the caller can send a new message.
	 */
	private async editFinalChunk(
		messageId: number,
		chunk: string,
		replyMarkup?: InlineKeyboard,
	): Promise<boolean> {
		try {
			await this.withPlainTextFallback(chunk, (text, parseMode) =>
				this.api.editMessageText(this.chatId, messageId, text, {
					parse_mode: parseMode,
					reply_markup: replyMarkup,
				}),
			);
			return true;
		} catch (err) {
			if (String(err).includes("message is not modified")) return true;
			logger.warn(
				{ chatId: this.chatId, error: String(err) },
				"final edit rejected, sending the answer as a new message",
			);
			return false;
		}
	}

	/**
	 * Deliver final text as MarkdownV2, or as plain text when Telegram rejects the markup.
	 */
	private async withPlainTextFallback<T>(
		chunk: string,
		deliver: (text: string, parseMode?: "MarkdownV2") => Promise<T>,
	): Promise<T> {
		if (this.useMarkdown) {
			try {
				return await deliver(convertToTelegramMarkdown(chunk), "MarkdownV2");
			} catch (err) {
				const errStr = String(err);
				const markupRejected =
					errStr.includes("can't parse entities") || errStr.includes("Bad Request");
				if (!markupRejected || errStr.includes("message is not modified")) throw err;
				logger.warn({ error: errStr }, "markdown parse error on finish, retrying with plain text");
			}
		}
		return deliver(chunk);
	}

	/**
	 * Abort the streaming response (e.g., on error or timeout).
	 *
	 * @param errorMessage - Message to display (default: generic error)
	 */
	async abort(errorMessage?: string): Promise<void> {
		this.stopTypingIndicator();
		this.clearForceUpdateTimer();

		// Flush pending content BEFORE marking finished — flush() exits early when isStopped() is true.
		await this.streamLoop.flush();
		this.streamLoop.stop();
		await this.streamLoop.waitForInFlight();

		this.isFinished = true;

		if (!this.messageId) {
			return;
		}

		// Don't overwrite a successful response — if finish() already sent
		// the final message, a late timeout/error should not replace it.
		if (this.hasSucceeded) {
			logger.info(
				{ chatId: this.chatId, messageId: this.messageId },
				"abort called after successful finish, preserving response",
			);
			return;
		}

		const message = errorMessage ?? "❌ An error occurred while generating the response.";

		try {
			await this.api.editMessageText(this.chatId, this.messageId, message);
			logger.info({ chatId: this.chatId }, "streaming response aborted");
		} catch (err) {
			logger.error({ error: String(err) }, "failed to abort streaming message");
		}

		// Signal error via status reaction (unless this was a successful finish + late abort)
		if (this.reactionController && !this.hasSucceeded) {
			await this.reactionController.setError();
		}
	}
}

/**
 * Create a streaming response helper.
 *
 * This is the recommended way to create a StreamingResponse instance.
 *
 * @example
 * ```typescript
 * const streamer = createStreamingResponse(bot.api, chatId, {
 *   minUpdateIntervalMs: 2000,  // Slower updates for busy chats
 *   showInlineKeyboard: true,
 * });
 * ```
 */
export function createStreamingResponse(
	api: Api,
	chatId: number,
	config?: StreamingConfig,
): StreamingResponse {
	return new StreamingResponse(api, chatId, config);
}
