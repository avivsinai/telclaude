import type { Bot, Context } from "grammy";

import type { PermissionTier } from "../config/config.js";
import { getChildLogger } from "../logging.js";
import { saveMediaStream } from "../media/store.js";
import { hasAdmin } from "../security/admin-claim.js";
import type { AuditLogger } from "../security/audit.js";
import { isChatBanned } from "../security/banned-chats.js";
import { containsHomoglyphs, foldHomoglyphs } from "../security/homoglyphs.js";
import { filterOutputWithConfig, type SecretFilterConfig } from "../security/output-filter.js";
import {
	checkPairingRate,
	createPairingCode,
	formatPairingPrompt,
	formatPairingRateNotice,
	isChatPaired,
} from "../security/pairing.js";
import { isBotMessage, removeReaction, storeReaction } from "../storage/reactions.js";
import { chatIdToString, normalizeTelegramId, sleep } from "../utils.js";
import { resolveControlCommandGate } from "./command-gating.js";
import { hasTelegramControlCommand } from "./control-commands.js";
import { registerKeyboardHandlers } from "./keyboard-handlers.js";
import { resolveMentionGatingWithBypass } from "./mention-gating.js";
import { isTranscribable } from "./multimodal.js";
import { convertAndSendMessage, SECRET_BLOCKED_MESSAGE, sendMediaToChat } from "./outbound.js";
import { sanitizeAndSplitResponse } from "./sanitize.js";
import {
	type BotInfo,
	buildPushName,
	getFileIdFromMessage,
	getMediaTypeFromMessage,
	getMimeTypeFromMessage,
	type TelegramInboundMessage,
	type TelegramMediaPayload,
} from "./types.js";

export type InboxMonitorOptions = {
	bot: Bot;
	botInfo: BotInfo;
	verbose: boolean;
	dryRun?: boolean;
	onMessage: (msg: TelegramInboundMessage) => Promise<void>;
	allowedChats?: (number | string)[];
	groupChat?: {
		requireMention?: boolean;
		allowTextCommands?: boolean;
	};
	secretFilterConfig?: SecretFilterConfig;
	auditLogger?: AuditLogger;
	/** Enable inline keyboard buttons on responses. Default: true */
	enableKeyboards?: boolean;
	/**
	 * DM pairing flow (W4). When enabled, an unknown-chat private DM receives a
	 * one-time pairing code instead of being silently dropped. Operators approve
	 * the code via `telclaude pairing approve <code>` to grant `defaultTier`.
	 */
	pairing?: {
		enabled?: boolean;
		defaultTier?: PermissionTier;
	};
};

export type InboxMonitorHandle = {
	close: () => Promise<void>;
};

/** An album is complete when no further file of it arrives in this time. */
const ALBUM_WAIT_MS = 1_000;

const ZERO_WIDTH_CHARS_REGEX = /\u200B|\u200C|\u200D|\uFEFF/gu;
export type InboundBodyNormalization = {
	normalized: string;
	changed: boolean;
	hadHomoglyphs: boolean;
	hadZeroWidth: boolean;
};

/**
 * Normalize inbound text for classification/prompting while preserving raw body for command parsing.
 */
export function normalizeInboundBody(body: string): InboundBodyNormalization {
	const hadHomoglyphs = containsHomoglyphs(body);
	const hadZeroWidth = ZERO_WIDTH_CHARS_REGEX.test(body);
	ZERO_WIDTH_CHARS_REGEX.lastIndex = 0;

	const withoutZeroWidth = body.replace(ZERO_WIDTH_CHARS_REGEX, "");
	const normalized = foldHomoglyphs(withoutZeroWidth);

	return {
		normalized,
		changed: normalized !== body,
		hadHomoglyphs,
		hadZeroWidth,
	};
}

/**
 * Monitor incoming Telegram messages.
 */
export async function monitorTelegramInbox(
	options: InboxMonitorOptions,
): Promise<InboxMonitorHandle> {
	const {
		bot,
		botInfo,
		verbose,
		dryRun = false,
		onMessage,
		allowedChats,
		groupChat,
		secretFilterConfig,
		auditLogger,
		enableKeyboards = true,
		pairing,
	} = options;
	const pairingEnabled = pairing?.enabled ?? true;
	const pairingDefaultTier: PermissionTier = pairing?.defaultTier ?? "READ_ONLY";
	const logger = getChildLogger({ module: "telegram-inbound" });
	const seen = new Set<string>();

	const botIdStr = chatIdToString(botInfo.id);
	const botUsername = botInfo.username?.toLowerCase();

	const requiresGroupMention = groupChat?.requireMention ?? false;
	const allowGroupTextCommands = groupChat?.allowTextCommands ?? false;

	const isGroupChat = (chatType: string) => ["group", "supergroup"].includes(chatType);

	const isMessageTargetingBot = (message: Context["message"]): boolean => {
		if (!message) return false;
		if (message.reply_to_message?.from?.id === botInfo.id) return true;

		if (!botUsername) return false;

		const bodyRaw = message.text ?? message.caption ?? "";
		const bodyLower = bodyRaw.toLowerCase();
		if (bodyLower.includes(`@${botUsername}`)) return true;

		const entities = message.entities ?? message.caption_entities ?? [];
		for (const entity of entities) {
			if (entity.type === "text_mention" && entity.user?.id === botInfo.id) {
				return true;
			}
			if (entity.type === "mention" || entity.type === "bot_command") {
				const segment = bodyRaw.slice(entity.offset, entity.offset + entity.length).toLowerCase();
				if (segment === `@${botUsername}` || segment.includes(`@${botUsername}`)) {
					return true;
				}
			}
		}

		return false;
	};

	const hasAnyTelegramMention = (message: Context["message"]): boolean => {
		const entities = message?.entities ?? message?.caption_entities ?? [];
		return entities.some((entity) => entity.type === "mention" || entity.type === "text_mention");
	};

	const hasControlCommand = (body: string): boolean => {
		return hasTelegramControlCommand(body, { botUsername });
	};

	// Helper to check if chat is allowed.
	// A chat passes if it's in telegram.allowedChats OR it has been approved via
	// the DM pairing flow (W4). Pairing-approved chats are additive — the config
	// allowlist still works as before.
	// SECURITY: Fails CLOSED when neither allowlist matches — if both are empty,
	// DM pairing is still the supported onboarding path.
	const isChatAllowed = (chatId: number, chatType: string): boolean => {
		const normalizedChatId = normalizeTelegramId(chatId) ?? String(chatId);

		// 1. Check if chat is in the config allowlist (if any).
		if (allowedChats && allowedChats.length > 0) {
			const isInAllowlist = allowedChats.some((allowed) => {
				const normalizedAllowed = normalizeTelegramId(allowed);
				if (normalizedAllowed && normalizedChatId) {
					return normalizedAllowed === normalizedChatId;
				}
				if (typeof allowed === "number") return allowed === chatId;
				return String(allowed) === String(chatId);
			});
			if (isInAllowlist) {
				if (!hasAdmin() && chatType === "private") {
					logger.info(
						{ chatId },
						"BOOTSTRAP: Allowing private message for admin claim (chat in allowedChats)",
					);
				}
				return true;
			}
		}

		// 2. Check if chat was approved via the pairing flow.
		if (isChatPaired(chatId)) {
			return true;
		}

		// Not allowed — log bootstrap/hint context but fail closed.
		if (!allowedChats || allowedChats.length === 0) {
			logger.warn(
				{ chatId },
				"DENIED: No allowedChats configured and chat not paired — denying for security",
			);
		} else if (!hasAdmin() && chatType === "private") {
			logger.warn(
				{ chatId },
				"BOOTSTRAP DENIED: Private chat not in allowedChats and not paired. " +
					"Add your chat ID to allowedChats or use DM pairing to enable admin claim.",
			);
		}
		return false;
	};

	// Emit a pairing code DM for an unknown private chat, respecting rate limits.
	// Kept close to isChatAllowed since both gate unknown-chat access.
	const tryEmitPairingCode = async (args: {
		userId: number;
		chatId: number;
		username?: string;
		dryRun: boolean;
		sendReply: (text: string) => Promise<void>;
	}): Promise<void> => {
		try {
			if (isChatBanned(args.chatId)) {
				logger.debug({ chatId: args.chatId }, "skipping pairing emit for banned chat");
				return;
			}

			const rateCheck = checkPairingRate(args.userId);
			if (!rateCheck.allowed) {
				if (verbose) {
					logger.debug(
						{ chatId: args.chatId, reason: rateCheck.reason },
						"pairing rate-limited; sending notice",
					);
				}
				const notice = formatPairingRateNotice(rateCheck);
				if (args.dryRun) {
					logger.info(
						{ chatId: args.chatId, reason: rateCheck.reason },
						"dry-run: would send pairing rate-limit notice",
					);
					return;
				}
				await args.sendReply(notice);
				return;
			}

			const issued = await createPairingCode({
				userId: args.userId,
				chatId: args.chatId,
				username: args.username,
				tier: pairingDefaultTier,
			});

			const prompt = formatPairingPrompt(issued.code, issued.expiresAt);

			if (args.dryRun) {
				logger.info(
					{ chatId: args.chatId, userId: args.userId },
					"dry-run: would send pairing prompt",
				);
				return;
			}

			await args.sendReply(prompt);

			if (auditLogger) {
				await auditLogger.log({
					timestamp: new Date(),
					requestId: `pairing_${Date.now()}`,
					telegramUserId: String(args.userId),
					telegramUsername: args.username,
					chatId: args.chatId,
					messagePreview: "(pairing code issued)",
					permissionTier: pairingDefaultTier,
					outcome: "success",
					errorType: "pairing_code_issued",
				});
			}
		} catch (err) {
			logger.error(
				{ chatId: args.chatId, userId: args.userId, error: String(err) },
				"failed to emit pairing code",
			);
		}
	};

	// Helper to build inbound message
	const buildInboundMessage = async (
		ctx: Context,
		isEdited = false,
	): Promise<TelegramInboundMessage | null> => {
		const message = isEdited ? ctx.editedMessage : ctx.message;
		if (!message) return null;

		const chat = message.chat;
		const from = message.from;

		if (!isChatAllowed(chat.id, chat.type)) {
			if (verbose) {
				logger.debug({ chatId: chat.id }, "message from non-allowed chat, ignoring");
			}

			// Reduce surface area: immediately leave unauthorized group/supergroup/channel
			if (["group", "supergroup", "channel"].includes(chat.type)) {
				try {
					await bot.api.leaveChat(chat.id);
					logger.info({ chatId: chat.id, chatType: chat.type }, "left unauthorized chat");
				} catch (err) {
					logger.warn({ chatId: chat.id, error: String(err) }, "failed to leave chat");
				}
				return null;
			}

			// DM pairing flow (W4): private unknown chat → emit a one-time pairing
			// code (rate-limited). Skipped when admin isn't claimed yet so the
			// admin-claim flow handled inside onMessage() still runs on first contact.
			if (
				pairingEnabled &&
				chat.type === "private" &&
				from?.id !== undefined &&
				hasAdmin() &&
				!isEdited
			) {
				await tryEmitPairingCode({
					userId: from.id,
					chatId: chat.id,
					username: from.username,
					dryRun,
					sendReply: async (text) => {
						await bot.api.sendMessage(chat.id, text, { parse_mode: "Markdown" });
					},
				});
			}
			return null;
		}

		if (requiresGroupMention && isGroupChat(chat.type)) {
			const wasMentioned = isMessageTargetingBot(message);
			const bodyRaw = message.text ?? message.caption ?? "";
			const controlCommand = hasControlCommand(bodyRaw);
			const commandGate = resolveControlCommandGate({
				useAccessGroups: false,
				authorizers: [],
				allowTextCommands: allowGroupTextCommands,
				hasControlCommand: controlCommand,
			});
			const mentionGate = resolveMentionGatingWithBypass({
				isGroup: true,
				requireMention: requiresGroupMention,
				canDetectMention: true,
				wasMentioned,
				hasAnyMention: hasAnyTelegramMention(message),
				allowTextCommands: allowGroupTextCommands,
				hasControlCommand: controlCommand,
				commandAuthorized: commandGate.commandAuthorized,
			});

			// Note: commandGate.shouldBlock is currently always false (useAccessGroups=false, default mode="allow").
			// When access groups are wired, re-add: commandGate.shouldBlock || mentionGate.shouldSkip
			if (mentionGate.shouldSkip) {
				if (verbose) {
					logger.debug(
						{
							chatId: chat.id,
							chatType: chat.type,
							commandBypass: mentionGate.shouldBypassMention,
							commandAuthorized: commandGate.commandAuthorized,
							controlCommand,
						},
						"group message gated by mention/command policy; ignoring",
					);
				}
				return null;
			}
		}

		const chatId = chatIdToString(chat.id);
		const body = message.text || message.caption || "";
		const normalizedBody = normalizeInboundBody(body);

		if (normalizedBody.changed) {
			logger.debug(
				{
					chatId: chat.id,
					messageId: message.message_id,
					hadHomoglyphs: normalizedBody.hadHomoglyphs,
					hadZeroWidth: normalizedBody.hadZeroWidth,
				},
				"normalized inbound message body",
			);
		}

		// Download media if present
		let mediaPath: string | undefined;
		let mediaTooLarge = false;
		const mediaType = getMediaTypeFromMessage(message);
		let mediaFilePath: string | undefined;
		let mediaFileId: string | undefined;
		let mimeType = getMimeTypeFromMessage(message);

		const fileId = getFileIdFromMessage(message);
		if (fileId) {
			try {
				const file = await bot.api.getFile(fileId);
				if (file.file_path) {
					mediaFilePath = file.file_path;
					mediaFileId = fileId;
					const downloadUrl = `https://api.telegram.org/file/bot${bot.token}/${file.file_path}`;
					const response = await fetch(downloadUrl);
					if (!response.ok) {
						throw new Error(`HTTP ${response.status}: ${response.statusText}`);
					}
					// Stream directly to file to prevent OOM on large files
					const saved = await saveMediaStream(response, { mimeType, category: "incoming" });
					mediaPath = saved.path;
					mimeType = saved.contentType;
				}
			} catch (err) {
				// handleInboundMessage tells the sender, after its access checks.
				mediaTooLarge = /file is too big|media too large/i.test(String(err));
				logger.warn({ fileId, error: String(err) }, "failed to download media");
			}
		}

		// Extract forum topic thread ID (present in supergroup forum messages)
		const messageThreadId = message.message_thread_id;

		const inboundMsg: TelegramInboundMessage = {
			id: String(message.message_id),
			chatId: chat.id,
			senderId: from?.id,
			from: chatId,
			to: botIdStr,
			body,
			normalizedBody: normalizedBody.normalized,
			pushName: from ? buildPushName(from) : undefined,
			username: from?.username,
			chatType: chat.type as "private" | "group" | "supergroup" | "channel",
			timestamp: message.date * 1000,
			isEdited,
			editedTimestamp: isEdited && message.edit_date ? message.edit_date * 1000 : undefined,
			replyToMessageId: message.reply_to_message?.message_id,
			messageThreadId,
			mediaPath,
			mediaType,
			mediaTooLarge,
			mediaFilePath,
			mediaFileId,
			mimeType,
			sendComposing: async () => {
				if (dryRun) {
					logger.debug({ chatId: chat.id }, "dry-run: would send typing action");
					return;
				}
				await bot.api.sendChatAction(chat.id, "typing", {
					message_thread_id: messageThreadId,
				});
			},
			reply: async (text: string, options?: { useMarkdown?: boolean }) => {
				// SECURITY: Filter for secret exfiltration BEFORE any processing
				// This is the last line of defense - ALL outbound text MUST pass through this
				// Use config-aware filtering to include additional patterns and entropy detection
				const filterResult = filterOutputWithConfig(text, secretFilterConfig);
				if (filterResult.blocked) {
					logger.error(
						{
							chatId: chat.id,
							matchCount: filterResult.matches.length,
							patterns: filterResult.matches.map((m) => m.pattern),
						},
						"BLOCKED: Secret exfiltration attempt detected in reply",
					);
					if (dryRun) {
						logger.warn(
							{ chatId: chat.id },
							"dry-run: reply blocked by secret filter; would send blocked notification",
						);
						return undefined;
					}
					// Send blocked notification instead of the secret-containing message
					await bot.api.sendMessage(chat.id, SECRET_BLOCKED_MESSAGE, {
						message_thread_id: messageThreadId,
					});
					return "blocked";
				}

				// Sanitize and split response into Telegram-safe chunks
				const chunks = sanitizeAndSplitResponse(text);

				if (dryRun) {
					logger.info(
						{
							chatId: chat.id,
							useMarkdown: options?.useMarkdown ?? false,
							chunkCount: chunks.length,
							preview: chunks[0]?.slice(0, 200),
						},
						"dry-run: would send reply",
					);
					return undefined;
				}

				// Send each chunk as a separate message with MarkdownV2 conversion
				for (let i = 0; i < chunks.length; i++) {
					const chunk = chunks[i];
					if (options?.useMarkdown) {
						// Legacy Markdown for system messages that are pre-formatted
						await bot.api.sendMessage(chat.id, chunk, {
							parse_mode: "Markdown",
							message_thread_id: messageThreadId,
						});
					} else {
						// Convert Claude's markdown to Telegram MarkdownV2
						await convertAndSendMessage(bot.api, chat.id, chunk, {
							replyToMessageId: i === 0 ? message.message_id : undefined,
							secretFilterConfig,
							messageThreadId,
						});
					}
				}
				return undefined;
			},
			sendMedia: async (payload: TelegramMediaPayload) => {
				if (dryRun) {
					logger.info(
						{
							chatId: chat.id,
							type: payload.type,
							caption: "caption" in payload ? payload.caption?.slice(0, 200) : undefined,
						},
						"dry-run: would send media",
					);
					return;
				}
				await sendMediaToChat(bot.api, chat.id, payload, undefined, secretFilterConfig, {
					messageThreadId,
				});
			},
			startStreaming: async (streamingConfig) => {
				if (dryRun) {
					logger.info({ chatId: chat.id }, "dry-run: would start streaming response");
					return null;
				}
				const { createStreamingResponse } = await import("./streaming.js");
				const streamer = createStreamingResponse(bot.api, chat.id, {
					...(streamingConfig ?? {}),
					secretFilterConfig,
					messageThreadId,
				});
				await streamer.start();
				return streamer;
			},
			raw: message,
		};

		return inboundMsg;
	};

	/** Files of the albums that are still arriving. Telegram sends one message for each file. */
	const albums = new Map<string, Context[]>();

	/** One message for a whole album, returned to the handler of its first file. */
	const buildAlbumMessage = async (
		albumId: string,
		ctx: Context,
	): Promise<TelegramInboundMessage | null> => {
		const arriving = albums.get(albumId);
		if (arriving) {
			arriving.push(ctx);
			return null;
		}
		const album = [ctx];
		albums.set(albumId, album);
		let size: number;
		do {
			size = album.length;
			await sleep(ALBUM_WAIT_MS);
		} while (album.length > size);
		albums.delete(albumId);

		const messages = (await Promise.all(album.map((part) => buildInboundMessage(part)))).filter(
			(msg) => msg !== null,
		);
		if (messages.length === 0) return null;
		const failedDownload = messages.find((msg) => !msg.mediaPath);
		const body = messages
			.map((msg) => msg.body)
			.filter(Boolean)
			.join("\n");
		return {
			...(failedDownload ?? messages[0]),
			body,
			normalizedBody: normalizeInboundBody(body).normalized,
		};
	};

	// Register keyboard handlers (callback queries must be registered before message handlers)
	if (enableKeyboards) {
		registerKeyboardHandlers(bot, { auditLogger });
	}

	// Handle text messages
	logger.debug("registering message:text handler");
	bot.on("message:text", async (ctx) => {
		logger.debug(
			{ chatId: ctx.chat.id, messageId: ctx.message.message_id },
			"received text message",
		);
		const msgId = `${ctx.chat.id}:${ctx.message.message_id}`;
		if (seen.has(msgId)) return;
		seen.add(msgId);

		// Clean up old entries (keep last 1000)
		if (seen.size > 1000) {
			const entries = Array.from(seen);
			for (let i = 0; i < entries.length - 1000; i++) {
				seen.delete(entries[i]);
			}
		}

		const msg = await buildInboundMessage(ctx, false);
		if (!msg) return;

		try {
			await onMessage(msg);
		} catch (err) {
			logger.error({ msgId, error: String(err) }, "message handler failed");
		}
	});

	// Handle media messages
	bot.on(
		["message:photo", "message:document", "message:voice", "message:video", "message:audio"],
		async (ctx) => {
			const msgId = `${ctx.chat.id}:${ctx.message.message_id}`;
			if (seen.has(msgId)) return;
			seen.add(msgId);

			// Each file of an album that can be transcribed stays a message of its own.
			const albumId = isTranscribable(getMediaTypeFromMessage(ctx.message))
				? undefined
				: ctx.message.media_group_id;
			const msg = albumId
				? await buildAlbumMessage(`${ctx.chat.id}:${albumId}`, ctx)
				: await buildInboundMessage(ctx, false);
			if (!msg) return;

			try {
				await onMessage(msg);
			} catch (err) {
				logger.error({ msgId, error: String(err) }, "media message handler failed");
			}
		},
	);

	// Handle edited messages
	bot.on("edited_message:text", async (ctx) => {
		const msg = await buildInboundMessage(ctx, true);
		if (!msg) return;

		try {
			await onMessage(msg);
		} catch (err) {
			logger.error({ error: String(err) }, "edited message handler failed");
		}
	});

	// Handle message reactions (for context in subsequent conversations)
	bot.on("message_reaction", async (ctx) => {
		const chatId = ctx.chat?.id;
		const userId = ctx.from?.id; // May be undefined in channels (actor_chat)
		const messageId = ctx.messageReaction?.message_id;

		// Guard: require all fields
		if (!chatId || !messageId || !userId) {
			logger.debug(
				{ chatId, messageId, userId },
				"skipping reaction: missing chatId, messageId, or userId",
			);
			return;
		}

		// Guard: only allowed chats
		if (!isChatAllowed(chatId, ctx.chat.type)) {
			return;
		}

		// Guard: reject banned chats (security: prevent banned users from influencing context)
		if (isChatBanned(chatId)) {
			logger.debug({ chatId }, "skipping reaction: chat is banned");
			return;
		}

		// Guard: only reactions to bot messages
		if (!isBotMessage(chatId, messageId)) {
			logger.debug({ chatId, messageId }, "skipping reaction: not a bot message");
			return;
		}

		// Process emoji reactions (ignore custom/paid)
		try {
			const { emojiAdded, emojiRemoved } = ctx.reactions();

			for (const emoji of emojiAdded) {
				storeReaction(chatId, messageId, userId, emoji);
				logger.debug({ chatId, messageId, userId, emoji, action: "added" }, "reaction stored");
			}

			for (const emoji of emojiRemoved) {
				removeReaction(chatId, messageId, userId, emoji);
				logger.debug({ chatId, messageId, userId, emoji, action: "removed" }, "reaction removed");
			}
		} catch (err) {
			logger.error({ error: String(err), chatId, messageId }, "reaction handler failed");
		}
	});

	return {
		close: async () => {
			await bot.stop();
		},
	};
}
