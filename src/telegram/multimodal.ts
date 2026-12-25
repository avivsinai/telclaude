/**
 * Media handling for inbound Telegram messages.
 *
 * The contained runtime has no file, vision or terminal tool, so the relay turns voice, audio and
 * (when enabled) the sound of a video into text. No other file reaches the agent: the user gets a
 * notice, or the prompt says that the file cannot be opened.
 */

import { loadConfig } from "../config/config.js";
import { getChildLogger } from "../logging.js";
import {
	type FeatureRateLimitConfig,
	getMultimediaRateLimiter,
} from "../services/multimedia-rate-limit.js";
import { getTranscriptionAvailability, transcribeAudio } from "../services/transcription.js";
import { isVideoProcessingAvailable, processVideo } from "../services/video-processor.js";
import type { TelegramMediaType } from "./types.js";

const logger = getChildLogger({ module: "multimodal" });

/** Default rate limits for transcription (same as TTS) */
const DEFAULT_TRANSCRIPTION_LIMITS: FeatureRateLimitConfig = {
	maxPerHourPerUser: 20,
	maxPerDayPerUser: 50,
};

/** Default rate limits for video processing (more conservative) */
const DEFAULT_VIDEO_LIMITS: FeatureRateLimitConfig = {
	maxPerHourPerUser: 10,
	maxPerDayPerUser: 30,
};

export type MultimodalContext = {
	body: string;
	mediaPath?: string;
	mediaType?: TelegramMediaType;
	mimeType?: string;
	/** The download failed because of the size limit */
	mediaTooLarge?: boolean;
	/** Pre-computed transcript (if already transcribed) */
	transcript?: string;
	/** Why there is no transcript, for the user */
	transcriptError?: string;
	/** True if input was a voice message (for protocol alignment) */
	wasVoiceMessage?: boolean;
};

const AUDIO_MEDIA_TYPES: TelegramMediaType[] = ["voice", "audio"];
const VIDEO_MEDIA_TYPES: TelegramMediaType[] = ["video", "animation"];

const IMAGE_MIME_TYPES = ["image/jpeg", "image/png", "image/gif", "image/webp", "image/svg+xml"];

const TEXT_DOCUMENT_MIME_TYPES = [
	"text/plain",
	"text/markdown",
	"text/csv",
	"text/html",
	"text/css",
	"text/javascript",
	"application/json",
	"application/xml",
	"application/javascript",
];

/**
 * Options for multimodal context processing.
 */
export type ProcessMultimodalOptions = {
	/** User ID for rate limiting. If not provided, rate limiting is skipped. */
	userId?: string;
};

/**
 * Process media context and transcribe audio if needed.
 * Call this before buildMultimodalPrompt to handle async transcription.
 *
 * @param ctx - Multimodal context with media info
 * @param options - Processing options (userId for rate limiting)
 * @returns Context with transcript populated if audio was transcribed
 */
export async function processMultimodalContext(
	ctx: MultimodalContext,
	options: ProcessMultimodalOptions = {},
): Promise<MultimodalContext> {
	const { mediaPath, mediaType, transcript } = ctx;
	const { userId } = options;

	// Skip if no media or already processed
	if (!mediaPath || !mediaType) {
		return ctx;
	}

	const rateLimiter = userId ? getMultimediaRateLimiter() : null;

	// Check if this is transcribable audio/voice
	if (AUDIO_MEDIA_TYPES.includes(mediaType) && !transcript) {
		// Check rate limit if userId provided
		if (rateLimiter && userId) {
			const limits = DEFAULT_TRANSCRIPTION_LIMITS;
			const limitResult = rateLimiter.checkLimit("transcription", userId, limits);
			if (!limitResult.allowed) {
				logger.info({ userId, reason: limitResult.reason }, "transcription rate limited");
				return {
					...ctx,
					transcriptError: limitResult.reason,
				};
			}
		}

		const availability = await getTranscriptionAvailability();
		if (!availability.available) {
			return { ...ctx, transcriptError: availability.reason };
		}

		try {
			logger.info({ mediaPath, mediaType }, "transcribing audio");
			const result = await transcribeAudio(mediaPath, { userId });

			// Consume rate limit point on success
			if (rateLimiter && userId) {
				rateLimiter.consume("transcription", userId);
			}

			logger.info(
				{
					mediaPath,
					textLength: result.text.length,
					language: result.language,
					durationSeconds: result.durationSeconds,
				},
				"audio transcribed successfully",
			);

			return {
				...ctx,
				transcript: result.text,
				wasVoiceMessage: mediaType === "voice",
			};
		} catch (error) {
			logger.error({ mediaPath, error }, "audio transcription failed");
		}
	}

	// Check if this is a video that needs processing
	if (
		VIDEO_MEDIA_TYPES.includes(mediaType) &&
		!transcript &&
		(await isVideoProcessingAvailable())
	) {
		// Check rate limit if userId provided
		if (rateLimiter && userId) {
			const limits = DEFAULT_VIDEO_LIMITS;
			const limitResult = rateLimiter.checkLimit("video_processing", userId, limits);
			if (!limitResult.allowed) {
				logger.info({ userId, reason: limitResult.reason }, "video processing rate limited");
				return {
					...ctx,
					transcriptError: limitResult.reason,
				};
			}
		}

		try {
			logger.info({ mediaPath, mediaType }, "processing video");
			const result = await processVideo(mediaPath, { userId });

			// Consume rate limit point on success
			if (rateLimiter && userId) {
				rateLimiter.consume("video_processing", userId);
			}

			logger.info(
				{
					mediaPath,
					frameCount: result.framePaths.length,
					hasTranscript: !!result.transcript,
					durationSeconds: result.durationSeconds,
				},
				"video processed successfully",
			);

			return {
				...ctx,
				transcript: result.transcript,
			};
		} catch (error) {
			logger.error({ mediaPath, error }, "video processing failed");
		}
	}

	return ctx;
}

/** True when the relay can turn this media into text. */
export function isTranscribable(mediaType?: TelegramMediaType): boolean {
	if (!mediaType) return false;
	return (
		AUDIO_MEDIA_TYPES.includes(mediaType) ||
		(VIDEO_MEDIA_TYPES.includes(mediaType) && loadConfig().videoProcessing?.enabled === true)
	);
}

/**
 * The answer to a message that must not start a turn because its file is lost, or because the file
 * is all it has and nobody can read it. Null when the message can start a turn.
 *
 * NOTE: Call processMultimodalContext first when the media is transcribable.
 */
export function unusableMediaNotice(ctx: MultimodalContext): string | null {
	const { body, mediaPath, mediaType, mediaTooLarge, transcript, transcriptError } = ctx;
	if (!mediaType) return null;

	if (!mediaPath) {
		return mediaTooLarge
			? "I could not download that file because it is larger than 20 MB, so I did not process your message."
			: "I could not download that file, so I did not process your message. Please send it again.";
	}
	if (transcript || body.trim()) return null;

	if (AUDIO_MEDIA_TYPES.includes(mediaType) || transcriptError) {
		return `I could not transcribe that recording. ${transcriptError ? `${transcriptError} ` : ""}Please send it as text.`;
	}
	return "I cannot open images, videos or other files here. Please send the content as text.";
}

/**
 * Build the prompt from the text of a message and what is known about its media.
 *
 * NOTE: Call processMultimodalContext first to transcribe audio, and do not start a turn when
 * unusableMediaNotice has an answer.
 */
export function buildMultimodalPrompt(ctx: MultimodalContext): string {
	const { body, mediaType, mimeType, transcript, transcriptError } = ctx;
	const trimmedBody = body.trim();
	if (!mediaType) return trimmedBody;

	const mediaDescription = getMediaDescription(mediaType, mimeType);
	if (!transcript) {
		const reason = transcriptError ? ` (${transcriptError})` : "";
		return `${trimmedBody}\n\n[Attached: ${mediaDescription}. Attached files cannot be opened here${reason}. Tell the user that you did not get the content.]`;
	}

	const transcriptBlock = AUDIO_MEDIA_TYPES.includes(mediaType)
		? `[Voice/Audio Transcript]\n${transcript}`
		: `[Video Audio Transcript. The picture cannot be seen here.]\n${transcript}`;
	return trimmedBody
		? `${trimmedBody}\n\n[Attached: ${mediaDescription}]\n${transcriptBlock}`
		: `The user sent ${mediaDescription}.\n\n${transcriptBlock}`;
}

/**
 * Build a compact, path-free version of the user input for durable memory capture.
 * This intentionally omits local file paths while preserving the human meaning of the turn.
 */
export function buildMemoryCaptureText(ctx: MultimodalContext): string {
	const { body, mediaType, mimeType, transcript } = ctx;
	const trimmedBody = body.trim();

	if (!mediaType) {
		return trimmedBody || "User sent a short empty message.";
	}

	const mediaDescription = getMediaDescription(mediaType, mimeType);
	const parts: string[] = [];
	if (trimmedBody) {
		parts.push(trimmedBody);
	}
	parts.push(`[Attached: ${mediaDescription}]`);
	if (transcript) {
		parts.push(`[Transcript] ${transcript}`);
	}
	return parts.join("\n");
}

/**
 * Get a human-readable description of the media type.
 */
function getMediaDescription(mediaType: TelegramMediaType, mimeType?: string): string {
	switch (mediaType) {
		case "photo":
			return "an image";
		case "document":
			if (mimeType) {
				if (IMAGE_MIME_TYPES.includes(mimeType)) {
					return "an image file";
				}
				if (mimeType === "application/pdf") {
					return "a PDF document";
				}
				if (TEXT_DOCUMENT_MIME_TYPES.includes(mimeType)) {
					return "a text document";
				}
			}
			return "a document";
		case "voice":
			return "a voice message";
		case "audio":
			return "an audio file";
		case "video":
			return "a video";
		case "animation":
			return "an animated GIF/video";
		case "sticker":
			return "a sticker";
		default:
			return "a file";
	}
}
