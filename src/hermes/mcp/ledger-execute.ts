import {
	householdMetricBindingKeyFromSubject,
	recordHouseholdMetric,
} from "../../household-metrics/store.js";
import type { HouseholdReminderSystemOriginAuthorizer } from "../../household-reminders/system-origin-authorizer.js";
import type { BrowserActEvidence } from "../../relay/browser-act-evidence.js";
import {
	type BrowserWriteContext,
	type BrowserWriteExecutionCheck,
	type PreparedBrowserWrite,
	verifyBrowserWriteExecution,
} from "../../relay/browser-write-confirm.js";
import type { OutboundDeliveryDispatcher } from "../../relay/outbound-delivery-dispatcher.js";
import type { ProviderProxyRequest, ProviderProxyResponse } from "../../relay/provider-proxy.js";
import type { WhatsAppHouseholdReplyBindingResolver } from "../../relay/whatsapp-household-bindings.js";
import { redactSecrets } from "../../security/output-filter.js";
import {
	type AttachmentRef,
	type DeliveryReceipt,
	DeliveryReceiptSchema,
	EdgeAdapterSchemaVersions,
	type PreparedOutbound,
	PreparedOutboundSchema,
} from "../edge-adapter-contract.js";
import { edgePreparedPayloadHash } from "../edge-adapter-runtime.js";
import type {
	RelayConversation,
	RelayConversationInboundTurn,
} from "../relay-conversation-store.js";
import { targetableRelayConversationMembers } from "../relay-conversation-store.js";
import type {
	TelclaudeMcpAuthorityStamp,
	TelclaudeMcpBridgeDependencies,
	TelclaudeMcpOutboundExecuteRequest,
} from "./bridge.js";
import type {
	TelclaudeMcpBrowserWriteSideEffectRecord,
	TelclaudeMcpOutboundSideEffectRecord,
	TelclaudeMcpProviderSideEffectRecord,
	TelclaudeMcpScheduledOutboundSideEffectRecord,
	TelclaudeMcpSideEffectAuthorizeResult,
	TelclaudeMcpSideEffectLedger,
	TelclaudeMcpSideEffectRecord,
	TelclaudeMcpSideEffectTerminalFailure,
} from "./side-effect-ledger.js";

/**
 * Re-derives evidence and commits a confirmed browser write. Injected like the
 * provider proxy / outbound dispatcher so the ledger never imports the broker.
 *
 * `recaptureEvidence` MUST recapture the live page with the record's stored
 * `evidenceNonce` and `observedSignals: {}` — that is the only way an unchanged page
 * re-produces the same revision/url/submitted-value HMACs and re-matches the prepared
 * `bindingHash`. A fresh random nonce (or a mutated page) yields a different binding
 * hash and `verifyBrowserWriteExecution` fails closed with `write_confirm_binding_drift`.
 * `commit` runs the actual state-changing act and returns a small JSON receipt; it is
 * called only after verification passes. To close the recapture->dispatch TOCTOU,
 * `commit` recaptures the live page one final time immediately before the irreversible
 * dispatch and re-runs `reVerify` — the SAME `verifyBrowserWriteExecution` closure the
 * ledger gated with, bound to the prepared record's reconstruction — so the
 * immediately-before check is byte-identical to the gate and cannot diverge.
 */
export interface BrowserWriteCommitter {
	recaptureEvidence(record: TelclaudeMcpBrowserWriteSideEffectRecord): Promise<BrowserActEvidence>;
	commit(
		record: TelclaudeMcpBrowserWriteSideEffectRecord,
		reVerify: (currentEvidence: BrowserActEvidence) => BrowserWriteExecutionCheck,
	): Promise<{ readonly receipt: Record<string, unknown> }>;
}

export type BrowserWriteSessionValidationResult =
	{ readonly ok: true } | { readonly ok: false; readonly code: string; readonly reason: string };

export type BrowserWriteSessionValidator = (input: {
	readonly record: TelclaudeMcpBrowserWriteSideEffectRecord;
	readonly request: TelclaudeMcpBrowserWriteExecuteRequest;
	readonly activeSessionRef: string;
	readonly nowMs: number;
}) => BrowserWriteSessionValidationResult | Promise<BrowserWriteSessionValidationResult>;

export type TelclaudeMcpBrowserWriteExecuteRequest = {
	readonly actorId: string;
	readonly profileId: string;
	readonly domain: string;
	readonly endpointId: string;
	readonly turnConversationRef?: string;
	readonly actionRef: string;
};

export type TelclaudeMcpBrowserWriteExecuteResult =
	| { readonly ok: true; readonly receipt: Record<string, unknown> }
	| (TelclaudeMcpSideEffectTerminalFailure & { readonly ok: false })
	| {
			readonly ok: false;
			readonly code: string;
			readonly reason: string;
			readonly retryable: boolean;
			readonly record?: TelclaudeMcpSideEffectRecord;
	  };

type TelclaudeMcpExecuteAuthority = Pick<
	TelclaudeMcpAuthorityStamp,
	"actorId" | "profileId" | "domain" | "turnConversationRef"
>;

type TelclaudeMcpProviderWriteExecuteRequest = TelclaudeMcpExecuteAuthority & {
	readonly actionRef: string;
	readonly providerScopes: readonly string[];
};

export type TelclaudeMcpProviderWriteExecuteResult =
	| TelclaudeMcpSideEffectAuthorizeResult
	| {
			readonly ok: false;
			readonly code: string;
			readonly reason: string;
			readonly retryable: boolean;
			readonly record?: TelclaudeMcpSideEffectRecord;
	  };

export type TelclaudeMcpLedgerExecuteDependencies = Pick<
	TelclaudeMcpBridgeDependencies,
	"outboundExecute" | "browseActExecute"
> & {
	providerExecuteWrite(
		request: TelclaudeMcpProviderWriteExecuteRequest,
	): Promise<TelclaudeMcpProviderWriteExecuteResult>;
	/**
	 * Execute a confirmed browser write (S3) by ledger ref. This is the concrete
	 * name the committed ledger/tests use; `browseActExecute` is the bridge-facing
	 * alias of the SAME function so the dependency surface composes by spread.
	 */
	browserWriteExecute(
		request: TelclaudeMcpBrowserWriteExecuteRequest,
	): Promise<TelclaudeMcpBrowserWriteExecuteResult>;
	scheduledOutboundExecute(request: {
		readonly outboundRef: string;
		/**
		 * Final durable fire CAS. It runs after immediate policy revalidation and
		 * before the transport dispatcher; a loser cannot send.
		 */
		readonly beforeDispatch: () => boolean | Promise<boolean>;
	}): Promise<TelclaudeMcpScheduledOutboundExecuteResult>;
};

export type TelclaudeMcpScheduledOutboundExecuteResult =
	| {
			readonly ok: true;
			readonly record: TelclaudeMcpSideEffectRecord;
			readonly receipt: DeliveryReceipt;
	  }
	| Extract<TelclaudeMcpSideEffectAuthorizeResult, { ok: false }>;

export type TelclaudeMcpProviderSidecarApprovalTokenRequest = {
	readonly record: TelclaudeMcpProviderSideEffectRecord;
	readonly providerId: string;
	readonly service: string;
	readonly action: string;
	readonly params: Record<string, unknown>;
	readonly subjectUserId?: string;
	readonly actorUserId: string;
	readonly approvalNonce: string;
};

export type TelclaudeMcpProviderSidecarApprovalTokenIssuer = (
	request: TelclaudeMcpProviderSidecarApprovalTokenRequest,
) => string | Promise<string>;

export type TelclaudeMcpSideEffectApprovalTokenResolution =
	| {
			readonly ok: true;
			readonly approvalToken: string;
			readonly approvalId?: string;
			readonly finalize?: () => void;
	  }
	| {
			readonly ok: false;
			readonly code: string;
			readonly reason: string;
			readonly retryable: boolean;
	  };

export type TelclaudeMcpSideEffectApprovalTokenResolver = (request: {
	readonly actionRef: string;
	readonly record: TelclaudeMcpSideEffectRecord;
}) =>
	| TelclaudeMcpSideEffectApprovalTokenResolution
	| Promise<TelclaudeMcpSideEffectApprovalTokenResolution>;

export type TelclaudeMcpOutboundConversationResolver = (
	conversationRef: string,
	nowMs: number,
) => RelayConversation | null | Promise<RelayConversation | null>;

export type TelclaudeMcpInboundTurnAuthorityResolver = (request: {
	readonly turnConversationRef: string;
	readonly expectedConversationRef?: string;
	readonly actorId: string;
	readonly profileId: string;
	readonly domain: string;
	readonly channel?: string;
	readonly conversationId?: string;
	readonly nowMs: number;
}) => RelayConversationInboundTurn | null | Promise<RelayConversationInboundTurn | null>;

type TelclaudeMcpTurnBoundSideEffectRecord = Exclude<
	TelclaudeMcpSideEffectRecord,
	{ kind: "scheduled-outbound" }
>;

export type CreateTelclaudeMcpLedgerExecuteDependenciesOptions = {
	readonly ledger: TelclaudeMcpSideEffectLedger;
	readonly providerProxy?: ProviderProxy;
	readonly providerApprovalTokenIssuer?: TelclaudeMcpProviderSidecarApprovalTokenIssuer;
	readonly sideEffectApprovalTokenResolver?: TelclaudeMcpSideEffectApprovalTokenResolver;
	readonly scheduledOutboundAuthorizer?: HouseholdReminderSystemOriginAuthorizer;
	readonly resolveAuthorizedOutboundConversation?: TelclaudeMcpOutboundConversationResolver;
	readonly resolveAuthorizedInboundTurn?: TelclaudeMcpInboundTurnAuthorityResolver;
	readonly resolveHouseholdReplyBinding?: WhatsAppHouseholdReplyBindingResolver;
	readonly outboundDeliveryDispatcher?: OutboundDeliveryDispatcher;
	readonly browserWriteCommitter?: BrowserWriteCommitter;
	readonly browserWriteSessionValidator?: BrowserWriteSessionValidator;
	readonly nowMs?: () => number;
};

type ProviderProxy = (request: ProviderProxyRequest) => Promise<ProviderProxyResponse>;

const PROVIDER_PATH = "/v1/fetch";

/**
 * Outbound channels whose delivery is performed by the relay's outbound
 * delivery dispatcher. An outbound on one of these channels requires a
 * configured dispatcher and is delivered through it (after the ledger burn,
 * before markExecuted). The dispatcher itself fails closed if no connector is
 * registered for the channel, so a channel listed here but not actually
 * configured/enabled cannot silently skip delivery — it fails the execute.
 */
const DISPATCHER_DELIVERED_CHANNELS: ReadonlySet<string> = new Set([
	"whatsapp",
	"email",
	// Claude outbound batch — each gets burn-before-dispatch (at-most-once) and
	// fails closed at the registry until its connector+transport is registered.
	"slack",
	"discord",
	"custom-webhook",
	"agentmail",
	"social",
	"dashboard",
	"api-server",
]);

export function createTelclaudeMcpLedgerExecuteDependencies(
	options: CreateTelclaudeMcpLedgerExecuteDependenciesOptions,
): TelclaudeMcpLedgerExecuteDependencies {
	const deps: Omit<TelclaudeMcpLedgerExecuteDependencies, "browseActExecute"> = {
		async providerExecuteWrite(request) {
			const prepared = await providerLedgerEffectRecord(
				options.ledger,
				request.actionRef,
				request,
				options.nowMs?.() ?? Date.now(),
				options.resolveAuthorizedInboundTurn,
			);
			if (!prepared.ok) return prepared;
			const resolved = await resolveSideEffectApprovalToken(
				options.sideEffectApprovalTokenResolver,
				request.actionRef,
				prepared.record,
			);
			if (!resolved.ok) return resolved;
			const authorized = await options.ledger.verify(request.actionRef, resolved.approvalToken);
			if (!authorized.ok) return authorized;
			const approvalId = authorized.approvalId ?? resolved.approvalId;
			// Single-flight CAS: claim the ref after verify so two distinct valid tokens
			// cannot both reach the provider sidecar. The loser fails terminally in-flight.
			const claim = options.ledger.claimExecuting(request.actionRef, approvalId);
			if (!claim.ok) return claim;
			const providerRecord = claim.record as TelclaudeMcpProviderSideEffectRecord;
			if (!options.providerProxy) {
				const executed = await options.ledger.markExecuted(request.actionRef, approvalId);
				if (executed.ok) {
					resolved.finalize?.();
					recordProviderExecutionMetric(providerRecord);
				}
				return executed;
			}
			resolved.finalize?.();
			const executed = await executeProviderSidecar(
				options.providerProxy,
				providerRecord,
				options.providerApprovalTokenIssuer,
			);
			if (!executed.ok) {
				const failure = terminalFailure(executed.code, executed.reason, providerRecord);
				if (!executed.sent) return releaseAndReport(options.ledger, request.actionRef, failure);
				options.ledger.markFailed(request.actionRef, `${executed.code}: ${executed.reason}`);
				return { ...failure, record: options.ledger.get(request.actionRef) ?? providerRecord };
			}
			const markedExecuted = await options.ledger.markExecuted(request.actionRef, approvalId);
			if (markedExecuted.ok) {
				recordProviderExecutionMetric(providerRecord);
			}
			return markedExecuted;
		},
		async outboundExecute(request) {
			const nowMs = options.nowMs?.() ?? Date.now();
			const checked = await outboundLedgerEffectRecord(
				options.ledger,
				request.outboundRef,
				request,
				nowMs,
				options.resolveAuthorizedOutboundConversation,
				options.resolveAuthorizedInboundTurn,
				options.resolveHouseholdReplyBinding,
			);
			if (!checked.ok) return checked;
			if (
				DISPATCHER_DELIVERED_CHANNELS.has(checked.record.channel) &&
				!options.outboundDeliveryDispatcher
			) {
				return terminalFailure(
					"outbound_delivery_dispatcher_missing",
					`outbound delivery dispatcher is not configured for channel ${checked.record.channel}`,
					checked.record,
				);
			}
			const resolved = await resolveSideEffectApprovalToken(
				options.sideEffectApprovalTokenResolver,
				request.outboundRef,
				checked.record,
			);
			if (!resolved.ok) return resolved;
			const authorized = await options.ledger.verify(request.outboundRef, resolved.approvalToken);
			if (!authorized.ok) return authorized;
			const approvalId = authorized.approvalId ?? resolved.approvalId;
			// Single-flight CAS: claim the ref after verify so two distinct valid tokens
			// cannot both reach the outbound delivery dispatcher.
			const claim = options.ledger.claimExecuting(request.outboundRef, approvalId);
			if (!claim.ok) return claim;
			if (
				options.outboundDeliveryDispatcher &&
				claim.record.kind === "outbound" &&
				DISPATCHER_DELIVERED_CHANNELS.has(claim.record.channel)
			) {
				const delivered = await executeOutboundDelivery(
					options.outboundDeliveryDispatcher,
					claim.record as TelclaudeMcpOutboundSideEffectRecord,
				);
				if (!delivered.ok) {
					// Delivery failure is retryable: release the claim to `prepared`.
					return releaseAndReport(options.ledger, request.outboundRef, delivered);
				}
			}
			const executed = await options.ledger.markExecuted(request.outboundRef, approvalId);
			if (executed.ok) resolved.finalize?.();
			return executed;
		},
		async scheduledOutboundExecute(request) {
			const nowMs = options.nowMs?.() ?? Date.now();
			const checked = scheduledOutboundLedgerEffectRecord(
				options.ledger,
				request.outboundRef,
				nowMs,
			);
			if (!checked.ok) return checked;
			if (!options.outboundDeliveryDispatcher) {
				return terminalFailure(
					"outbound_delivery_dispatcher_missing",
					"outbound delivery dispatcher is not configured for scheduled WhatsApp",
					checked.record,
				);
			}
			if (!options.scheduledOutboundAuthorizer) {
				return terminalFailure(
					"scheduled_outbound_authorizer_missing",
					"scheduled outbound system authorizer is not configured",
					checked.record,
				);
			}
			let authorizedPolicy: TelclaudeMcpSideEffectApprovalTokenResolution;
			try {
				authorizedPolicy = await options.scheduledOutboundAuthorizer(checked.record);
			} catch (error) {
				return terminalFailure(
					"scheduled_outbound_authorizer_unavailable",
					redactSecrets(error instanceof Error ? error.message : String(error)),
					checked.record,
				);
			}
			if (!authorizedPolicy.ok) return { ...authorizedPolicy, record: checked.record };
			const verified = await options.ledger.verify(
				request.outboundRef,
				authorizedPolicy.approvalToken,
			);
			if (!verified.ok) return verified;
			const approvalId = verified.approvalId ?? authorizedPolicy.approvalId;
			const claim = options.ledger.claimExecuting(request.outboundRef, approvalId);
			if (!claim.ok) return claim;
			const record = claim.record as TelclaudeMcpScheduledOutboundSideEffectRecord;
			let immediatePolicy: Awaited<
				ReturnType<HouseholdReminderSystemOriginAuthorizer["revalidate"]>
			>;
			try {
				immediatePolicy = await options.scheduledOutboundAuthorizer.revalidate(record);
			} catch (error) {
				options.ledger.markFailed(request.outboundRef, "scheduled_outbound_policy_unavailable");
				return terminalFailure(
					"scheduled_outbound_policy_unavailable",
					redactSecrets(error instanceof Error ? error.message : String(error)),
					options.ledger.get(request.outboundRef) ?? record,
				);
			}
			if (!immediatePolicy.ok) {
				options.ledger.markFailed(request.outboundRef, immediatePolicy.code);
				return terminalFailure(
					immediatePolicy.code,
					immediatePolicy.reason,
					options.ledger.get(request.outboundRef) ?? record,
				);
			}
			let fireClaimed = false;
			try {
				fireClaimed = await request.beforeDispatch();
			} catch {
				// A failed durable CAS is classification-only here: it cannot authorize
				// or alter the prepared outbound, and the dispatcher is never reached.
			}
			if (!fireClaimed) {
				options.ledger.markFailed(request.outboundRef, "scheduled_outbound_fire_cas_failed");
				return terminalFailure(
					"scheduled_outbound_fire_cas_failed",
					"scheduled outbound fire is no longer dispatchable",
					options.ledger.get(request.outboundRef) ?? record,
				);
			}
			const delivered = await executeOutboundDelivery(options.outboundDeliveryDispatcher, record);
			if (!delivered.ok) {
				return releaseAndReport(options.ledger, request.outboundRef, delivered);
			}
			const executed = options.ledger.markExecuted(request.outboundRef, approvalId);
			return executed.ok ? { ...executed, receipt: delivered.receipt } : executed;
		},
		async browserWriteExecute(request) {
			const nowMs = options.nowMs?.() ?? Date.now();
			const checked = browserWriteLedgerEffectRecord(
				options.ledger,
				request.actionRef,
				request,
				nowMs,
			);
			if (!checked.ok) return checked;
			if (!options.browserWriteCommitter) {
				return terminalFailure(
					"browser_write_committer_missing",
					"browser-write committer is not configured",
					checked.record,
				);
			}
			if (!options.browserWriteSessionValidator) {
				return terminalFailure(
					"browser_write_session_validator_missing",
					"browser-write session validator is not configured",
					checked.record,
				);
			}
			const activeSessionRef = browserWriteActiveSessionRef(request);
			if (checked.record.sessionRef !== activeSessionRef) {
				return terminalFailure(
					"browser_write_session_mismatch",
					"browser-write active session no longer matches the prepared write",
					checked.record,
				);
			}
			const sessionValidation = await options.browserWriteSessionValidator({
				record: checked.record,
				request,
				activeSessionRef,
				nowMs,
			});
			if (!sessionValidation.ok) {
				return terminalFailure(sessionValidation.code, sessionValidation.reason, checked.record);
			}
			const resolved = await resolveSideEffectApprovalToken(
				options.sideEffectApprovalTokenResolver,
				request.actionRef,
				checked.record,
			);
			if (!resolved.ok) return resolved;
			// Verify the approval token FIRST (so an invalid token cannot DoS a prepared
			// ref by stealing its single-flight claim), THEN atomically claim the ref.
			const authorized = await options.ledger.verify(request.actionRef, resolved.approvalToken);
			if (!authorized.ok) return authorized;
			const approvalId = authorized.approvalId ?? resolved.approvalId;

			// Single-flight CAS: only the winner of `prepared -> executing` may proceed to
			// the irreversible committer. A concurrent execute bearing a second distinct
			// valid token (e.g. a second human approval) loses HERE — before recapture or
			// commit — with a terminal in-flight/invalid-state error. A serial second
			// execute is already rejected at `verify` (executed/failed are terminal).
			const claim = options.ledger.claimExecuting(request.actionRef, approvalId);
			if (!claim.ok) return claim;
			const record = claim.record as TelclaudeMcpBrowserWriteSideEffectRecord;

			// Recapture the live page immediately-before, with the STORED nonce, then
			// re-derive the binding over the CURRENT action + fresh evidence. Any drift
			// (page mutated, action redirected, values changed, wrong nonce) fails closed
			// here. Because the ref is already claimed and a browser commit is irreversible,
			// a post-claim failure closes the record TERMINALLY (`failed`) — it is NOT
			// reverted to `prepared` and the consumed approval is NOT reopened. The operator
			// must re-prepare.
			let currentEvidence: BrowserActEvidence;
			try {
				currentEvidence = await options.browserWriteCommitter.recaptureEvidence(record);
			} catch (error) {
				const reason = redactSecrets(error instanceof Error ? error.message : String(error));
				options.ledger.markFailed(request.actionRef, `browser_write_recapture_failed: ${reason}`);
				return terminalFailure(
					"browser_write_recapture_failed",
					reason,
					options.ledger.get(request.actionRef) ?? record,
				);
			}
			// Reconstruct the prepared record + context ONCE: the same values feed the
			// step-3 verify here AND the `reVerify` closure passed into commit, so the
			// committer's immediately-before re-verify is byte-identical to this gate.
			const prepared = reconstructPreparedBrowserWrite(record);
			const context = browserWriteContext(record);
			const action = { verb: record.actionVerb, target: record.actionTarget ?? undefined };
			const verification = verifyBrowserWriteExecution({
				prepared,
				context,
				action,
				currentEvidence,
				now: nowMs,
			});
			if (!verification.ok) {
				options.ledger.markFailed(request.actionRef, `browser_write_${verification.reason}`);
				return terminalFailure(
					`browser_write_${verification.reason}`,
					"browser write failed confirmation re-verification",
					options.ledger.get(request.actionRef) ?? record,
				);
			}

			let committed: { readonly receipt: Record<string, unknown> };
			try {
				committed = await options.browserWriteCommitter.commit(record, (ev) =>
					verifyBrowserWriteExecution({
						prepared,
						context,
						action,
						currentEvidence: ev,
						now: nowMs,
					}),
				);
			} catch (error) {
				// Ambiguous commit failure: fail closed, terminal, NO second commit attempt
				// on this ref. The side effect may or may not have landed.
				const reason = redactSecrets(error instanceof Error ? error.message : String(error));
				options.ledger.markFailed(request.actionRef, `browser_write_commit_failed: ${reason}`);
				return terminalFailure(
					"browser_write_commit_failed",
					reason,
					options.ledger.get(request.actionRef) ?? record,
				);
			}
			const executed = await options.ledger.markExecuted(request.actionRef, approvalId);
			if (!executed.ok) return executed;
			resolved.finalize?.();
			return { ok: true, receipt: committed.receipt };
		},
	};
	return {
		...deps,
		// Bridge-facing alias: tc_browse_act_execute resolves to the SAME ledger-driven
		// browser-write executor (verify → single-flight claim → recapture → re-verify →
		// commit). The runtime supplies only the actionRef; the stamp's extra authority
		// fields are accepted structurally and ignored by browserWriteExecute.
		browseActExecute: (request) => deps.browserWriteExecute(request),
	};
}

function recordProviderExecutionMetric(record: TelclaudeMcpProviderSideEffectRecord): void {
	if (record.domain !== "household" || record.action !== "prescription_renewal") return;
	const bindingKey = householdMetricBindingKeyFromSubject(record.subjectUserId ?? "");
	if (bindingKey) recordHouseholdMetric("prescription_renewal_executed", bindingKey);
}

function browserWriteLedgerEffectRecord(
	ledger: TelclaudeMcpSideEffectLedger,
	ref: string,
	request: TelclaudeMcpBrowserWriteExecuteRequest,
	nowMs: number,
):
	| { readonly ok: true; readonly record: TelclaudeMcpBrowserWriteSideEffectRecord }
	| TelclaudeMcpSideEffectTerminalFailure {
	const record = ledger.get(ref);
	if (!record) {
		return terminalFailure("effect_not_found", "side effect was not prepared");
	}
	if (record.kind !== "browser-write") {
		return terminalFailure(
			"effect_kind_mismatch",
			"side effect kind mismatch: expected browser-write",
		);
	}
	if (
		record.actorId !== request.actorId ||
		record.profileId !== request.profileId ||
		record.domain !== request.domain
	) {
		return terminalFailure("effect_authority_mismatch", "side effect authority mismatch", record);
	}
	const terminal = terminalFailureBeforeApproval(record, nowMs);
	if (terminal) return terminal;
	return { ok: true, record };
}

function reconstructPreparedBrowserWrite(
	record: TelclaudeMcpBrowserWriteSideEffectRecord,
): PreparedBrowserWrite {
	return {
		writeRef: record.ref,
		actor: record.actorId,
		approver: record.approverActorId,
		profile: record.profileId,
		authorityDomain: record.authorityDomain,
		host: record.host,
		originScope: record.originScope,
		browserCredentialRef: record.browserCredentialRef,
		browserCredentialCreatedAt: record.browserCredentialCreatedAt,
		evidenceRevision: record.evidenceRevision,
		evidenceNonce: record.evidenceNonce,
		bindingHash: record.bindingHash,
		evidenceScreenshotHash: record.evidenceScreenshotHash,
		evidenceScreenshotRef: record.evidenceScreenshotRef,
		display: record.display,
		commitSignal: record.commitSignal,
		createdAtMs: record.createdAtMs,
		expiresAtMs: record.expiresAtMs,
	};
}

function browserWriteContext(
	record: TelclaudeMcpBrowserWriteSideEffectRecord,
): BrowserWriteContext {
	return {
		sessionRef: record.sessionRef,
		actor: record.actorId,
		profile: record.profileId,
		authorityDomain: record.authorityDomain,
		host: record.host,
		originScope: record.originScope,
		browserCredentialRef: record.browserCredentialRef,
		browserCredentialCreatedAt: record.browserCredentialCreatedAt,
	};
}

function browserWriteActiveSessionRef(request: TelclaudeMcpBrowserWriteExecuteRequest): string {
	const sessionRef = (request.turnConversationRef ?? request.endpointId).trim();
	if (!sessionRef) {
		throw new Error("browser-write execute requires endpointId or turnConversationRef");
	}
	return sessionRef;
}

async function providerLedgerEffectRecord(
	ledger: TelclaudeMcpSideEffectLedger,
	ref: string,
	request: TelclaudeMcpProviderWriteExecuteRequest,
	nowMs: number,
	resolveAuthorizedInboundTurn: TelclaudeMcpInboundTurnAuthorityResolver | undefined,
): Promise<
	| { readonly ok: true; readonly record: TelclaudeMcpProviderSideEffectRecord }
	| TelclaudeMcpSideEffectTerminalFailure
> {
	const record = ledger.get(ref);
	if (!record) {
		return terminalFailure("effect_not_found", "side effect was not prepared");
	}
	if (record.kind !== "provider") {
		return terminalFailure("effect_kind_mismatch", "side effect kind mismatch: expected provider");
	}
	if (!sameAuthority(record, request)) {
		return terminalFailure("effect_authority_mismatch", "side effect authority mismatch");
	}
	const turnFailure = await liveTurnAuthorityFailure(
		record,
		request,
		nowMs,
		resolveAuthorizedInboundTurn,
	);
	if (turnFailure) return turnFailure;
	if (!sameProviderScope(record, request)) {
		return terminalFailure("effect_authority_mismatch", "side effect authority mismatch");
	}
	const terminal = terminalFailureBeforeApproval(record, nowMs);
	if (terminal) return terminal;
	return { ok: true, record };
}

async function outboundLedgerEffectRecord(
	ledger: TelclaudeMcpSideEffectLedger,
	ref: string,
	request: TelclaudeMcpOutboundExecuteRequest,
	nowMs: number,
	resolveAuthorizedOutboundConversation: TelclaudeMcpOutboundConversationResolver | undefined,
	resolveAuthorizedInboundTurn: TelclaudeMcpInboundTurnAuthorityResolver | undefined,
	resolveHouseholdReplyBinding: WhatsAppHouseholdReplyBindingResolver | undefined,
): Promise<
	| { readonly ok: true; readonly record: TelclaudeMcpOutboundSideEffectRecord }
	| TelclaudeMcpSideEffectTerminalFailure
> {
	const record = ledger.get(ref);
	if (!record) {
		return terminalFailure("effect_not_found", "side effect was not prepared");
	}
	if (record.kind !== "outbound") {
		return terminalFailure("effect_kind_mismatch", "side effect kind mismatch: expected outbound");
	}
	if (!sameAuthority(record, request)) {
		return terminalFailure("effect_authority_mismatch", "side effect authority mismatch");
	}
	const turnFailure = await liveTurnAuthorityFailure(
		record,
		request,
		nowMs,
		resolveAuthorizedInboundTurn,
	);
	if (turnFailure) return turnFailure;
	if (!sameOutboundScope(record, request)) {
		return terminalFailure("effect_authority_mismatch", "side effect authority mismatch");
	}
	const terminal = terminalFailureBeforeApproval(record, nowMs);
	if (terminal) return terminal;
	const edgeFailure = edgePreparedHashFailure(record);
	if (edgeFailure) return edgeFailure;
	const conversationFailure = await liveOutboundConversationFailure(
		record,
		resolveAuthorizedOutboundConversation,
		nowMs,
	);
	if (conversationFailure) return conversationFailure;
	const householdBindingFailure = await liveHouseholdReplyBindingFailure(
		record,
		resolveHouseholdReplyBinding,
		resolveAuthorizedOutboundConversation,
		nowMs,
	);
	if (householdBindingFailure) return householdBindingFailure;
	return { ok: true, record };
}

function scheduledOutboundLedgerEffectRecord(
	ledger: TelclaudeMcpSideEffectLedger,
	ref: string,
	nowMs: number,
):
	| { readonly ok: true; readonly record: TelclaudeMcpScheduledOutboundSideEffectRecord }
	| TelclaudeMcpSideEffectTerminalFailure {
	const record = ledger.get(ref);
	if (!record) {
		return terminalFailure("effect_not_found", "side effect was not prepared");
	}
	if (record.kind !== "scheduled-outbound") {
		return terminalFailure(
			"effect_kind_mismatch",
			"side effect kind mismatch: expected scheduled-outbound",
			record,
		);
	}
	const terminal = terminalFailureBeforeApproval(record, nowMs);
	if (terminal) return terminal;
	const edgeFailure = edgePreparedHashFailure(record);
	if (edgeFailure) return edgeFailure;
	return { ok: true, record };
}

async function liveTurnAuthorityFailure(
	record: TelclaudeMcpSideEffectRecord,
	request: TelclaudeMcpExecuteAuthority,
	nowMs: number,
	resolveAuthorizedInboundTurn: TelclaudeMcpInboundTurnAuthorityResolver | undefined,
): Promise<TelclaudeMcpSideEffectTerminalFailure | null> {
	if (record.kind === "scheduled-outbound") return null;
	if (!record.turnConversationRef) return null;
	if (request.turnConversationRef !== record.turnConversationRef) {
		return terminalFailure(
			"effect_turn_authority_mismatch",
			"side effect turn authority mismatch",
			record,
		);
	}
	if (!resolveAuthorizedInboundTurn) {
		return terminalFailure(
			"effect_turn_authority_unavailable",
			"side effect turn authority resolver is not configured",
			record,
		);
	}
	let turn: RelayConversationInboundTurn | null;
	try {
		turn = await resolveAuthorizedInboundTurn(turnAuthorityRequest(record, nowMs));
	} catch (error) {
		return terminalFailure(
			"effect_turn_authority_unavailable",
			redactSecrets(error instanceof Error ? error.message : String(error)),
			record,
		);
	}
	if (!turn) {
		return terminalFailure(
			"effect_turn_authority_unavailable",
			"side effect turn authority is unavailable",
			record,
		);
	}
	if (!sameTurnAuthority(record, turn)) {
		return terminalFailure(
			"effect_turn_authority_mismatch",
			"side effect turn authority mismatch",
			record,
		);
	}
	return null;
}

function turnAuthorityRequest(
	record: TelclaudeMcpTurnBoundSideEffectRecord,
	nowMs: number,
): Parameters<TelclaudeMcpInboundTurnAuthorityResolver>[0] {
	return {
		turnConversationRef: record.turnConversationRef ?? "",
		...(record.kind === "outbound"
			? {
					expectedConversationRef: record.conversationRef,
					channel: record.channel,
					...(record.resolvedDestination.conversationId
						? { conversationId: record.resolvedDestination.conversationId }
						: {}),
				}
			: {}),
		actorId: record.actorId,
		profileId: record.profileId,
		domain: record.domain,
		nowMs,
	};
}

function sameTurnAuthority(
	record: TelclaudeMcpTurnBoundSideEffectRecord,
	turn: RelayConversationInboundTurn,
): boolean {
	if (
		turn.ref !== record.turnConversationRef ||
		turn.profileId !== record.profileId ||
		turn.mcpDomain !== record.domain ||
		turn.senderActorId !== record.actorId
	) {
		return false;
	}
	if (record.kind !== "outbound") return true;
	if (
		turn.conversationToken !== record.conversationRef ||
		turn.channel !== record.channel ||
		(record.resolvedDestination.conversationId &&
			turn.conversationId !== record.resolvedDestination.conversationId)
	) {
		return false;
	}
	if (
		record.domain === "household" &&
		(record.resolvedDestination.kind !== "address" ||
			turn.senderPrincipalId !== record.resolvedDestination.addressRef)
	) {
		return false;
	}
	return true;
}

async function resolveSideEffectApprovalToken(
	resolver: TelclaudeMcpSideEffectApprovalTokenResolver | undefined,
	actionRef: string,
	record: TelclaudeMcpSideEffectRecord,
): Promise<
	TelclaudeMcpSideEffectApprovalTokenResolution & {
		readonly record?: TelclaudeMcpSideEffectRecord;
	}
> {
	if (!resolver) {
		return {
			ok: false,
			code: "side_effect_approval_token_resolver_missing",
			reason: "side-effect approval token resolver is not configured",
			retryable: false,
			record,
		};
	}
	let resolved: TelclaudeMcpSideEffectApprovalTokenResolution;
	try {
		resolved = await resolver({ actionRef, record });
	} catch (error) {
		return {
			ok: false,
			code: "side_effect_approval_token_unavailable",
			reason: redactSecrets(error instanceof Error ? error.message : String(error)),
			retryable: true,
			record,
		};
	}
	if (!resolved.ok) {
		return { ...resolved, record };
	}
	const approvalToken = resolved.approvalToken.trim();
	if (!approvalToken) {
		return {
			ok: false,
			code: "side_effect_approval_token_unavailable",
			reason: "side-effect approval token resolver returned an empty token",
			retryable: true,
			record,
		};
	}
	return {
		ok: true,
		approvalToken,
		...(resolved.approvalId ? { approvalId: resolved.approvalId } : {}),
		...(resolved.finalize ? { finalize: resolved.finalize } : {}),
	};
}

function terminalFailureBeforeApproval(
	record: TelclaudeMcpSideEffectRecord,
	nowMs: number,
): TelclaudeMcpSideEffectTerminalFailure | null {
	if (record.status === "executed") {
		return terminalFailure("effect_already_executed", "side effect has already executed", record);
	}
	if (record.status === "revoked") {
		return terminalFailure("effect_revoked", "side effect was revoked", record);
	}
	if (record.status === "failed") {
		return terminalFailure(
			"effect_failed",
			`side effect failed: ${record.failReason ?? "no reason recorded"}`,
			record,
		);
	}
	if (record.status === "executing") {
		return terminalFailure(
			"effect_execution_in_flight",
			"side effect execution is already in flight for this ref",
			record,
		);
	}
	if (record.expiresAtMs < nowMs) {
		return terminalFailure("effect_expired", "side effect approval window expired", record);
	}
	if (record.kind === "scheduled-outbound") return null;
	if (record.actorId === record.approverActorId) {
		if (record.kind === "provider") {
			return terminalFailure(
				"provider_distinct_human_approver_required",
				"provider side effects require approval by a distinct human approver",
				record,
			);
		}
		return terminalFailure(
			"side_effect_distinct_human_approver_required",
			"side effects require approval by a distinct human approver",
			record,
		);
	}
	return null;
}

function edgePreparedHashFailure(
	record: TelclaudeMcpOutboundSideEffectRecord | TelclaudeMcpScheduledOutboundSideEffectRecord,
): TelclaudeMcpSideEffectTerminalFailure | null {
	if (record.renderedBody !== record.requestedBody) {
		return terminalFailure(
			"outbound_body_provenance_mismatch",
			"outbound rendered body does not match the approved requested body",
			record,
		);
	}
	const preparedHash = edgePreparedPayloadHash({
		channel: record.channel as Parameters<typeof edgePreparedPayloadHash>[0]["channel"],
		resolvedDestination: record.resolvedDestination,
		body: record.requestedBody,
		mediaRefs: record.preparedMediaRefs,
	});
	if (preparedHash !== record.edgePreparedHash) {
		return terminalFailure(
			"edge_prepared_hash_mismatch",
			"edge prepared hash does not match persisted outbound evidence",
			record,
		);
	}
	return null;
}

async function liveOutboundConversationFailure(
	record: TelclaudeMcpOutboundSideEffectRecord,
	resolveAuthorizedOutboundConversation: TelclaudeMcpOutboundConversationResolver | undefined,
	nowMs: number,
): Promise<TelclaudeMcpSideEffectTerminalFailure | null> {
	if (!resolveAuthorizedOutboundConversation) {
		return terminalFailure(
			"outbound_conversation_resolver_missing",
			"outbound conversation authorization resolver is not configured",
			record,
		);
	}
	let conversation: RelayConversation | null;
	try {
		conversation = await resolveAuthorizedOutboundConversation(record.conversationRef, nowMs);
	} catch (error) {
		return terminalFailure(
			"outbound_conversation_not_authorized",
			redactSecrets(error instanceof Error ? error.message : String(error)),
			record,
		);
	}
	if (!conversation) {
		return terminalFailure(
			"outbound_conversation_not_authorized",
			"outbound conversation is not authorized for execution",
			record,
		);
	}
	if (
		conversation.token !== record.conversationRef ||
		conversation.profileId !== record.profileId ||
		conversation.channel !== record.channel ||
		conversation.mcpDomain !== record.domain ||
		conversation.conversationId !== record.resolvedDestination.conversationId
	) {
		return terminalFailure(
			"outbound_conversation_mismatch",
			"outbound conversation does not match persisted recipient binding",
			record,
		);
	}
	const targetableMembers = targetableRelayConversationMembers(conversation);
	const actorSeat = targetableMembers.find((member) => member.actorId === record.actorId);
	if (!actorSeat?.scopes.includes("message:reply")) {
		return terminalFailure(
			"outbound_recipient_not_targetable",
			"outbound conversation has no reply-capable seat for the actor",
			record,
		);
	}
	if (
		record.domain === "household" &&
		(record.resolvedDestination.kind !== "address" ||
			actorSeat.principalId !== record.resolvedDestination.addressRef)
	) {
		return terminalFailure(
			"outbound_recipient_not_targetable",
			"outbound household recipient no longer matches the live actor seat",
			record,
		);
	}
	return null;
}

async function liveHouseholdReplyBindingFailure(
	record: TelclaudeMcpOutboundSideEffectRecord,
	resolver: WhatsAppHouseholdReplyBindingResolver | undefined,
	resolveAuthorizedOutboundConversation: TelclaudeMcpOutboundConversationResolver | undefined,
	nowMs: number,
): Promise<TelclaudeMcpSideEffectTerminalFailure | null> {
	if (record.domain !== "household") return null;
	if (!record.subjectUserId || !record.householdReplyBinding) {
		return terminalFailure(
			"household_reply_binding_mismatch",
			"household reply evidence is missing",
			record,
		);
	}
	if (!resolver) {
		return terminalFailure(
			"household_reply_binding_unavailable",
			"household reply binding resolver is not configured",
			record,
		);
	}
	let resolved: Awaited<ReturnType<WhatsAppHouseholdReplyBindingResolver>>;
	try {
		resolved = await resolver({
			actorId: record.actorId,
			subjectUserId: record.subjectUserId,
			profileId: record.profileId,
		});
	} catch (error) {
		return terminalFailure(
			"household_reply_binding_unavailable",
			redactSecrets(error instanceof Error ? error.message : String(error)),
			record,
		);
	}
	if (!resolved) {
		return terminalFailure(
			"household_reply_binding_unavailable",
			"household reply binding is unavailable or revoked",
			record,
		);
	}
	const evidence = record.householdReplyBinding;
	if (
		resolved.revoked ||
		!resolved.pairingAttested ||
		resolved.identityAssurance !== "strong_link" ||
		resolved.bindingId !== evidence.bindingId ||
		resolved.actorId !== record.actorId ||
		resolved.subjectUserId !== record.subjectUserId ||
		resolved.subjectUserId !== evidence.subjectUserId ||
		resolved.profileId !== record.profileId ||
		resolved.principalId !== resolved.replyPrincipalId ||
		record.resolvedDestination.kind !== "address" ||
		record.resolvedDestination.addressRef !== resolved.replyPrincipalId
	) {
		return terminalFailure(
			"household_reply_binding_mismatch",
			"household reply binding changed after prepare",
			record,
		);
	}
	if (!resolveAuthorizedOutboundConversation) {
		return terminalFailure(
			"household_reply_binding_unavailable",
			"household reply conversation resolver is not configured",
			record,
		);
	}
	let conversation: RelayConversation | null;
	try {
		conversation = await resolveAuthorizedOutboundConversation(record.conversationRef, nowMs);
	} catch (error) {
		return terminalFailure(
			"household_reply_binding_unavailable",
			redactSecrets(error instanceof Error ? error.message : String(error)),
			record,
		);
	}
	const actorSeat = conversation
		? targetableRelayConversationMembers(conversation).find(
				(member) => member.actorId === record.actorId,
			)
		: undefined;
	if (
		conversation?.humanPairingProvenance !== true ||
		!actorSeat ||
		actorSeat.revoked ||
		actorSeat.identityAssurance !== "strong_link" ||
		!actorSeat.scopes.includes("message:reply") ||
		actorSeat.principalId !== resolved.principalId ||
		actorSeat.principalHash !== evidence.senderPrincipalHash ||
		actorSeat.principalHash !== evidence.recipientPrincipalHash
	) {
		return terminalFailure(
			"household_reply_binding_mismatch",
			"household reply binding no longer matches the live conversation",
			record,
		);
	}
	return null;
}

async function executeOutboundDelivery(
	dispatcher: OutboundDeliveryDispatcher,
	record: TelclaudeMcpDeliverySideEffectRecord,
): Promise<
	| {
			readonly ok: true;
			readonly record: TelclaudeMcpSideEffectRecord;
			readonly receipt: DeliveryReceipt;
	  }
	| Extract<TelclaudeMcpSideEffectAuthorizeResult, { ok: false }>
> {
	const prepared = preparedOutboundForDelivery(record);
	let receipt: ReturnType<typeof DeliveryReceiptSchema.parse>;
	try {
		receipt = DeliveryReceiptSchema.parse(await dispatcher(prepared));
	} catch (error) {
		return terminalFailureForRecord(
			"outbound_delivery_failed",
			redactSecrets(error instanceof Error ? error.message : String(error)),
			record,
		);
	}
	if (receipt.outboundRef !== record.edgePreparedRef) {
		return terminalFailureForRecord(
			"outbound_delivery_receipt_mismatch",
			"outbound delivery receipt does not match the prepared edge ref",
			record,
		);
	}
	if (!deliveryReceiptSucceeded(receipt.deliveryStatus)) {
		return terminalFailureForRecord(
			"outbound_delivery_failed",
			"outbound delivery dispatcher returned failed",
			record,
		);
	}
	return { ok: true, record, receipt };
}

function preparedOutboundForDelivery(
	record: TelclaudeMcpDeliverySideEffectRecord,
): PreparedOutbound {
	return PreparedOutboundSchema.parse({
		schemaVersion: EdgeAdapterSchemaVersions.preparedOutbound,
		outboundRef: record.edgePreparedRef,
		channel: record.channel,
		resolvedDestination: record.resolvedDestination,
		finalRenderedBody: record.renderedBody,
		mediaRefs: record.preparedMediaRefs.map((mediaRef) =>
			attachmentRefForDelivery(record, mediaRef),
		),
		authorizingActor: {
			schemaVersion: EdgeAdapterSchemaVersions.actorRef,
			actorId: record.actorId,
			channelIdentity: {
				channel: record.channel,
				principalId: record.actorId,
			},
			identityAssurance: "strong_link",
			scopes: [],
			revocation: { revoked: false },
		},
		edgePreparedHash: record.edgePreparedHash,
		policyResult: {
			decision: "allowed",
			reason:
				record.kind === "scheduled-outbound"
					? "Household reminder system policy authorized outbound delivery"
					: "MCP side-effect ledger authorized outbound delivery",
		},
		approvalRequirement: { required: false },
		idempotencyKey: record.idempotencyKey ?? record.ref,
		sideEffectLedgerRef: record.ref,
		createdAt: new Date(record.createdAtMs).toISOString(),
		retryPolicy: {
			maxAttempts: 3,
			backoff: "exponential",
			deadLetterAfterAttempts: 3,
		},
	});
}

function attachmentRefForDelivery(
	record: TelclaudeMcpDeliverySideEffectRecord,
	mediaRef: TelclaudeMcpDeliverySideEffectRecord["preparedMediaRefs"][number],
): AttachmentRef {
	return {
		schemaVersion: EdgeAdapterSchemaVersions.attachmentRef,
		quarantineId: mediaRef.quarantineId,
		mediaType: mediaRef.mediaType ?? "application/octet-stream",
		...(mediaRef.redactedFilename ? { redactedFilename: mediaRef.redactedFilename } : {}),
		scanState: "clean",
		sizeBytes: mediaRef.sizeBytes ?? 0,
		contentHash: mediaRef.contentHash,
		trustLabel: "trusted",
		expiresAt: new Date(record.expiresAtMs).toISOString(),
		lifecycle: {
			state: "authorized",
			authorizedFor: [record.conversationRef],
		},
	};
}

type TelclaudeMcpDeliverySideEffectRecord =
	TelclaudeMcpOutboundSideEffectRecord | TelclaudeMcpScheduledOutboundSideEffectRecord;

function deliveryReceiptSucceeded(status: string): boolean {
	return status === "sent" || status === "delivered" || status === "read";
}

/** Error codes with which a provider says that it stopped before it did the action. */
const PROVIDER_REFUSAL_CODES: ReadonlySet<string> = new Set([
	"approval_required",
	"auth_required",
	"credentials_missing",
	"session_expired",
]);

type ProviderSidecarResult =
	| { readonly ok: true }
	| {
			readonly ok: false;
			readonly sent: boolean;
			readonly code: string;
			readonly reason: string;
	  };

async function executeProviderSidecar(
	providerProxy: ProviderProxy,
	record: TelclaudeMcpProviderSideEffectRecord,
	approvalTokenIssuer: TelclaudeMcpProviderSidecarApprovalTokenIssuer | undefined,
): Promise<ProviderSidecarResult> {
	const body = providerFetchBody(record);
	const providerActorId = record.providerActorId ?? record.actorId;
	if (!approvalTokenIssuer) {
		return {
			ok: false,
			sent: false,
			code: "provider_approval_token_issuer_missing",
			reason: "provider sidecar approval token issuer is not configured",
		};
	}
	let sidecarApprovalToken: string;
	try {
		sidecarApprovalToken = await approvalTokenIssuer({
			record,
			providerId: record.providerId,
			service: body.service,
			action: body.action,
			params: body.params,
			subjectUserId: body.subjectUserId,
			actorUserId: providerActorId,
			approvalNonce: record.approvalRequestId,
		});
	} catch (error) {
		return {
			ok: false,
			sent: false,
			code: "provider_approval_token_mint_failed",
			reason: redactSecrets(error instanceof Error ? error.message : String(error)),
		};
	}
	let response: ProviderProxyResponse;
	try {
		response = await providerProxy({
			providerId: record.providerId,
			path: PROVIDER_PATH,
			method: "POST",
			body: JSON.stringify(body),
			userId: providerActorId,
			approvalToken: sidecarApprovalToken,
			approvalMode: "preapproved-ledger",
		});
	} catch (error) {
		return providerResultUnknown(error instanceof Error ? error.message : String(error));
	}
	if (response.status === "ok") return { ok: true };
	if (response.errorCode && PROVIDER_REFUSAL_CODES.has(response.errorCode)) {
		return {
			ok: false,
			sent: true,
			code: `provider_${response.errorCode}`,
			reason: redactSecrets(response.error || "provider refused the action"),
		};
	}
	return providerResultUnknown(
		[response.errorCode, response.error].filter(Boolean).join(": ") || "provider execute failed",
	);
}

function providerResultUnknown(detail: string): ProviderSidecarResult {
	return {
		ok: false,
		sent: true,
		code: "provider_result_unknown",
		reason: `the provider may have done this action; check it before you prepare it again (${redactSecrets(detail)})`,
	};
}

function providerFetchBody(record: TelclaudeMcpProviderSideEffectRecord): {
	service: string;
	action: string;
	params: Record<string, unknown>;
	subjectUserId?: string;
	authPolicy: "session_only";
} {
	return {
		service: record.service,
		action: record.action,
		params: record.params,
		...(record.subjectUserId ? { subjectUserId: record.subjectUserId } : {}),
		authPolicy: "session_only",
	};
}

function sameAuthority(
	record: TelclaudeMcpSideEffectRecord,
	request: TelclaudeMcpExecuteAuthority,
): boolean {
	return (
		record.actorId === request.actorId &&
		record.profileId === request.profileId &&
		record.domain === request.domain
	);
}

function sameProviderScope(
	record: TelclaudeMcpSideEffectRecord,
	request: TelclaudeMcpProviderWriteExecuteRequest | TelclaudeMcpOutboundExecuteRequest,
): boolean {
	if (record.kind !== "provider") return true;
	return (
		"providerScopes" in request &&
		request.providerScopes.some((providerId) => providerId === record.providerId)
	);
}

function sameOutboundScope(
	record: TelclaudeMcpOutboundSideEffectRecord,
	request: TelclaudeMcpOutboundExecuteRequest,
): boolean {
	return request.outboundChannels.some((channel) => channel === record.channel);
}

function terminalFailure(
	code: string,
	reason: string,
	record?: TelclaudeMcpSideEffectRecord,
): TelclaudeMcpSideEffectTerminalFailure {
	return {
		ok: false,
		code,
		reason,
		retryable: false,
		...(record ? { record } : {}),
	};
}

function terminalFailureForRecord(
	code: string,
	reason: string,
	record: TelclaudeMcpSideEffectRecord,
): TelclaudeMcpSideEffectTerminalFailure {
	return {
		ok: false,
		code,
		reason,
		retryable: false,
		record,
	};
}

/**
 * For an outbound delivery failure, or a provider write that was not sent: revert
 * `executing -> prepared` and report the released record on the failure. A provider
 * write that was sent, and a browser write, end as `failed` instead.
 */
function releaseAndReport<T extends Extract<TelclaudeMcpSideEffectAuthorizeResult, { ok: false }>>(
	ledger: TelclaudeMcpSideEffectLedger,
	ref: string,
	failure: T,
): T {
	ledger.releaseExecuting(ref);
	const released = ledger.get(ref);
	return released ? { ...failure, record: released } : failure;
}
