# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- OpenAI and Brave Search setup failures no longer print provider error details. Keychain logs omit secret identifiers and provider errors.
- Telegram: when a plan preview is blocked by the secret filter or cannot be sent, its approval is withdrawn. Before, the reminder asked the user to approve a plan that they never saw, and the audit log said `success`.
- Security: do not quote malformed vault JSON in client errors, request logs or decrypted-entry errors.
- Daily usage caps hold for the whole UTC day: the 60-second cleanup no longer deletes the day counters.
- Gmail drafts have the blank line between headers and body, so a body line can no longer be read as a header.
- `telclaude maintenance cron run` exits 1 when the job fails, in text and `--json` mode.
- Send the approval code to the approver's Telegram chat for every Hermes provider write, browser write and outbound send that is not auto-granted. Before, only household provider writes sent a code. If the card cannot be sent, or redaction would hide the code on it, the prepared action is revoked and must be prepared again. A provider service or action name must be a plain identifier (letters, digits, `_`, `.`, `-`; at most 64 characters).
- `/approve` accepts provider writes prepared by a linked operator (`providerActorId` was missing from the approval token schema).
- Telegram: a streamed turn always ends with the final text or a clear notice. The final text is shown when no delta arrived, an empty answer stops the typing indicator, a rejected final edit is sent as a new message, and the audit log and memory record an answer as delivered only when it was.
- Telegram: long answers are cut at a line or word end when streaming too, and a code block that spans two messages is closed and reopened, so the code stays formatted in both.
- Security: redact the whole secret, not only its first part. Private keys (PEM, `ENCRYPTED` PEM, PGP and GCP service-account JSON) are removed with their body; when the END line is missing, everything after the BEGIN line is removed. A key that is split over stream chunks no longer leaves its tail in the answer. Live text is held back while a secret can still be open, and the answer appears when the turn ends.
- Security: a live Telegram update is skipped while its text contains a detected secret.
- Short CLI commands answer about 0.5 s sooner: the exit timer no longer holds a finished command.
- The CLI loads only the command that you name. `sessions` starts with about a fifth of the work, and the vault and TOTP daemons use about a quarter of the peak memory (measured on macOS).
- `--help`, `--version` and `telclaude doctor` work when the config is broken, and `doctor` names the file, the position or the wrong value. Every other command still refuses the config, now with the same plain message.
- `--config` with another `logging.file` no longer breaks the vault and TOTP daemons, and `--config` and `--verbose` now reach the log lines of every module (in Docker, debug lines are still not written). A changed `logging` section applies at the next start.
- Security: `telclaude dev network add` and `remove` stop when they cannot read or parse the policy file. Before, they could replace it with an almost empty one.
- The Google services sidecar loads 4 Google API clients, not all 340, and uses less than half of the memory (measured on macOS).
- A page that repeats a JWT, connection-string or GCP key prefix no longer blocks the relay for seconds.
- Firewall: a refresh resolves all names first and replaces the allow rules in one step. A DNS fault no longer cuts off hosts that worked before.
- Firewall: after a start without DNS, missing names are tried again after seconds, not after one hour. The log and `/run/telclaude/firewall-active` list the names that have no allow rule.
- `telclaude providers` and the Telegram provider wizard name the host to add to `TELCLAUDE_INTERNAL_HOSTS`. The docs no longer say that the firewall opens by itself for a new provider.
- Security: env files and private config are excluded from the Docker build context in every folder, not only at the root.
- Removed `/update deploy`: main deploys by itself after its checks pass. `/update` still shows the status.
- Telegram: the bot polls again by itself after a 409 (second poller on the same token) and, when it was already connected, within about 5 s of the end of a network outage. Before, one 409 stopped polling until a restart, and an outage could add up to 1 h of silence. A revoked token (401) now stops the relay instead of leaving it up without polling.
- While the live MCP server is on, messages, cron jobs and heartbeats that overlap run one after the other in each Hermes container. Before, two turns at the same time both lost their `tc_*` tools. A Telegram or WhatsApp message, or a scheduled prompt, that waits more than 16 minutes does not run, and the chat gets a notice. When the relay shuts down, a waiting scheduled prompt runs at the next start, and the sender of a waiting message is told to send it again if the notice still gets out. Reminders do not wait behind a scheduled prompt. The wait does not use up `cron.timeoutSeconds`.
- Telegram: a second message in a chat waits until the first turn ends. Before, it started after 2 minutes beside a turn that still ran.
- Telegram: an answer that a network outage held back is delivered within about 1 minute after the outage. Before, that could take up to 1 h.
- Security: the social Hermes container can no longer use the authority of a private or household turn. The relay binds each turn to the address of its container (`TELCLAUDE_HERMES_CONTAINED_IP`, `TELCLAUDE_HERMES_SOCIAL_IP`) and a turn whose container is not in `TELCLAUDE_HERMES_LIVE_MCP_ALLOWED_PEERS` still runs without `tc_*` tools, with a warning in the log.
- After a failed first turn, Hermes gets the same session id as the relay database, so a relay restart does not move the chat to another session.
- WhatsApp: a photo followed quickly by a text is no longer dropped as replayed. A repeated message id is still refused, now also for login codes and confirmation replies.
- WhatsApp: the sender gets one notice when a turn fails, ends without an answer, or writes a household reply that the safety check refuses. The notice says that part of the request may already be done.
- WhatsApp: a photo, video or file between about 3 MiB and 22 MiB is no longer refused as invalid.
- WhatsApp: media above 22 MiB, media that cannot be downloaded, and content that the bot cannot read (a location, contact or poll) are answered with a notice instead of an endless upload or an empty turn.
- WhatsApp: message intake has its own request limit, so long model streams no longer block it. The bridge retries a busy or restarting relay for up to 4.5 minutes, then stops.
- WhatsApp: a message that first fails to decrypt is answered when the readable copy arrives, and a reaction, edit or delete no longer starts a turn. The photos of an album are forwarded.
- The relay answers 413 to a request body over the limit instead of cutting the connection.
- Household reminders: a reminder stays active while a change or cancel question is open. An unanswered question expires after 10 minutes and no longer blocks new questions or the answer to a media confirmation. At the first start, reminders that were paused this way become active again; one whose time has passed is marked as failed and reported.
- Scheduled tasks: an early `cron run` no longer cancels the scheduled run of a one-shot job. A one-shot prompt is started up to three times when the agent runtime cannot be reached. A prompt or heartbeat run that a relay restart interrupted is recorded as "result unknown" and is not run again on its own. A failed one-shot job, a household reminder that could not be sent and an interrupted run now send an alert.
- Webhooks: a trigger that arrives while its cron job runs waits in the queue and runs next. Before, it was accepted with 202 and then dropped.
- Telegram: a photo, video, PDF or other file that the agent cannot open gets a clear notice instead of an answer that pretends. With a caption, the caption runs and the agent is told that it cannot open the file. An album counts as one message, about 1 s after its last file arrives. A voice message that cannot be transcribed gets a notice with the reason. The plan preview in the strict profile now knows the transcript or the unreadable file.
- Telegram: a file that cannot be downloaded gets one notice, which names the 20 MB limit when that is the cause, and starts no turn. Before, it became the prompt "Hello".
- Results of scheduled prompts and `telclaude send` survive a short rate limit, a network fault or a rejected Markdown, for at most 2 minutes. A file is not sent again after a network fault, and a media file that cannot be read fails at once. Text or a file that the secret filter blocks is now reported as not sent, so the scheduled job counts as failed and `telclaude send` exits 1.
- A fact that the agent saves with `tc_memory_write` in a Telegram turn is in the prompt memory of the next turns of the same chat and profile. Before, it was stored without its chat and never came back on its own. If the relay can no longer confirm the turn, for example because the chat changed its profile while the turn ran, the tool returns an error and saves nothing. `tc_memory_search` searches the newest 500 entries, not only as many as the number of results it was asked for.
- `/approve` runs a provider write that was prepared in a chat turn at once, exactly once, and the reply says whether it is done, was refused, or has an unknown result. Before, only the agent could run it, in the turn that prepared it, so an approval after that turn did nothing. Outbound sends, browser writes and writes prepared by a scheduled job still need the agent. For every action type, a second execute while the first one runs now answers `effect_execution_in_flight`.
- A provider write whose result is not known (for example a timeout) ends as failed with `provider_result_unknown`, and that prepared action is never sent again; check the provider before you ask for it again. Before, it went back to prepared. The `idempotencyKey` argument of `tc_provider_prepare_write` is removed: it did not stop a duplicate.
- The tool `tc_browse_act`, which always refused, is removed. Use `tc_browse_act_prepare` and `tc_browse_act_execute`.
- Cancel stops the work of a background job within about 2 seconds, and a program that ignores the stop signal is killed 5 seconds later. Cancel, a timeout and the end of the relay now reach every program that a command or a Codex job started. Before, they went on after the job was reported as cancelled or failed.
- Telegram: when a restart interrupts a turn, the chat gets one notice that asks to check and to send the message again. Before, "Thinking..." stayed for ever.
- Telegram: a message with the same text as the last answer of the bot, for example "Yes", is no longer dropped without a reply.
- WhatsApp: a reply that falls in a reconnect waits up to 15 seconds for the connection and is then sent. Before, it was refused and it restarted the connection attempt. The bridge also connects again after a failed connection attempt.
- Social: each notification is answered or ignored once. Before, every heartbeat asked the model again about the same mentions and could reply again.
- Social: a post, quote or reply is sent once. After a timeout or a connection reset the outcome is unknown, so it is not sent again; for a post or quote the operator gets an alert. A post or quote idea stays queued when the connection was never made. A thread is not tried again after any such error, and the operator gets an alert.
- Curator: the "skill looks unused" suggestion is gone. Nothing recorded skill use, so it named every agent skill older than 30 days.
- Removed `hermes private-runtime status`: it always returned the same constant. Use `hermes verify-live` to check the runtime.
- Removed the `workflow.cron` and `workflow.longrun` probes and the social posting, public-social and raw-attachment probe cases that tested code nothing else used. The live checks for these denials are unchanged.
- `hermes doctor --probes --compat-lock` warns with the number of lockfile digests that no longer match the source. The exit code is unchanged.
- Security: a text file is not sent to Telegram when its secret scan fails. Before, a very long match crashed the scan and the file was sent. Some text files of several MB with one very long unbroken run of characters are now refused.
- `hermes verify-live` fails the memory and provider checks when the tool call returned an error or no result. Before, a call was enough, so an expired provider login looked healthy.
- A private heartbeat that Hermes refuses or does not finish is recorded as a failed cron run, with the reason. Before, it was recorded as "completed (no action needed)".
- Household media: `telclaude household preflight` and the docs now say that voice notes and documents are not processed, also when the media switches are on. When the switch is on and media arrives, the relay logs a warning; the message is handled as before.
- Security: when Telegram rejects the edit that replaces a secret-blocked answer with a warning, the message is deleted and the warning is sent as a new message. Before, the part that was already shown stayed on the screen.
- With streaming off, an answer that the secret filter blocks is written to the audit log as `blocked` and is not kept in the chat memory. Before, it counted as delivered.
- Telegram: a request on a dead connection is given up after 3 minutes and sent again. Before, that took more than 8 minutes.
- Telegram: the reminder for a waiting approval no longer shows Hermes actions. Its Approve button used up the approval without running the action.
- An ffmpeg or ffprobe process that hangs on a video is killed after 60 seconds, so it no longer blocks the chat.
- When no admin is linked, the first admin alert that cannot be sent is logged as an error.
- Security: a secret that is split by a hidden character (for example a zero-width space) is removed from a reply as a whole. Before, the chat showed the whole secret, or all of it after the hidden character.
- An approval code never holds digits that look like an ID number. Before, the secret filter removed them from about 1 code in 400, and that request could not be approved.
- Telegram: the reminder for a waiting approval shows the `/approve` and `/deny` commands and no buttons. Its Approve button used up the approval without running the request, and it always failed for a plan.
- Telegram: a tap on `/approve` or `/deny` on an approval card copies the command with its code. Before, a tap on `/deny` sent the command without the code, which denies the newest request and not the one on the card.
- Security: a TOTP secrets file that exists but cannot be read now blocks messages that need a 2FA check, and the file stays in place. Before, the file was renamed to `.corrupted.<time>` and 2FA was silently off. To recover, fix the owner and permissions of the file or restore it from a backup; the TOTP daemon log names the file. If the TOTP volume has a `totp-secrets.json.corrupted.*` file, an older version did this already: set up 2FA again.
- Security: the vault no longer replaces its signing key when it cannot decrypt the stored one (for example after a start with the wrong `VAULT_ENCRYPTION_KEY`). Signing requests fail until the original key is back.
- Telegram: when the vault cannot sign an approved provider action, `/approve` says so and the same code works again until it expires. Before, the chat got no answer after "Approving …", and the approval was lost.
- Policy edits work after a provider was added. `telclaude.runtime.json` is now only for `providers` and `security.network.privateEndpoints`; only these two are read from it. Before, the file held a copy of the whole policy, which hid later edits of `telclaude.json`; after the update those edits take effect. The relay leaves the old copies in the file and logs at start the names of the settings whose value changes. `dev network add|remove` now write this file, not `telclaude.json`.
- A private config or runtime overlay that exists but cannot be read or parsed is an error with its path and position. A running relay keeps the last good version of that file. A missing private config is still accepted, also when Docker mounts a directory in its place.

## [0.11.0] - 2026-12-21
### Changed

- **Hermes inference defaults to the homelab fleet-llm gateway** — The OpenAI Codex relay proxy forwards to the fleet gateway (`local-qwen4` over Tailscale Serve) by default; the bearer key comes from vault target `fleet-llm-router` (env override `TELCLAUDE_FLEET_LLM_API_KEY`). `HERMES_INFERENCE_MODEL` defaults to `local-qwen4`, and the catalog's executable provider is the new `fleet-gateway` (Anthropic is catalog-only, so preferences on it fall back to the gateway default). The ChatGPT Codex upstream stays available as an opt-in via `TELCLAUDE_CODEX_UPSTREAM=chatgpt`. Gateway endpoint overrides: `TELCLAUDE_CODEX_UPSTREAM_ORIGIN`, `TELCLAUDE_CODEX_UPSTREAM_BASE_PATH`, `TELCLAUDE_FLEET_LLM_VAULT_TARGET`.

### Fixed

- **CodeQL hardening** — Pairing codes draw each character uniformly with `crypto.randomInt`; the pairing keypair is written to a fresh 0600 file and renamed into place; the skill scanner stats, sniffs and reads each file through one non-blocking, no-follow descriptor; provider schema references escape every provider-supplied string; the live MCP admin socket and `config.providers.remove` no longer echo internal error text.
- Narrow Fastify listener addresses before reading their TCP ports, keeping dashboard and webhook ephemeral-port reporting compatible with Fastify 5.12.8.

### Added

- **Cut a release from GitHub Actions** — Dispatch `.github/workflows/release-request.yml` with `version` (`X.Y.Z`). It runs the same prep as `scripts/release.sh`, pushes `release/vX.Y.Z`, and opens the squash-auto-merge `chore(release): vX.Y.Z` PR. Requires the org release GitHub App (`RELEASE_APP_CLIENT_ID` / `RELEASE_APP_PRIVATE_KEY`). `scripts/release.sh --ci` / `--no-push` still works locally for dry-runs.


## [0.10.0] - 2026-10-21
### Added

- **Explicit Astra Codex model** — Codex work units accept `gpt-6-astra` when you select it.
- **Tailscale broker Serve WhoIs** — Overlay `docker-compose.tailscale-broker.yml` publishes localhost `:8790` and mounts `tailscaled.sock` so `POST /v1/broker/provider/read` works on the MagicDNS Serve path. WhoIs uses the unix socket, then LocalAPI HTTP. Docker-proxy SNAT is unwrapped only from trusted proxies (loopback, default IPv4 gateway, `TELCLAUDE_BROKER_TRUSTED_PROXIES`); Hermes IPs cannot spoof `X-Forwarded-For`. Serve `/` and `/novnc` stay untouched.

### Fixed

- **`tc_browse` works again** — `playwright-core` is pinned to the Camoufox server's major.minor (1.59), so the client and server protocols match.
- **OAuth errors show the provider's reason** — after the `oauth-callback` 3 upgrade, the provider's `error_description` is shown (control and format characters stripped, capped at 300 characters).
- **Tailscale Serve strips `/v1/broker`** — `--set-path=/v1/broker` forwards `/provider/read`. The relay treats that as the broker read, and the documented Serve target is `http://127.0.0.1:8790/v1/broker` so the full path is restored. Serve `/` and `/novnc` stay untouched.
- **WhatsApp bridge image missing `network-errors.js`** — Inbound retry imports `dist/infra/network-errors.js`, but the bridge image only copied `whatsapp-bridge` and `crypto`. The closure now includes that file and smoke-imports `relay-forward.js` at build time.
- **WhatsApp inbound fallback after outbound execution** — The authorized fallback reply is skipped only after a successful `tc_outbound_execute` result; prepare-only and failed executions still deliver Hermes text.
- **WhatsApp inbound boot-race drops** — The bridge retries the same signed inbound POST on transport failures and relay 502/503/504 until the relay accepts it, and compose starts `whatsapp-bridge` only after `telclaude` is healthy. A half-dead Baileys companion still needs an operator bounce; retry does not revive it.
- **WhatsApp bridge shutdown drains auth writes** — SIGTERM/SIGINT now stop reconnects, refuse new sends, end the live socket, and wait for serialized Baileys creds writes to finish. Health stays content-free (counters/timestamps only). Gabriel avatar is not applied from the bridge (would require a second socket).

### Changed

- **Toolchain and dependencies** — TypeScript 7 (native compiler; emitted JavaScript is byte-identical), vitest 4, openai 7, googleapis 183, zod 4.6, `better-sqlite3` 13 using bundled prebuilds, and a fixed tsc heap for the Docker image build.

### Security

- **sanitize-html 2.18.1** (GHSA-c9rx-x947-fp3h) — the link-preview path summarizes untrusted web pages, so the fix ships ahead of the dependency cooldown.


## [0.9.0] - 2026-08-22

The household and WhatsApp wave landed 2026-07-17 through 2026-07-19 (#208–#228 except #215/#223). Earlier unreleased work after v0.8.0 is listed in the same section. Follow-up OSS through 2026-08-22 includes provider session error codes (#237), recovered gated-off extra channel/email sinks (#243), Beads/OSS hygiene and Unreleased tracking (#244), the egress-broker report CLI (#245), undici 8.9.0 then grouped npm minors (#236, #241, #242), CI action pins (#203, #232, #229, #239), dependency overrides (#246, #248), network-probe spoof-denial hardening (#247), CI ffmpeg apt retries and Ubuntu archive rewrite (#249, #251), served-MCP tool-count docs (#252), Bash always-grant exec-policy tests (#253), cron copy-paste fixes (#254, #255), heartbeat `/system` remediation `--private` (#257), WhatsApp inbound upsert observability (#258), WhatsApp inbound forwarding outcomes (#259), WhatsApp inbound dispatch ack-before-Hermes (#260), WhatsApp inbound no-tool reply delivery (#261), WhatsApp inbound replies after non-outbound tools (#262), WhatsApp inbound replies from Hermes final text (#263), Telegram `/otp` HMAC (#264), WhatsApp 440 reconnect backoff (#265), live-socket reuse on send (#266), Clalit fetch wait (#267), one-operator sidecar HMAC plus the Tailscale read broker (#268), and vitest coverage-v8 4.1.10 (#196). Operator-confirmed inbound Gabriel conversation works. Household rollout still needs stored bindings and consent, Clalit re-enroll, and rung climb.

### Added

- **Tailscale provider read broker (#268)** — Grok/Host G/ledger reads go through `POST /v1/broker/provider/read` on the existing capability server (WhoIs required; optional node token). Docker, compose, vault, and writes are denied. Sidecar HMAC stays relay-owned.
- **Hermes `network-egress-broker-report` CLI (#245)** — Generate a machine-observed contained-runtime egress-broker run report (`--allow-run`) for later promotion by `hermes probe --from-report`. Does not change `network-probes --run-report-out`.
- **Recovered extra outbound sinks, still gated off (#243)** — Restored email MIME/Gmail send and extra channel dispatcher paths from the hermes-delivery scout; extra sinks remain gated off. The dispatcher claims executing then releases on delivery failure.
- **Telegram `/learn` and slash-command guard (#199)** — Profile-scoped `/learn` write/list/forget, and unknown slash commands stay out of Hermes with rate-limited unmatched replies.
- **Telegram `/update` deploy command (#200)** — Operator can check running revision against GitHub main and dispatch the verify-gated deploy workflow.
- **WhatsApp household identity isolation (#209)** — Added explicit household profiles and bindings, profile-scoped memory, and fail-closed authority checks for inbound WhatsApp turns.
- **Phase 0 WhatsApp provider flow (#210)** — Added identity-bound household replies, provider challenge interception and login coordination, OTP and Israeli-ID redaction, and gated Clalit renewals.
- **Phase 0 household reminders (#211)** — Added durable reminder storage, confirmation and scheduled-fire flows, outbound authorization, send journaling, interception receipts, and an acceptance probe.
- **Phase 0 household media assistance (#212)** — Added durable attachment quarantine, bounded voice and document derivation, interactive choices, and confirmation-gated derived actions while preserving attachment metadata.
- **Deterministic household emergency layer (#216)** — Added emergency classification, fixed guidance, rate-limited operator control alerts, and authenticated inbound handling.
- **Household observability metrics (#217)** — Added content-free household counters, durable metric storage, digest execution, and operator/CLI surfaces.
- **Household activation preflight (#220)** — Added a read-only `telclaude household preflight` command with deterministic exit codes and rollout-gate checks for bindings, consent, media/data controls, switches, providers, bridge state, and rollout readiness.

### Changed

- **CI action pins (#203, #232, #229, #239)** — Bumped GitHub attest, `action-gh-release`, `actions/setup-node` v7, and atomic CodeQL init+analyze 4.37.0.
- **Dependabot grouped npm minors (#241, #242)** — Minor/patch group updates, including later undici and playwright-core bumps after the undici 8.9.0 floor.
- **vitest coverage-v8 4.1.10 (#196)** — Bumped `@vitest/coverage-v8` from 3.2.4 to 4.1.10.
- **GitHub Actions checkout 7 (#194)** — Bumped `actions/checkout` from 6.0.3 to 7.0.0.
- **WhatsApp bridge deployment pinning (#208)** — Pinned the bridge deploy image and added CI/config validation for the required bridge image settings.
- **Provider degradation handling (#213)** — Relay startup now stays available when provider health checks fail; `TELCLAUDE_REQUIRE_HEALTHY_PROVIDERS=1` retains strict fail-fast behavior.
- **Reminder confirmation UX (#214)** — Streamlined household reminder confirmation and aligned the scheduled outbound authorization path.
- **Hermes compatibility lock in CI (#211)** — CI now runs `hermes doctor --probes --compat-lock` so the household reminder/media probe surfaces stay coherent.
- **CI apt-get ffmpeg retries (#249, #251)** — `scripts/ci-install-ffmpeg.sh` rewrites `azure.archive.ubuntu.com` to `archive.ubuntu.com`, then retries `apt-get update` so Azure archive hangs do not fail Verify. The system-dependency step timeout is 25 minutes so a third update plus ffmpeg install can finish.
- **Operator cron workflow recipes (#254)** — `docs/operator-playbook.md` replaces TODO stubs with copy-paste daily-brief, meeting-prep, and weekly-business-report jobs. Cron expressions stay UTC.
- **Bash `always` grant → exec-policy glob (#253)** — Document that `grantAllowlist` already persists the glob, and test the live path (safe command records `npm test*`; destructive and non-Bash grants do not).

### Security

- **Unauthenticated network-policy denials (#247)** — Hermes `network-probes` no longer treats HTTP 403 plus `x-telclaude-network-policy: denied` as proof. Only OS-level `DIRECT_EGRESS_NETWORK_DENIAL_ERROR_CODES` count, and contained-internal still needs firewall-sentinel attribution.
- **protobufjs 7.6.5 (#248)** — Overrode production-transitive protobufjs (Baileys / libsignal) to 7.6.5 so GHSA-j3f2-48v5-ccww is patched. playwright-core stays 1.62.1.
- **undici 8.9.0 (#236)** — Bumped undici to 8.9.0 (later grouped minors continue from that floor).
- **brace-expansion 5.0.9 and postcss 8.5.26 (#246)** — Overrode production-transitive brace-expansion and Vite's development postcss so GHSA-rgw5-rvv9-x895, GHSA-mh99-v99m-4gvg, GHSA-r28c-9q8g-f849, and GHSA-fxqj-rqcc-2cmp are patched. playwright-core stays 1.62.1.
- **Update-deploy token scope (#202)** — `/update` uses repo-scoped `contents: read`; `/update deploy` uses repo-scoped `actions: write`.
- **undici security floor (#215)** — Updated undici to pick up security fixes.
- **Household kill-switch revocation (#218)** — Enforced reminder switches, reconciled and purged durable state when bindings are removed, and revoked persisted conversations and turns.
- **Household DLP display sinks (#219)** — Added household-scoped Israeli phone redaction at outbound approval, emergency preview, and reminder proposal displays, with CORE-secret sanitization in generic approval renderers.
- **Key-aware structured redaction (#224)** — Preserved only provenance-scoped opaque relay identifiers under strict grammars and prevented verified crypto envelopes from corrupting audits, probes, tools, and approvals.
- **Household outbound auto-grants (#225)** — Added content-safety checks and atomic rate limiting for auto-granted household outbound actions.
- **Per-action Clalit policy (#227)** — Added fail-closed action parameter allowlists and removed subject selectors from household Clalit requests.
- **One operator for sidecar HMAC (#268)** — Claimed-admin private fetches bind sidecar HMAC to the identity-link `localUserId`. Unattended MCP and broker reads stamp `authPolicy: session_only` and cannot escalate to interactive login. Claimed-admin enroll no longer requires a second TOTP.

### Fixed

- **Telegram `/otp` HMAC actor (#264)** — `/otp` now signs with relay HMAC and the identity-linked fetch actor so sidecar OTP submit matches the vault row.
- **Provider fetch aborted mid vault re-login (#267)** — Hosted Clalit/Poalim `/v1/fetch` can spend more than 30s in Playwright before `challenge_pending`. The relay now waits 120s, maps abort to `provider_timeout`, and gives WhatsApp inbound 180s so the OTP challenge can surface instead of a generic provider failure.
- **WhatsApp bridge send tearing down the live socket (#266)** — Outbound send no longer calls `connect()` when the companion is already open. The previous start-on-every-send path ended the live socket and wrote to a socket that was not open yet, which surfaced as `Connection Closed` ~2s after a successful inbound Hermes turn.
- **WhatsApp bridge 440 reconnect storm (#265)** — Companion `connectionReplaced` closes no longer spawn a new Baileys socket every 5s. Stale socket events are ignored, the old socket is ended, and replaced sessions back off from 30s (capped at 2 minutes) so inbound reply send can keep a single live connection.
- **WhatsApp inbound replies from Hermes final text (#262, #263)** — Successful inbound Hermes text is always delivered through the authorized reply sender, including after memory or outbound MCP tools. Empty text skips with `reply_skipped_empty`. Inbound turns omit MCP `outboundChannels` so Hermes cannot double-send; interceptors before Hermes still skip the chat send.
- **WhatsApp inbound no-tool replies (#261)** — Successful inbound Hermes text is sent through authorized `prepareOutbound` plus the outbound dispatcher. Empty turns skip with named content-free outcomes; failures log static codes; completed dispatch logs include tool counts.
- **WhatsApp inbound dispatch latency (#260)** — The relay now acknowledges a CL-1-ingested inbound event with `202` before Hermes and media work completes, records background dispatch failures by static code, and bounds bridge-to-relay forwarding with a 30-second timeout plus an explicit unconfigured outcome.
- **WhatsApp inbound forwarding outcomes (#259)** — The bridge and relay now record content-free skip, forward, reject, failure, duplicate, interception, and dispatch outcomes without JIDs, phones, bodies, or message ids.
- **WhatsApp inbound upsert silence (#258)** — Companion DMs could be accepted on the phone while the bridge logged nothing, because `messages.upsert` was unobserved and the socket used a custom browser identity plus a silent Baileys logger. The bridge now logs content-free upsert counts, uses `Browsers.macOS("Chrome")` with a cacheable Signal key store and a small `getMessage` cache, and forwards only allowlisted Baileys log kinds such as `decrypt_failed` (never raw library strings, JIDs, or bodies).
- **Heartbeat `/system` copy-paste (#257)** — The missing-heartbeat remediation omitted `--private`, so `cron add` rejected the suggested command. It now includes `--private`.
- **daily-brief cron example (#254)** — The skill preset used `--private` and `--prompt` together; `cron add` allows exactly one action. The example now uses `--prompt` plus `--skill daily-brief`.
- **Past-dated cron `--at` examples (#255)** — Weekly-business-report and operator-playbook one-shots used May 2026 timestamps that `cron add` rejects. They now use a one-minute-ahead ISO timestamp, with a docs regression test.
- **Provider session error copy (#237)** — Sidecar 401s map to `credentials_missing` / `session_expired` / `auth_required`, and the external-provider skill points operators at `/providers enroll`.
- **Persistent Docker volumes (#201)** — Named persistent volumes are `external: true` so a missing volume fails closed instead of creating an empty replacement.
- **Household confirmation voice and gendered copy (#221)** — Corrected Gabriel's recurring-reminder decline voice and locked cross-surface gendered copy coverage.
- **Hermes evidence scanning and multimedia budgets (#222)** — Excluded verified attestation cryptography from secret scans and separated hourly and daily multimedia rate-limit buckets. Standalone #223 was closed unmerged; the midnight-UTC limiter fix landed here.
- **Repeated emergency alerts (#226)** — Repeated household emergency alerts now escalate instead of being suppressed.
- **Baileys v7 inbound identity resolution (#228)** — Resolves LID addresses to phone-number identity for sender and conversation binding, and fails closed when resolution is unavailable.


## [0.8.0] - 2026-07-01

### Added

- **Authenticated GitHub repo reads (`tc_github_*`)** — Relay-native, read-only GitHub repository surface for the contained Hermes private persona: `tc_github_list_repos`, `tc_github_list_refs`, `tc_github_get_tree`, `tc_github_read_file`, backed by the existing GitHub App installation token (never the git proxy, never an external provider). New opt-in `github.read` capability scope (fail-closed without an explicit grant); owner/repo/ref/path validated at the boundary via typed Octokit (no shell git); result counts and file bytes capped; binary, oversized, or non-base64 content fails closed to metadata. The served-MCP surface grows to 25 tools.

### Fixed

- **Private-runtime provider action catalog** — The contained Hermes agent knew its granted provider scopes but never the concrete action ids, so it guessed action names the sidecar rejected as invalid-action 404s — silently breaking Clalit and other provider reads. The relay now injects a scope-filtered action catalog (real `tc_provider_read` / `tc_provider_prepare_write` ids, read vs. write split, provider-derived ids validated against a strict identifier grammar before reaching the prompt) into the private-runtime system prompt, sourced from the cached provider `/v1/schema`.
- **Contained-runtime tool include-list drift** — The contained entrypoint's `mcp_servers.telclaudeRelay.tools.include` had fallen behind relay policy (`tc_browse`, `tc_browse_act*`, and `tc_github_*` were served and scoped but not visible in `tools/list`), so the agent fell back to wrong paths. Synced the include-list to the full served surface (visibility only; the authority/scope layer still gates each tool) and added a parity test to prevent silent drift.

### Changed

- **Docs** — Refreshed the served-MCP tool count (18 → 25) and the capability-scope enumerations (`browse.act`, `github.read`) across `docs/architecture.md`, `CLAUDE.md`, and `.claude/CLAUDE.md`.

## [0.7.2] - 2026-06-22

### Security

- **GitHub git proxy mediation** — Hardened Smart HTTP and LFS proxying with scoped, peer-bound git proxy tokens, repository/ref policy enforcement, mediated LFS action handles, private-network target blocking, and sanitized policy-denial logging.

### Fixed

- **Codex git access containment** — Kept Codex work-unit git tokens fetch-only, avoided exposing durable credentials to child runtimes, and preserved workspace-write network denial while routing GitHub reads through the relay.

## [0.7.1] - 2026-05-17

### Fixed

- **Docker Claude binary path (TC-OC-06)** — resolved a pre-Hermes Docker runtime issue where Claude Code launched the wrong bundled binary instead of `/usr/local/bin/claude`, producing "Claude Code native binary not found" errors on private heartbeats and pooled queries.
- **Stale Anthropic firewall entries** — Dropped `code.anthropic.com`, `www.code.anthropic.com`, and `console.code.anthropic.com` from `ANTHROPIC_DOMAINS` and `FIREWALL_WILDCARD_EXPANSIONS`. The hosts never resolved and produced "could not resolve" warnings on every firewall-refresh; Claude Code traffic uses `claude.ai`/`console.claude.ai`, which remain allowlisted.
- **gifgrep build input** — Pinned the Docker build copy for the gifgrep skill assets.

### Changed

- **CI deploy timeout + healthcheck grace** — Extended the production deploy job timeout and relay healthcheck grace to absorb cold-cache rebuilds on the self-hosted runner.

## [0.7.0] - 2026-05-16

### Added

- **Curator triage inbox** — Operator-reviewable suggestions store with `cron_hardening` and `unused-skill` collectors. Telegram card, dashboard route, accept/reject decisions, signed producer envelopes via `vault.signPayload` with `curator-producer-v1` domain prefix.
- **Skill self-evolution** — `skill_manage create | patch | archive | pin | unpin | rename` with persona-scoped paths (`agent/telegram/` and `agent/social/<service>/`), scanner-before-write, atomic temp+rename with cooperative mkdir-locks, pre-rename realpath revalidation, tar.gz snapshots (rolling 30), audit JSONL.
- **Operator profiles (Wave 2.1 A + B)** — `profiles[]` config schema, `chat_profiles` table keyed by chat_id, `/profile list|show|switch` Telegram commands, SOUL.md stacking, per-profile `defaultModel` + `allowedSkills`, profile-scoped private memory using `telegram:<profile-id>` source with one-shot migration from bare `telegram`.
- **Codex first-class** — `codex-work-unit` background payload kind, executor with `--ephemeral --ignore-user-config --sandbox <enum> --cd <confined>` + `sandbox_workspace_write.network_access=false`, `/codex [--model] [--cwd] [--write] <prompt>` Telegram command, shared `validateCodexModel` validator with closed `CODEX_EXECUTABLE_MODELS` allowlist.
- **Signed cron webhooks** — Loopback-only Fastify receiver with Stripe-style HMAC (`x-telclaude-webhook-signature: t=<unix>,v1=<hex>`), replay guard via `webhook_deliveries` `(slug, signature_digest)` atomic INSERT OR IGNORE, ingress + per-webhook + global rate limits, `trustedProxies`, CIDR allowlist, body never JSON-parsed (raw buffer + SHA-256 audit).
- **Cron preprocess + `[IDLE]`/`[SILENT]` suppression** — Subprocess sandbox with command allowlist, env-scrubbed, cwd-confined, output cap, timeout.
- **Skill invocation telemetry** — Metadata-only `skill_invocations` table (no raw args/outputs), fire-and-forget recording from `createSkillAllowlistHook` post-decision, auth-scope-authoritative source field, 365-day TTL prune.
- **Model fallback (TC-OC-05)** — Four-state `ModelRoute` (`default | override | profile | fallback`), executable vs catalog-only providers, two-layer model guards, `/system` surfaces `model_fallback_active`, `/model reset` clears stale chat prefs.
- **Maintenance hygiene** — Shared `src/maintenance/log-rotation.ts` with exact-timestamp regex (preserves manual backups), audit log rotation (10 MiB / 5 retain), `webhook_deliveries` 24h TTL, `webhook_hits` 30d TTL, `skill_invocations` 365d TTL, stale lock dirs / `.SKILL.md.*.tmp/.bak` / `.telclaude-rename-*` / `os.tmpdir/telclaude-skill-manage-*` cleanup on startup + 60s timer.
- **Provider scaffold + `/skills sign`** — `telclaude providers init <id>` generates inert sidecar boilerplate (`src/<id>-services/` + `docker/Dockerfile.<id>`). `/skills sign` Telegram bridge routes through vault-backed `signSkillByName`.
- **Operator playbook + router profile + workflow presets** — `docs/operator-playbook.md` four-level maturity ladder; `assets/profile-templates/router/SOUL.md` reference; `docs/profiles.md` router-profile convention; `daily-brief` / `meeting-prep` / `weekly-business-report` / `humanizer` skill pairs (`.claude/` + `.agents/`).
- **`telclaude curator sign-producer` + `submit-signed` CLI** — Sign and verify curator items from claude-code / codex producers via the vault.

### Changed

- **Memory source field** — Private telegram source becomes `telegram:<profile-id>`. Bare `telegram` migrates once to `telegram:default` and is rejected on new writes; legacy reads still tolerated via `isTelegramMemorySource`.
- **Three-layer write isolation** for memory RPC — HTTP scope + `hasExplicitTelegramSourceClaim` rejection + RPC-layer `isTelegramMemorySource` guard.
- **Chat-scoped exec policy** — approval policy resolution includes `chatId` + `isAdmin` on both initial and follow-up decisions.

### Security

- **Producer signing for non-system curator producers** — `upsertCuratorItem` rejects non-system producers at the store boundary; non-system writes must go through `upsertSignedCuratorItem` with a vault-verified envelope.
- **Webhook ingress rate limit before secret lookup** — `consumeWebhookIngressRateLimit` is the first call in the handler, before any signature check or audit write, to bound DoS via bad-signature flood.
- **SOCIAL tier denied** for `skill_manage` and `codex-work-unit` at three layers each (executor entry, CLI gate, Telegram parse).
- **Network egress confinement for Codex** — `-c sandbox_workspace_write.network_access=false` injected on every `codex exec` invocation.

### Fixed

- **Docker Go version pin** — Bumped `GO_VERSION` from 1.23.6 to 1.25.4 so `gifgrep@latest` (v0.3.0, requires Go >= 1.25.0) installs cleanly in image builds.

## [0.6.3] - 2026-04-23

### Added

- **Operator cockpit dashboard** - Added read-mostly dashboard views for sessions, run history, logs, background jobs, cron, provider health, social queue state, and persona status without exposing raw private content.
- **Social draft workbench** - Added public-content draft review tooling for queue inspection, metadata review, approval actions, and safer draft boundaries.
- **Live/replay integration harness** - Added provider, Telegram control-plane, dashboard route, and social workflow replay fixtures for repeatable integration coverage.

### Changed

- **Telegram gateway controls** - Polished `/stop`, pending queue, provider cards, and background-job controls so operator actions are clearer, scoped, and easier to recover from.
- **Persona profile status** - Surfaced private/social profile state, plugin installation status, and boundary summaries through status and dashboard endpoints.

### Security

- **Release dependency floor** - Raised dependency overrides for Fastify, Vite, Rollup, minimatch, and picomatch to clear high-severity audit findings.

## [0.6.2] - 2026-04-11

### Added

- **Relay-owned episodic private memory** - Successful Telegram turns are now captured into a scoped episodic archive and recalled as recent or query-relevant shared history.
- **Compiled Claude working memory** - The relay now materializes a derived `MEMORY.md` working set into Claude's local project-memory path before private queries and heartbeats.
- **Memory context inspection** - Added `telclaude memory context` to inspect the private prompt bundle or the compiled markdown view for a chat.

### Changed

- **Private memory recall** - Telegram queries and private heartbeats now use the same relay-built memory bundle, combining trusted semantic memory with sanitized episodic recall and an explicit memory policy prompt.
- **Memory skill guidance** - The memory skill now pushes harder on preserving durable details about life, work, preferences, shared history, and collaboration patterns.

### Fixed

- **Anthropic OAuth env fallback** - The relay now preserves the required Anthropic OAuth beta header when falling back from vault OAuth to env-provided OAuth tokens.

### Security

- **Docker FULL_ACCESS credential boundary** - Docker FULL_ACCESS runs now keep provider credentials inside relay/vault/proxy paths instead of exposing raw provider keys to the agent runtime.
- **Memory write validation unified** - Automatic private-memory extraction now uses the same validation rules as relay memory RPC, preventing instruction-like or secret-bearing content from being promoted as durable memory.
- **Episodic recall sanitization** - Archived turn text is now normalized, secret-redacted, and stripped of instruction-like content before it can be re-injected into prompt context or compiled into Claude's local memory file.

## [0.6.1] - 2026-03-12

### Added

- **Google Services sidecar** - Gmail, Calendar, Drive, and Contacts integration via an approval-gated Fastify API. Adds the `google-services` container and provider-side action schema and health endpoints.
- **Approval token signing flow** - Ed25519-signed one-time approval tokens for provider actions, plus vault `sign-payload` and `verify-payload` support for domain-separated signatures.
- **`setup-google` command** - OAuth2 PKCE setup flow for Google credentials with bundled scopes.
- **Telegram command registry** - Central command catalog with natural-language system help and stricter command target matching.
- **Autonomous social actions** - Autonomous engagement actions for the social agent, including X thread posting via reply-to-self chaining.

### Changed

- **6-container Docker topology** - Docker deployment now includes the Google sidecar alongside the relay, agent, TOTP, and vault services.
- **Provider and skill policy enforcement** - `allowedSkills` enforcement is now applied per service, with updated provider documentation and deployment docs.
- **Internal maintainability sweep** - Security, relay, SDK, command, crypto, sandbox, Telegram, and social modules were refactored across PRs #41-#50 while preserving the existing release flow.

### Fixed

- **Social spam mentions** - Notification processing now explicitly ignores spam mentions instead of replying with low-signal text.
- **Telegram quarantine commands** - `/pending` and `/promote` now find quarantined entries from both Telegram and the social agent.
- **Telegram output handling** - Message length limits and streaming overflow handling were corrected to avoid truncation and malformed updates.
- **Google/provider request flow** - Approval forwarding, `/v1/fetch` routing, Gmail base64url handling, sanitization, and degraded-provider behavior were corrected across the new sidecar path.
- **SDK and heartbeat reliability** - Added a first-chunk watchdog, fixed zombie session cleanup, removed a proactive posting SDK hang, and surfaced heartbeat phase failures back to Telegram.

### Security

- **Approval verification safety** - Google sidecar approval verification now preserves key rotation safety by avoiding stale public key caching.
- **Credential and secret scanning hygiene** - Gitleaks false positives introduced by new security checks and Telegram session key templates are explicitly suppressed so release automation stays green.

## [0.6.0] - 2026-02-23

### Added

- **Social services** — Dual-persona architecture with private (Telegram) and public (social) agents running on air-gapped networks with separate memory stores.
- **Memory system** — Persistent per-source memory with category-based storage (profile, interests, projects, post-ideas). CLI: `telclaude memory read|write|quarantine`. Source boundaries enforced at runtime.
- **OAuth2 PKCE** — Authorization code flow for social service credentials. CLI: `telclaude oauth authorize|list|revoke`. Token storage in vault with automatic refresh.
- **X/Twitter backend** — Timeline integration (pay-per-use), posting, engagement. Second social backend after Moltbook.
- **Moltbook backend** — Social network integration with notification processing, proactive posting, and autonomous timeline activity.
- **Three-phase social heartbeat** — Notifications (untrusted, Bash blocked), proactive posting (operator-approved, Bash enabled), autonomous activity (session-isolated).
- **Cross-persona queries** — `/ask-public` routes questions to social agent through relay; `/public-log` shows metadata-only activity summary; `/pending` and `/promote` for post idea quarantine flow.
- **SOCIAL permission tier** — Trust-gated Bash (operator/autonomous/proactive only), permissive WebFetch (public internet, RFC1918 blocked), protected path writes blocked.
- **Config split** — `telclaude.json` (policy, all containers) + `telclaude-private.json` (relay-only PII). Deep-merge via `TELCLAUDE_PRIVATE_CONFIG` env var.
- **Browser automation** — Chromium in agent containers with `agent-browser` CLI. New browser-automation skill.
- **Summarize skill** — URL content extraction for articles, YouTube, podcasts. CLI: `telclaude summarize`. Also available relay-side via summarize-core.
- **`/heartbeat` command** — Trigger social heartbeat on demand.
- **`/status` command** — Consolidated system status with enriched health endpoints.
- **Deploy compose** — 5-container topology with OAuth proxy, per-agent skill isolation, vault egress network.
- **Ed25519 RPC keygen** — `telclaude keygen <scope>` generates asymmetric keypairs for agent ↔ relay auth.
- **Anthropic API proxy** — Relay endpoint for credential injection into agent SDK calls.

### Changed

- **4 permission tiers** — Added SOCIAL tier (was 3: READ_ONLY, WRITE_LOCAL, FULL_ACCESS).
- **Moltbook demoted** — From first-class citizen to generic pluggable backend behind unified social service interface.
- **Social sandbox** — Container is the isolation boundary, not application-layer hooks. Matches Anthropic guidance: one boundary, not two.
- **Docker profiles** — Separate auth profile (relay-only, credentials) and skills profile (shared, no secrets).
- **Provider architecture** — Providers fetched from relay RPC instead of config mount. Firewall enforcement gated to relay-only containers.

### Fixed

- **Credential proxy truncation** — Compressed responses no longer truncated during proxying.
- **X/Twitter deployment** — Credential proxy, firewall rules, and free-tier API limits.
- **OAuth2 token exchange** — Public client flow + vault egress for token refresh.
- **Docker agent connectivity** — Skill discovery and env-var bypass hardening.
- **`/ask-public` timeout** — 5-minute minimum for interactive social queries.
- **Social agent prompt** — Quarantine → promote flow; agents no longer post directly.
- **AppArmor profiles** — Production-tested and corrected on ARM hosts.

### Security

- **Air-gap agent isolation** — Agents on separate relay networks; cannot reach each other. 4 red-team fixes.
- **Ed25519 asymmetric RPC auth** — Bidirectional agent ↔ relay authentication. Shared HMAC replaced.
- **Social notification hardening** — Notification payloads wrapped with injection warnings; Bash blocked for notification processing.
- **Memory isolation** — Source boundaries enforced at runtime. Telegram agent never sees social memory.
- **External audit fixes** — P0-P2 findings from pen test harness addressed.
- **Outbound scanning** — Telegram message hardening for control commands.
- **Pre-integration hardening** — Security baseline established before social service integration.
- **Settings isolation** — `settingSources: ["project"]` prevents disableAllHooks bypass.

### Removed

- **CODE_OF_CONDUCT.md** — Boilerplate for a single-user project.
- **CONTRIBUTING.md** — No external contributors; useful content lives in CLAUDE.md.
- **GOVERNANCE.md** — Governance document governing nobody.

## [0.5.5] - 2026-01-25

### Added

- **Credential Vault** - Sidecar daemon that stores credentials and injects them into HTTP requests transparently. Agents never see raw credentials. Supports bearer, api-key, basic, query, and OAuth2 auth types with automatic token refresh.
- **HTTP Credential Proxy** - Relay endpoint at port 8792 that proxies requests through the vault, injecting credentials based on target host.
- **Vault CLI** - New commands: `telclaude vault-daemon`, `telclaude vault list|add|remove|test` for credential management.

### Security

- **Credential isolation** - Vault runs with no network access (except OAuth refresh); credentials never reach the agent container.
- **Host allowlist** - Proxy only injects credentials for explicitly configured hosts.
- **Path restrictions** - Optional `allowedPaths` regex per host prevents SSRF to unexpected endpoints.
- **Encryption at rest** - AES-256-GCM with scrypt key derivation for stored credentials.

## [0.5.4] - 2026-01-23

### Added

- **Provider Query CLI** - New `telclaude provider-query` command for querying external providers through the relay's `/v1/provider/proxy` endpoint. Supports `--provider`, `--service`, `--action`, `--params`, `--subject-user-id`, and `--idempotency-key` options.
- **Telegram attachment instructions** - Updated telegram-reply skill with file sending guidance.

### Fixed

- **External provider skill** - Now uses CLI commands instead of WebFetch (which only supports GET). Added explicit rules to prevent agents from bypassing providers with local files.
- **Agent server timeouts** - Extended request timeout for long-running provider queries.
- **TOTP session TTL** - Extended from 24 hours to 1 week for better UX.

## [0.5.3] - 2026-01-18

### Added

- **READ_ONLY attachment delivery** - WebFetch can call relay `/v1/attachment/fetch` with internal auth injection, enabling attachment delivery without Bash.

### Fixed

- **External provider attachments (READ_ONLY)** - Skill now uses WebFetch for attachment fetch instead of the Bash CLI.

### Security

- **Defense in depth** - Block writes to telclaude source directories in sensitive path checks.

## [0.5.2] - 2026-01-18

### Added

- **Telegram reaction context** - Conversations now include context from message reactions
- **Attachment fetch endpoint** - New relay endpoint and `fetch-attachment` CLI command for retrieving provider attachments

### Fixed

- **Docker skills symlink** - Force symlink to prevent path divergence between relay and agent
- **Docker /data writability** - Entrypoint now checks writability before chmod
- **Docker volume protection** - Critical volumes protected from accidental deletion
- **User ID in Docker mode** - SDK now receives user ID correctly via request context
- **External provider noResults** - Skill correctly handles empty results from providers

### Security

- **Gitleaks pre-commit hooks** - Added hooks to catch secrets before commit
- **Strengthened .gitignore** - Additional patterns to prevent secret leaks

## [0.5.1] - 2026-01-11

### Added

- **GitHub CLI in Docker** - Added `gh` command for issue/PR management from within container

## [0.5.0] - 2026-01-11

### Added

- **External provider support** - Skills can now integrate with external services (sidecars) that return structured data with attachments
- **Document detection for media auto-send** - Files in `/documents/` directory are automatically sent via Telegram as documents (preserves files without compression)

### Fixed

- **Firewall DROP-all rule ordering** - Ensures DROP rule stays at end of chain after dynamic rule additions

## [0.4.1] - 2026-01-02

### Fixed

- **Streaming drops tail content** - Flushed content from redactor now appended to streamer, fixing incomplete/empty responses for short messages
- **Voice-only responses show false error** - Voice responses now show "🎤" indicator instead of error message
- **Secret filter bypass in fallback** - Fallback redactor now receives custom secretFilter config
- **Duplicate typing indicators** - Outer typing timer now only runs when streaming is disabled
- **Inline keyboards too noisy** - Changed `showInlineKeyboard` default to `false`
- **Streaming disabled by default** - Typing indicator is sufficient; streaming can be re-enabled in config

## [0.4.0] - 2025-12-27

### Added

- **Quickstart command** - `telclaude quickstart` for easy first-time setup with minimal configuration
- **Streaming responses** - Real-time message updates using Telegram editMessageText with debouncing
- **Inline keyboards** - Copy, expand, and regenerate buttons on responses (disabled by default)

### Changed

- **Security architecture**: Single isolation boundary by mode (native relay process or Docker container + firewall in Docker mode)
  - Local isolation blocks RFC1918/metadata endpoints
  - WebFetch/WebSearch are filtered by PreToolUse hooks + `canUseTool` allowlists
- Docker firewall (`init-firewall.sh`) now matches the allowlist (added OpenAI, more package registries, documentation sites)
- Docker firewall explicitly blocks metadata endpoints and RFC1918 before allowing whitelisted domains
- User ID for rate limiting now passed via system prompt to avoid race conditions in concurrent requests

### Fixed

- Fixed runtime hang when using a custom environment with isolation enabled.
- Fixed command injection vulnerability in git-proxy-init (use execFileSync with argument arrays)
- Fixed SSRF vulnerability in git-proxy (added host allowlist, only github.com allowed)
- Fixed TOCTOU race condition in quickstart config file creation (atomic write pattern)
- Image generation now works correctly through Claude's Bash tool with the OpenAI domain allowlisted.
- WebFetch/WebSearch network isolation now enforced via hooks/allowlists in all modes

## [0.3.0] - 2025-12-17

### Changed

- **Breaking**: Minimum Node.js version is 20+ (LTS)
- Simplified CI workflows with tag-based action versions (maintainability over SHA pinning)

### Added

- CodeQL workflow for static security analysis (SAST)
- Acknowledgments section crediting Clawdis as inspiration

### Fixed

- Gitleaks workflow now works on pull requests (added GITHUB_TOKEN)
- Release workflow extracts notes correctly (replaced non-existent action with inline awk)

### Removed

- OpenSSF Scorecard workflow (verification issues, maintenance burden outweighed benefits)

## [0.2.0] - 2025-12-17

### Added

- CLI command: `totp-disable <user-id>`
- Comprehensive README with Mermaid architecture diagrams
- CONTRIBUTING.md with contributor guidelines
- SECURITY.md with security policy and threat model
- CODE_OF_CONDUCT.md (Contributor Covenant v2.1)
- GitHub issue templates (bug report, feature request)
- GitHub PR template
- Dependabot configuration for automated dependency updates

### Changed

- Updated package.json with comprehensive metadata and keywords
- `TELCLAUDE_NETWORK_MODE=open|permissive` now enables broad egress (non-private) via sandboxAskCallback (metadata + private networks still blocked)
- Claude Code sandbox policy is passed per SDK invocation via `--settings` (no writes to `~/.claude`)

### Fixed

- CLI commands now exit cleanly (no module-import timers keeping the event loop alive)
- Telegram `/setup-2fa` and `/skip-totp` instructions now include the required `totp-setup <user-id>` usage
- Sandbox metadata denylist cleaned up (removed invalid patterns / duplicates) and tier sandbox configs are cached to avoid repeated Linux glob expansion work

## [0.1.0] - 2025-12-02

### Added

- Initial release
- Telegram Bot API integration via grammY
- Claude Agent SDK integration with V2 session pooling
- Security Observer with fast-path regex and LLM analysis
- Three-tier permission system (READ_ONLY, WRITE_LOCAL, FULL_ACCESS)
- OS-level sandbox (Seatbelt on macOS, bubblewrap on Linux)
- Rate limiting (global, per-user, per-tier)
- Identity linking with out-of-band verification
- Command approval system for risky operations
- TOTP 2FA daemon with OS keychain storage
- SQLite-backed persistent state
- Audit logging
- CLI commands: relay, send, status, doctor, link, totp-daemon
- Claude skills: security-gate, telegram-reply

### Security

- Mandatory OS-level sandboxing
- Defense-in-depth security architecture
- Credential isolation via TOTP daemon
- Rate limiting fails closed

[Unreleased]: https://github.com/avivsinai/telclaude/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/avivsinai/telclaude/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/avivsinai/telclaude/compare/v0.7.2...v0.8.0
[0.6.2]: https://github.com/avivsinai/telclaude/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/avivsinai/telclaude/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/avivsinai/telclaude/compare/v0.5.5...v0.6.0
[0.5.5]: https://github.com/avivsinai/telclaude/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/avivsinai/telclaude/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/avivsinai/telclaude/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/avivsinai/telclaude/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/avivsinai/telclaude/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/avivsinai/telclaude/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/avivsinai/telclaude/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/avivsinai/telclaude/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/avivsinai/telclaude/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/avivsinai/telclaude/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/avivsinai/telclaude/releases/tag/v0.1.0
