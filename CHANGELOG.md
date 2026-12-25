# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

