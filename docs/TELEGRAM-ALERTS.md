# Telegram pilot alerts

The primary watchdog and independent supervisor can deliver directly through
the Telegram Bot API. Delivery uses the existing persistent outbox, bounded
worker and retry schedule. Start with
`config/pilot-alerts.telegram.example.json` for the primary watchdog.

## Enrollment

Create a dedicated bot through the verified Telegram BotFather. Store its
credential in a restricted local file, mode 0600 on Linux or an equivalent
owner-restricted Windows ACL. Use its absolute path as `bot_token_file`.
The recipient opens the bot conversation and presses Start. Verify the bot's
identity and the recipient's private numeric chat ID during setup, then put
that chat ID in `telegram.chat_id`. Keep recipient identifiers and credentials
in the private deployment configuration.

For a supervisor configuration, supply the same `telegram` object alongside
`schema`, `deployment`, `watchdog_database` and `watchdog_config_sha256`.
Deploy the primary and supervisor modules together. The supervisor's credential
and operational independence need separate deployment review.

## Delivery and review

Alerts contain the deployment label, firing/resolved state, fixed reason/check
names, UTC observation time and stable event ID. Link previews are disabled.
The sender uses the fixed HTTPS Telegram API origin and rejects redirects.
It accepts success after Telegram returns the expected chat ID and a valid
message ID. A timeout, rate-limit response, malformed reply or wrong recipient
keeps the alert pending for retry at the next watchdog invocation.

Telegram can accept a message before its HTTP reply reaches the sender. A
subsequent retry can produce another message carrying the same event ID.
Delivery therefore has at-least-once semantics. Receipt by Telegram's API and
actual human receipt are separate qualification steps.

Confirm a harmless test message in the intended chat before using the route
for pilot entry. Routine collection and delivery run as local services.
Review evidence and the state of pending alerts during pilot operation.

The endpoint contract is documented by Telegram.
[Bot creation](https://core.telegram.org/bots/features#botfather),
[message delivery](https://core.telegram.org/bots/api#sendmessage).
