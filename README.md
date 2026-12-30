# Seerr Discord Approver (`v1.5.0`)

Lightweight, self-hosted Discord Gateway bot and webhook receiver for interactive **Seerr** request approvals (with 4K UHD vs Standard profile routing) and Discord-localized unwatched media alerts & cleanup with permanent watchlist blocklisting.

## Features

- **Interactive Request Approvals (`POST /webhook` & `POST /webhook/seerr`):** Receives Seerr `MEDIA_PENDING` webhook events with constant-time secret validation (`Authorization: Bearer <secret>` or `X-Webhook-Secret`) and posts rich embeds with **Approve**, **Season N Only** (for multi-season TV requests), **Deny**, and **Deny & Block** (declines, cancels queued downloads, adds Arr import-list exclusion, and blocklists in Seerr so Plex Watchlist Sync cannot re-request it).
- **4K UHD vs Standard Profile Routing:** Automatically detects 4K requests (`is4k`, `SEERR_4K_PROFILE_IDS`, or 4K/UHD/2160p profile/root-folder hints), highlights them with a dedicated purple `[4K UHD]` embed badge and Quality Profile field, and optionally routes them to `DISCORD_4K_CHANNEL_ID` (falling back to `DISCORD_CHANNEL_ID`).
- **Webhook Deduplication Cache:** Bounded TTL cache (`WEBHOOK_DEDUP_TTL_SECONDS`, `WEBHOOK_DEDUP_MAX_ENTRIES`) prevents duplicate Seerr/auditor webhook retries across `/webhook`, `/webhook/seerr`, `/webhook/stale`, and `/webhook/warn` from double-posting cards to Discord.
- **Readiness & Health Endpoints (`GET /healthz` & `GET /health`):** Reports Discord Gateway readiness (`200` when ready, `503` while connecting), version, `uptime_seconds`, dedup cache size, audit log status, and zero-secret runtime counters (`webhooks_received`, `webhooks_deduped`, `routed_4k`, `routed_standard`).
- **Offline Webhook Replay Simulator (`--replay-webhook`):** Debug Seerr, stale, and warn webhook payloads locally from a JSON file or stdin (`-`) with zero live Discord or Seerr network calls — validates payload parsing, evaluates 4K UHD vs Standard channel/profile routing, computes the exact dedup key, and renders the exact Discord embed & button preview (human-readable or `--json`).
- **Structured Request Audit Logging:** Emits sanitized newline-delimited JSON (`approver_audit.jsonl` or `AUDIT_LOG_PATH`) for webhook receipts, auth failures, deduplicated retries, posted cards, and owner button decisions while automatically redacting secret/token fields.
- **Localized Day-90 Unwatched Warning Digests (`POST /webhook/warn`):** Receives grouped Day-90 heads-up digests and manual unwatched notices from [`seerr-watch-auditor`](https://github.com/aol-/seerr-watch-auditor) and posts them directly into the configured Discord channel (no user emails sent).
- **Interactive Day-120 Unwatched Review & Permanent Purge (`POST /webhook/stale`):** Works alongside [`seerr-watch-auditor`](https://github.com/aol-/seerr-watch-auditor) to post **Keep** and **Purge** (2-step **Confirm Purge & Blocklist**) buttons that:
  1. Cancel active/queued downloads in Sonarr/Radarr (with `removeFromClient=true`) and sweep matching SABnzbd queue items before deleting so already-queued grabs never finish downloading afterward (automatically resolves unredacted SABnzbd API keys from mounted Radarr/Sonarr SQLite DBs, `sabnzbd.ini`, or optional `SABNZBD_URL`/`SABNZBD_API_KEY` env overrides, avoiding Sonarr v4 / Radarr v5 `/api/v3/downloadclient` masked `"********"` keys).
  2. Delete files via Radarr/Sonarr with permanent import-list exclusions (`addImportExclusion=true` / `addImportListExclusion=true` + idempotent exclusion fallback).
  3. Clear the Seerr media entry and immediately add the TMDB ID to Seerr's `blocklist` (`POST /api/v1/blocklist`, with `/api/v1/blacklist` fallback) so no user's Plex Watchlist can automatically re-request purged media.
- **Stateless Buttons:** Button actions are encoded in `custom_id`, so buttons remain functional across container and host reboots.
- **Owner-Locked:** Every button and slash command verifies `interaction.user.id` against `DISCORD_OWNER_IDS`.
- **Slash Commands:** `/pending`, `/stale [count]`, `/audit`, and `/unblock <movie|tv> <tmdb_id>`.
- **Zero Privileged Intents:** Connects with `discord.Intents.none()`.

## Quick Start

1. Copy `.env.example` to `.env` and fill in your Discord Bot Token, Guild ID, Channel ID, Owner User ID(s), and a random `WEBHOOK_SECRET` (plus optional `DISCORD_4K_CHANNEL_ID` / `SEERR_4K_PROFILE_IDS`).
2. Adjust volume mounts in `docker-compose.example.yml` and run:
   ```bash
   docker compose up -d --build
   ```
3. In **Seerr → Settings → Notifications → Webhook**:
   - Enable the webhook agent and set **Webhook URL** to `http://seerr-discord-approver:8088/webhook/seerr` (or `/webhook`)
   - Set **Authorization Header** to `Bearer <your-WEBHOOK_SECRET>`
   - Enable **Request Pending Approval** (`MEDIA_PENDING`)

## Offline Webhook Replay & Debugging

Test webhook parsing, 4K vs Standard routing, dedup keys, and Discord embed rendering offline without connecting to Discord or Seerr:

```bash
# Replay a Seerr MEDIA_PENDING JSON fixture (4K or Standard routing preview)
python3 bot.py --replay-webhook payload.json --endpoint /webhook/seerr --json

# Pipe a /webhook/warn or /webhook/stale payload via stdin
cat warn_payload.json | python3 bot.py --replay-webhook - --endpoint /webhook/warn --json
cat stale_payload.json | python3 bot.py --replay-webhook - --endpoint /webhook/stale
```

## Running Tests

```bash
python3 -W error -m unittest discover -s tests -v
```

## License

GPL-3.0-or-later (see `LICENSE`).
