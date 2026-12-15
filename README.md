# Seerr Discord Approver (`v1.3.0`)

Lightweight, self-hosted Discord Gateway bot and webhook receiver for interactive **Seerr** request approvals and Discord-localized unwatched media alerts & cleanup with permanent watchlist blocklisting.

## Features

- **Interactive Request Approvals (`MEDIA_PENDING`):** Receives Seerr webhook events and posts rich embeds with **Approve**, **Season N Only** (for multi-season TV requests), **Deny**, and **Deny & Block** (declines, cancels queued downloads, adds Arr import-list exclusion, and blocklists in Seerr so Plex Watchlist Sync cannot re-request it).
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

1. Copy `.env.example` to `.env` and fill in your Discord Bot Token, Guild ID, Channel ID, Owner User ID(s), and a random `WEBHOOK_SECRET`.
2. Adjust volume mounts in `docker-compose.example.yml` and run:
   ```bash
   docker compose up -d --build
   ```
3. In **Seerr → Settings → Notifications → Webhook**:
   - Enable the webhook agent and set **Webhook URL** to `http://seerr-discord-approver:8088/webhook/seerr`
   - Set **Authorization Header** to `Bearer <your-WEBHOOK_SECRET>`
   - Enable **Request Pending Approval** (`MEDIA_PENDING`)

## License

GPL-3.0-or-later (see `LICENSE`).
