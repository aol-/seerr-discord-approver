# Seerr Discord Approver

Lightweight, self-hosted Discord Gateway bot and webhook receiver for interactive **Seerr** request approvals and **45-day unwatched media** cleanup.

## Features

- **Interactive Request Approvals (`MEDIA_PENDING`):** Receives Seerr webhook events and posts rich embeds with **Approve**, **Season N Only** (for multi-season TV requests), and **Deny** buttons.
- **Interactive 45-Day Unwatched Review:** Works alongside [`seerr-watch-auditor`](https://github.com/aol-/seerr-watch-auditor) to post **Keep** and **Purge** (2-step confirmation) buttons that delete files via Radarr/Sonarr and clear Seerr media entries.
- **Stateless Buttons:** Button actions are encoded in `custom_id`, so buttons remain functional across container and host reboots.
- **Owner-Locked:** Every button and slash command verifies `interaction.user.id` against `DISCORD_OWNER_IDS`.
- **Slash Commands:** `/pending`, `/stale [count]`, and `/audit`.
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
