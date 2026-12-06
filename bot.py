"""
Seerr Discord Approver (GPL-3.0-or-later)

Lightweight Discord Gateway bot + internal aiohttp webhook receiver for:
1. Interactive Seerr request approvals (Approve / Season N Only / Deny)
2. Interactive 45-day unwatched media review (Keep / 2-step Confirm Purge)
3. Guild slash commands (/pending, /stale, /audit)

All interactive buttons are stateless (encoded in custom_id) and strictly locked
to DISCORD_OWNER_IDS.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import os
import re
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web
import discord
from discord import app_commands

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("seerr-discord-approver")


def _env_int(name: str, default: int = 0) -> int:
    val = os.environ.get(name, "").strip()
    return int(val) if val else default


def _parse_owner_ids() -> set[int]:
    raw = os.environ.get("DISCORD_OWNER_IDS") or os.environ.get("DISCORD_OWNER_ID") or ""
    out: set[int] = set()
    for part in raw.split(","):
        p = part.strip()
        if p.isdigit():
            out.add(int(p))
    return out


DISCORD_BOT_TOKEN = os.environ.get("DISCORD_BOT_TOKEN", "").strip()
DISCORD_GUILD_ID = _env_int("DISCORD_GUILD_ID")
DISCORD_CHANNEL_ID = _env_int("DISCORD_CHANNEL_ID")
OWNER_IDS = _parse_owner_ids()
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "").strip()
HTTP_PORT = _env_int("HTTP_PORT", 8088)

SEERR_URL = os.environ.get("SEERR_URL", "http://seerr:5055").rstrip("/")
SEERR_PUBLIC_URL = os.environ.get("SEERR_PUBLIC_URL", "").rstrip("/")
RADARR_URL = os.environ.get("RADARR_URL", "http://radarr:7878").rstrip("/")
SONARR_URL = os.environ.get("SONARR_URL", "http://sonarr:8989").rstrip("/")

SEERR_CONFIG = os.environ.get("SEERR_CONFIG", "/seerr-config/settings.json")
RADARR_CONFIG = os.environ.get("RADARR_CONFIG", "/radarr-config/config.xml")
SONARR_CONFIG = os.environ.get("SONARR_CONFIG", "/sonarr-config/config.xml")
AUDITOR_DATA_DIR = Path(os.environ.get("AUDITOR_DATA_DIR", "/auditor"))
WARN_DAYS = _env_int("WARN_DAYS", 90)
PURGE_DAYS = _env_int("PURGE_DAYS", 120)


def get_seerr_api_key() -> str:
    env_k = os.environ.get("SEERR_API_KEY", "").strip()
    if env_k:
        return env_k
    p = Path(SEERR_CONFIG)
    if p.exists():
        data = json.loads(p.read_text(encoding="utf-8"))
        return str(data.get("main", {}).get("apiKey") or "").strip()
    return ""


def get_xml_api_key(env_name: str, cfg_path: str) -> str:
    env_k = os.environ.get(env_name, "").strip()
    if env_k:
        return env_k
    p = Path(cfg_path)
    if p.exists():
        m = re.search(r"<ApiKey>([^<]+)</ApiKey>", p.read_text(encoding="utf-8", errors="ignore"))
        if m:
            return m.group(1).strip()
    return ""


def now_utc_str() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def now_iso_str() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def is_owner(user_id: int) -> bool:
    return user_id in OWNER_IDS


def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        log.warning("Failed reading %s: %s", path, exc)
        return default


def _save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(path)


async def api_request(
    session: aiohttp.ClientSession,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
) -> tuple[int, Any]:
    async with session.request(method, url, headers=headers, json=json_body, timeout=aiohttp.ClientTimeout(total=20)) as resp:
        text = await resp.text()
        try:
            body = json.loads(text) if text else {}
        except Exception:
            body = text
        return resp.status, body


def build_request_view(request_id: int, media_type: str, seasons: list[int]) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(
        discord.ui.Button(
            label="Approve",
            emoji="✅",
            style=discord.ButtonStyle.success,
            custom_id=f"seerr:approve:{request_id}",
        )
    )
    if media_type == "tv" and len(seasons) >= 2:
        first_season = min(seasons)
        view.add_item(
            discord.ui.Button(
                label=f"Season {first_season} Only",
                emoji="1️⃣",
                style=discord.ButtonStyle.primary,
                custom_id=f"seerr:s1:{request_id}:{first_season}",
            )
        )
    view.add_item(
        discord.ui.Button(
            label="Deny",
            emoji="❌",
            style=discord.ButtonStyle.danger,
            custom_id=f"seerr:decline:{request_id}",
        )
    )
    return view


def build_stale_view(media_id: int) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(
        discord.ui.Button(
            label="Keep",
            emoji="✅",
            style=discord.ButtonStyle.success,
            custom_id=f"audit:keep:{media_id}",
        )
    )
    view.add_item(
        discord.ui.Button(
            label="Purge",
            emoji="🗑️",
            style=discord.ButtonStyle.danger,
            custom_id=f"audit:purge_ask:{media_id}",
        )
    )
    return view


def build_purge_confirm_view(media_id: int) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(
        discord.ui.Button(
            label="Confirm Purge (Deletes Files)",
            emoji="⚠️",
            style=discord.ButtonStyle.danger,
            custom_id=f"audit:purge_confirm:{media_id}",
        )
    )
    view.add_item(
        discord.ui.Button(
            label="Cancel",
            emoji="↩️",
            style=discord.ButtonStyle.secondary,
            custom_id=f"audit:purge_cancel:{media_id}",
        )
    )
    return view


def build_request_embed(
    request_id: int,
    media_type: str,
    title: str,
    year: str,
    requester: str,
    overview: str,
    poster_path: str | None,
    requested_seasons: list[int],
    total_seasons: int | None,
    tmdb_id: int | None,
) -> discord.Embed:
    display_title = f"{title} ({year})" if year else title
    kind_label = "TV Show" if media_type == "tv" else "Movie"
    url = f"{SEERR_PUBLIC_URL}/{media_type}/{tmdb_id}" if (SEERR_PUBLIC_URL and tmdb_id) else None

    embed = discord.Embed(
        title=f"📥 New {kind_label} Request: {display_title}"[:256],
        description=(overview[:350] + "...") if len(overview) > 350 else (overview or "Pending owner approval."),
        color=0xF39C12,
        url=url,
        timestamp=dt.datetime.now(dt.timezone.utc),
    )
    embed.add_field(name="Requested By", value=requester or "unknown", inline=True)
    embed.add_field(name="Request ID", value=f"`#{request_id}`", inline=True)
    if media_type == "tv":
        req_str = ", ".join(str(s) for s in requested_seasons) if requested_seasons else "All / unspecified"
        total_str = f" (of {total_seasons} total)" if total_seasons else ""
        warn = " ⚠️ **Multi-season**" if len(requested_seasons) >= 2 else ""
        embed.add_field(name="Seasons", value=f"{req_str}{total_str}{warn}", inline=False)
    if poster_path:
        if poster_path.startswith("http"):
            embed.set_thumbnail(url=poster_path)
        else:
            embed.set_thumbnail(url=f"https://image.tmdb.org/t/p/w300{poster_path}")
    embed.set_footer(text="Seerr Approver • Owner action required")
    return embed


def build_stale_embed(item: dict[str, Any]) -> discord.Embed:
    title = str(item.get("title") or f"media:{item.get('media_id')}")
    year = str(item.get("year") or "")
    display_title = f"{title} ({year})" if year else title
    media_id = int(item["media_id"])
    size_gb = float(item.get("size_gb") or 0.0)
    days_avail = float(item.get("days_available") or 0.0)
    plays = int(item.get("total_plays") or 0)
    req_plays = int(item.get("requester_plays") or 0)
    requester = str(item.get("requester") or "unknown")
    warn_days = int(item.get("warn_days") or WARN_DAYS)
    purge_days = int(item.get("purge_days") or PURGE_DAYS)
    warned = str(item.get("warned_at") or item.get("warned_30d_at") or "").strip() or "Not sent"
    mtype = str(item.get("media_type") or "media").upper()

    embed = discord.Embed(
        title=f"🧹 {purge_days}-Day Unwatched Review: {display_title}"[:256],
        description=(
            f"Requested media has been unwatched for **≥{purge_days} days** and is taking **{size_gb:.2f} GB** on disk.\n"
            f"Choose **Keep** to exclude from future alerts or **Purge** to delete files via Radarr/Sonarr."
        ),
        color=0xE67E22,
        timestamp=dt.datetime.now(dt.timezone.utc),
    )
    embed.add_field(name="Type / ID", value=f"{mtype} (`media:{media_id}`)", inline=True)
    embed.add_field(name="Disk Size", value=f"**{size_gb:.2f} GB**", inline=True)
    embed.add_field(name="Days Available", value=f"{days_avail:.0f} days", inline=True)
    embed.add_field(name="Requester", value=requester, inline=True)
    embed.add_field(name="Plays (Req / All)", value=f"{req_plays} / {plays}", inline=True)
    embed.add_field(name=f"{warn_days}-Day Email", value=warned, inline=True)
    embed.set_footer(text="Seerr Watch Auditor • Keep or Purge")
    return embed


class SeerrApproverBot(discord.Client):
    def __init__(self) -> None:
        super().__init__(intents=discord.Intents.none())
        self.tree = app_commands.CommandTree(self)
        self.http_session: aiohttp.ClientSession | None = None
        self.web_runner: web.AppRunner | None = None
        self.state_lock = asyncio.Lock()

    async def setup_hook(self) -> None:
        self.http_session = aiohttp.ClientSession()
        self._register_commands()
        if DISCORD_GUILD_ID:
            guild_obj = discord.Object(id=DISCORD_GUILD_ID)
            self.tree.copy_global_to(guild=guild_obj)
            synced = await self.tree.sync(guild=guild_obj)
            log.info("Synced %d guild slash command(s) to %s", len(synced), DISCORD_GUILD_ID)
        await self._start_web_server()

    async def close(self) -> None:
        if self.web_runner:
            await self.web_runner.cleanup()
        if self.http_session:
            await self.http_session.close()
        await super().close()

    async def on_ready(self) -> None:
        log.info("Logged in as %s (id=%s)", self.user, self.user.id if self.user else None)

    async def get_channel_target(self) -> discord.abc.Messageable | None:
        ch = self.get_channel(DISCORD_CHANNEL_ID)
        if ch is None:
            ch = await self.fetch_channel(DISCORD_CHANNEL_ID)
        return ch  # type: ignore[return-value]

    async def fetch_seerr_request_details(self, request_id: int) -> dict[str, Any]:
        assert self.http_session is not None
        headers = {"X-Api-Key": get_seerr_api_key()}
        st, req_data = await api_request(self.http_session, "GET", f"{SEERR_URL}/api/v1/request/{request_id}", headers)
        if st != 200 or not isinstance(req_data, dict):
            raise RuntimeError(f"Seerr GET /request/{request_id} returned HTTP {st}")
        media = req_data.get("media") or {}
        mtype = str(req_data.get("type") or media.get("mediaType") or "movie")
        tmdb_id = media.get("tmdbId")
        details: dict[str, Any] = {}
        if tmdb_id:
            dst, dbody = await api_request(self.http_session, "GET", f"{SEERR_URL}/api/v1/{mtype}/{tmdb_id}", headers)
            if dst == 200 and isinstance(dbody, dict):
                details = dbody

        title = details.get("title") or details.get("name") or f"{mtype.upper()} #{tmdb_id or request_id}"
        date_str = str(details.get("releaseDate") or details.get("firstAirDate") or "")
        year = date_str[:4] if len(date_str) >= 4 else ""
        req_by = req_data.get("requestedBy") or {}
        requester = req_by.get("plexUsername") or req_by.get("displayName") or req_by.get("username") or req_by.get("email") or "unknown"
        seasons = [int(s["seasonNumber"]) for s in (req_data.get("seasons") or []) if s.get("seasonNumber") is not None]
        total_seasons = details.get("numberOfSeasons")
        return {
            "request_id": request_id,
            "media_type": mtype,
            "tmdb_id": tmdb_id,
            "title": title,
            "year": year,
            "requester": requester,
            "overview": str(details.get("overview") or ""),
            "poster_path": details.get("posterPath"),
            "seasons": seasons,
            "total_seasons": total_seasons,
            "status": req_data.get("status"),
        }

    async def post_pending_request(self, info: dict[str, Any], channel: discord.abc.Messageable | None = None) -> discord.Message:
        target = channel or await self.get_channel_target()
        embed = build_request_embed(
            request_id=int(info["request_id"]),
            media_type=str(info["media_type"]),
            title=str(info["title"]),
            year=str(info["year"]),
            requester=str(info["requester"]),
            overview=str(info["overview"]),
            poster_path=info.get("poster_path"),
            requested_seasons=list(info.get("seasons") or []),
            total_seasons=info.get("total_seasons"),
            tmdb_id=info.get("tmdb_id"),
        )
        view = build_request_view(int(info["request_id"]), str(info["media_type"]), list(info.get("seasons") or []))
        return await target.send(embed=embed, view=view)

    async def post_stale_item(self, item: dict[str, Any], channel: discord.abc.Messageable | None = None) -> discord.Message:
        target = channel or await self.get_channel_target()
        embed = build_stale_embed(item)
        view = build_stale_view(int(item["media_id"]))
        return await target.send(embed=embed, view=view)

    async def _update_auditor_state(self, media_id: int, updates: dict[str, Any], remove_from_stale: bool = False) -> None:
        async with self.state_lock:
            state_path = AUDITOR_DATA_DIR / "state.json"
            state = _load_json(state_path, {})
            entry = state.setdefault(str(media_id), {})
            entry.update(updates)
            _save_json(state_path, state)

            log_path = AUDITOR_DATA_DIR / "request_log.json"
            if log_path.exists():
                rows = _load_json(log_path, [])
                changed = False
                for r in rows:
                    if int(r.get("media_id", -1)) == media_id:
                        r.update(updates)
                        changed = True
                if changed:
                    _save_json(log_path, rows)

            if remove_from_stale:
                stale_path = AUDITOR_DATA_DIR / "stale_review_queue.json"
                if stale_path.exists():
                    srows = [sr for sr in _load_json(stale_path, []) if int(sr.get("media_id", -1)) != media_id]
                    _save_json(stale_path, srows)

    def _lookup_media_item(self, media_id: int) -> dict[str, Any] | None:
        for fname in ("stale_review_queue.json", "request_log.json"):
            rows = _load_json(AUDITOR_DATA_DIR / fname, [])
            for r in rows:
                if int(r.get("media_id", -1)) == media_id:
                    return r
        return None

    async def on_interaction(self, interaction: discord.Interaction) -> None:
        if interaction.type != discord.InteractionType.component:
            return
        custom_id = str((interaction.data or {}).get("custom_id") or "")
        if not (custom_id.startswith("seerr:") or custom_id.startswith("audit:")):
            return

        if not is_owner(interaction.user.id):
            await interaction.response.send_message("⛔ Only the server owner can perform this action.", ephemeral=True)
            return

        parts = custom_id.split(":")
        try:
            if parts[0] == "seerr":
                await self._handle_seerr_button(interaction, parts)
            elif parts[0] == "audit":
                await self._handle_audit_button(interaction, parts)
        except Exception as exc:
            log.exception("Button %s failed: %s", custom_id, exc)
            msg = f"⚠️ Action failed: {exc}"
            if interaction.response.is_done():
                await interaction.followup.send(msg, ephemeral=True)
            else:
                await interaction.response.send_message(msg, ephemeral=True)

    async def _handle_seerr_button(self, interaction: discord.Interaction, parts: list[str]) -> None:
        assert self.http_session is not None
        action = parts[1]
        request_id = int(parts[2])
        headers = {"X-Api-Key": get_seerr_api_key()}
        await interaction.response.defer()

        if action == "approve":
            st, body = await api_request(self.http_session, "POST", f"{SEERR_URL}/api/v1/request/{request_id}/approve", headers)
            status_text = f"✅ Approved by {interaction.user.mention} at {now_utc_str()}"
            color = 0x2ECC71
        elif action == "s1":
            season_num = int(parts[3])
            st_u, body_u = await api_request(
                self.http_session,
                "PUT",
                f"{SEERR_URL}/api/v1/request/{request_id}",
                headers,
                {"mediaType": "tv", "seasons": [season_num]},
            )
            if st_u not in (200, 201):
                raise RuntimeError(f"Seerr season update HTTP {st_u}: {body_u}")
            st, body = await api_request(self.http_session, "POST", f"{SEERR_URL}/api/v1/request/{request_id}/approve", headers)
            status_text = f"✅ Approved (Season {season_num} Only) by {interaction.user.mention} at {now_utc_str()}"
            color = 0x2ECC71
        elif action == "decline":
            st, body = await api_request(self.http_session, "POST", f"{SEERR_URL}/api/v1/request/{request_id}/decline", headers)
            status_text = f"❌ Denied by {interaction.user.mention} at {now_utc_str()}"
            color = 0xE74C3C
        else:
            raise RuntimeError(f"Unknown action: {action}")

        if st not in (200, 201, 204):
            if st in (404, 409):
                status_text = f"ℹ️ Request `#{request_id}` was already handled in Seerr (HTTP {st})."
                color = 0x95A5A6
            else:
                raise RuntimeError(f"Seerr API HTTP {st}: {body}")

        embed = interaction.message.embeds[0].copy() if (interaction.message and interaction.message.embeds) else discord.Embed()
        embed.color = color
        embed.add_field(name="Decision", value=status_text, inline=False)
        await interaction.message.edit(embed=embed, view=None)

    async def _handle_audit_button(self, interaction: discord.Interaction, parts: list[str]) -> None:
        assert self.http_session is not None
        action = parts[1]
        media_id = int(parts[2])

        if action == "purge_ask":
            await interaction.response.edit_message(view=build_purge_confirm_view(media_id))
            return
        if action == "purge_cancel":
            await interaction.response.edit_message(view=build_stale_view(media_id))
            return

        await interaction.response.defer()
        if action == "keep":
            await self._update_auditor_state(
                media_id,
                {"kept_at": now_iso_str(), "kept_by": str(interaction.user)},
                remove_from_stale=True,
            )
            embed = interaction.message.embeds[0].copy() if (interaction.message and interaction.message.embeds) else discord.Embed()
            embed.color = 0x3498DB
            embed.add_field(name="Decision", value=f"✅ Kept by {interaction.user.mention} at {now_utc_str()} (excluded from future alerts)", inline=False)
            await interaction.message.edit(embed=embed, view=None)
            return

        if action == "purge_confirm":
            item = self._lookup_media_item(media_id)
            if not item:
                raise RuntimeError(f"media:{media_id} not found in auditor state")
            arr_id = item.get("arr_id")
            mtype = str(item.get("media_type") or "movie")
            size_gb = float(item.get("size_gb") or 0.0)

            if arr_id:
                if mtype == "movie":
                    rkey = get_xml_api_key("RADARR_API_KEY", RADARR_CONFIG)
                    st, body = await api_request(
                        self.http_session,
                        "DELETE",
                        f"{RADARR_URL}/api/v3/movie/{arr_id}?deleteFiles=true",
                        {"X-Api-Key": rkey},
                    )
                    if st not in (200, 204, 404):
                        raise RuntimeError(f"Radarr DELETE HTTP {st}: {body}")
                else:
                    skey = get_xml_api_key("SONARR_API_KEY", SONARR_CONFIG)
                    st, body = await api_request(
                        self.http_session,
                        "DELETE",
                        f"{SONARR_URL}/api/v3/series/{arr_id}?deleteFiles=true",
                        {"X-Api-Key": skey},
                    )
                    if st not in (200, 204, 404):
                        raise RuntimeError(f"Sonarr DELETE HTTP {st}: {body}")

            s_st, s_body = await api_request(
                self.http_session,
                "DELETE",
                f"{SEERR_URL}/api/v1/media/{media_id}",
                {"X-Api-Key": get_seerr_api_key()},
            )
            if s_st not in (200, 204, 404):
                log.warning("Seerr media %s delete returned HTTP %s: %s", media_id, s_st, s_body)

            await self._update_auditor_state(
                media_id,
                {"deleted_at": now_iso_str(), "deleted_by": str(interaction.user)},
                remove_from_stale=True,
            )
            embed = interaction.message.embeds[0].copy() if (interaction.message and interaction.message.embeds) else discord.Embed()
            embed.color = 0x992D22
            embed.add_field(
                name="Decision",
                value=f"🗑️ Purged by {interaction.user.mention} at {now_utc_str()} — reclaimed **{size_gb:.2f} GB**",
                inline=False,
            )
            await interaction.message.edit(embed=embed, view=None)

    def _register_commands(self) -> None:
        @self.tree.command(name="pending", description="Post interactive Approve/Deny cards for pending Seerr requests")
        async def cmd_pending(interaction: discord.Interaction) -> None:
            if not is_owner(interaction.user.id):
                await interaction.response.send_message("⛔ Owner only.", ephemeral=True)
                return
            await interaction.response.defer(ephemeral=True)
            assert self.http_session is not None
            st, body = await api_request(
                self.http_session,
                "GET",
                f"{SEERR_URL}/api/v1/request?take=20&filter=pending",
                {"X-Api-Key": get_seerr_api_key()},
            )
            if st != 200 or not isinstance(body, dict):
                await interaction.followup.send(f"Failed fetching Seerr requests (HTTP {st}).", ephemeral=True)
                return
            results = body.get("results") or []
            if not results:
                await interaction.followup.send("No pending Seerr requests right now.", ephemeral=True)
                return
            posted = 0
            for r in results:
                info = await self.fetch_seerr_request_details(int(r["id"]))
                await self.post_pending_request(info)
                posted += 1
            await interaction.followup.send(f"Posted {posted} pending request card(s).", ephemeral=True)

        @self.tree.command(name="stale", description="Post interactive Keep/Purge cards for top unwatched items")
        @app_commands.describe(count="Number of items to post (1-10)")
        async def cmd_stale(interaction: discord.Interaction, count: app_commands.Range[int, 1, 10] = 5) -> None:
            if not is_owner(interaction.user.id):
                await interaction.response.send_message("⛔ Owner only.", ephemeral=True)
                return
            await interaction.response.defer(ephemeral=True)
            stale = _load_json(AUDITOR_DATA_DIR / "stale_review_queue.json", [])
            state = _load_json(AUDITOR_DATA_DIR / "state.json", {})
            meta = _load_json(AUDITOR_DATA_DIR / "audit_meta.json", {})
            candidates = [
                x for x in stale
                if not state.get(str(x["media_id"]), {}).get("kept_at")
                and not state.get(str(x["media_id"]), {}).get("deleted_at")
            ][:count]
            if not candidates:
                await interaction.followup.send("No unwatched items awaiting purge review.", ephemeral=True)
                return
            posted = 0
            for item in candidates:
                mid = int(item["media_id"])
                merged = dict(item)
                merged.setdefault("warn_days", meta.get("warn_days", WARN_DAYS))
                merged.setdefault("purge_days", meta.get("purge_days", PURGE_DAYS))
                st_entry = state.get(str(mid), {})
                if st_entry.get("warned_at") or st_entry.get("warned_30d_at"):
                    merged["warned_at"] = st_entry.get("warned_at") or st_entry.get("warned_30d_at")
                msg = await self.post_stale_item(merged)
                await self._update_auditor_state(mid, {"day45_posted_at": now_iso_str(), "day45_message_id": str(msg.id)})
                posted += 1
            await interaction.followup.send(f"Posted {posted} Keep/Purge review card(s).", ephemeral=True)

        @self.tree.command(name="audit", description="Show unwatched auditor summary")
        async def cmd_audit(interaction: discord.Interaction) -> None:
            if not is_owner(interaction.user.id):
                await interaction.response.send_message("⛔ Owner only.", ephemeral=True)
                return
            stale = _load_json(AUDITOR_DATA_DIR / "stale_review_queue.json", [])
            state = _load_json(AUDITOR_DATA_DIR / "state.json", {})
            meta = _load_json(AUDITOR_DATA_DIR / "audit_meta.json", {})
            warn_days = int(meta.get("warn_days") or WARN_DAYS)
            purge_days = int(meta.get("purge_days") or PURGE_DAYS)
            warn_q = _load_json(AUDITOR_DATA_DIR / "warn_queue.json", None)
            if warn_q is None:
                warn_q = _load_json(AUDITOR_DATA_DIR / "day30_warn_queue.json", [])
            active_stale = [
                x for x in stale
                if not state.get(str(x["media_id"]), {}).get("kept_at")
                and not state.get(str(x["media_id"]), {}).get("deleted_at")
            ]
            total_gb = sum(float(x.get("size_gb") or 0.0) for x in active_stale)
            kept_cnt = sum(1 for v in state.values() if v.get("kept_at"))
            purged_cnt = sum(1 for v in state.values() if v.get("deleted_at"))
            await interaction.response.send_message(
                f"**{purge_days}-Day Unwatched Queue:** {len(active_stale)} items (**{total_gb:.2f} GB**)\n"
                f"**{warn_days}-Day Email Queue:** {len(warn_q)} items\n"
                f"**Kept:** {kept_cnt} | **Purged:** {purged_cnt}\n"
                f"Run `/stale` to review the next batch with Keep/Purge buttons.",
                ephemeral=True,
            )

    def _auth_ok(self, request: web.Request) -> bool:
        if not WEBHOOK_SECRET:
            return True
        auth = request.headers.get("Authorization", "").strip()
        xsec = request.headers.get("X-Webhook-Secret", "").strip()
        return auth == f"Bearer {WEBHOOK_SECRET}" or auth == WEBHOOK_SECRET or xsec == WEBHOOK_SECRET

    async def _start_web_server(self) -> None:
        app = web.Application()
        app.router.add_get("/health", self._http_health)
        app.router.add_post("/webhook/seerr", self._http_seerr_webhook)
        app.router.add_post("/webhook/stale", self._http_stale_webhook)
        self.web_runner = web.AppRunner(app)
        await self.web_runner.setup()
        site = web.TCPSite(self.web_runner, "0.0.0.0", HTTP_PORT)
        await site.start()
        log.info("Internal HTTP webhook server listening on 0.0.0.0:%s", HTTP_PORT)

    async def _http_health(self, _request: web.Request) -> web.Response:
        if self.is_ready():
            return web.json_response({"ok": True, "discord_ready": True})
        return web.json_response({"ok": False, "discord_ready": False}, status=503)

    async def _http_seerr_webhook(self, request: web.Request) -> web.Response:
        if not self._auth_ok(request):
            return web.json_response({"error": "unauthorized"}, status=401)
        payload = await request.json()
        ntype = str(payload.get("notification_type") or "")
        log.info("Received Seerr webhook notification_type=%s", ntype)
        if ntype == "TEST_NOTIFICATION":
            return web.json_response({"ok": True, "test": True})
        if ntype == "MEDIA_PENDING":
            req_obj = payload.get("request") or {}
            req_id = req_obj.get("request_id") or req_obj.get("id")
            if not req_id:
                return web.json_response({"error": "missing request_id"}, status=400)
            info = await self.fetch_seerr_request_details(int(req_id))
            msg = await self.post_pending_request(info)
            return web.json_response({"ok": True, "request_id": int(req_id), "message_id": str(msg.id)})
        return web.json_response({"ok": True, "ignored": ntype})

    async def _http_stale_webhook(self, request: web.Request) -> web.Response:
        if not self._auth_ok(request):
            return web.json_response({"error": "unauthorized"}, status=401)
        item = await request.json()
        if not item.get("media_id"):
            return web.json_response({"error": "missing media_id"}, status=400)
        msg = await self.post_stale_item(item)
        return web.json_response({"ok": True, "media_id": int(item["media_id"]), "message_id": str(msg.id)})


def main() -> None:
    if not DISCORD_BOT_TOKEN or not DISCORD_CHANNEL_ID or not OWNER_IDS:
        raise SystemExit("DISCORD_BOT_TOKEN, DISCORD_CHANNEL_ID, and DISCORD_OWNER_IDS/DISCORD_OWNER_ID are required.")
    bot = SeerrApproverBot()
    bot.run(DISCORD_BOT_TOKEN, log_handler=None)


if __name__ == "__main__":
    main()
