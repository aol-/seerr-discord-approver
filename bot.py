"""
Seerr Discord Approver (GPL-3.0-or-later)

Lightweight Discord Gateway bot + internal aiohttp webhook receiver for:
1. Interactive Seerr request approvals (Approve / Season N Only / Deny / Deny & Block)
2. Interactive unwatched media review (Keep / 2-step Confirm Purge & Blocklist)
3. Permanent deletion pipeline (cancels active Arr/SABnzbd downloads, deletes files with
   Radarr/Sonarr import-list exclusion, clears Seerr media, and blocklists against Plex Watchlist sync)
4. Guild slash commands (/pending, /stale, /audit, /unblock)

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
import sqlite3
import urllib.parse
from contextlib import closing
from pathlib import Path
from typing import Any, Literal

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
SABNZBD_URL = os.environ.get("SABNZBD_URL", "").rstrip("/")
SABNZBD_API_KEY = os.environ.get("SABNZBD_API_KEY", "").strip()
SABNZBD_INI_PATH = os.environ.get("SABNZBD_INI_PATH", "").strip()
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


def _is_masked_secret(val: str) -> bool:
    s = (val or "").strip()
    return not s or "*" in s


def _read_sabnzbd_ini_apikey(ini_path: str = "") -> str:
    candidates: list[str] = []
    if ini_path:
        candidates.append(ini_path)
    if SABNZBD_INI_PATH:
        candidates.append(SABNZBD_INI_PATH)
    candidates.extend(
        [
            "/sabnzbd-config/sabnzbd.ini",
            "/container/SABnzbd/sabnzbd.ini",
            "/config/sabnzbd.ini",
            "/opt/sabnzbd/sabnzbd.ini",
            "~/.sabnzbd/sabnzbd.ini",
        ]
    )
    seen: set[str] = set()
    for raw in candidates:
        p = Path(raw).expanduser()
        ps = str(p)
        if ps in seen or not p.is_file():
            continue
        seen.add(ps)
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
            m = re.search(r"^\s*api_key\s*=\s*([0-9a-fA-F]{16,64})\s*$", text, re.MULTILINE)
            if m and not _is_masked_secret(m.group(1)):
                return m.group(1).strip()
        except Exception:
            continue
    return ""


def _discover_sab_clients_from_arr_db(arr_cfg_path: str) -> list[tuple[str, str]]:
    if not arr_cfg_path:
        return []
    cfg_dir = Path(arr_cfg_path).expanduser().parent
    out: list[tuple[str, str]] = []
    for db_name in ("radarr.db", "sonarr.db"):
        db_path = cfg_dir / db_name
        if not db_path.is_file():
            continue
        rows = []
        for uri in (f"file:{db_path}?mode=ro", f"file:{db_path}?mode=ro&immutable=1"):
            try:
                with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as con:
                    rows = list(con.execute("SELECT Implementation, Enable, Settings FROM DownloadClients"))
                break
            except Exception:
                continue
        for impl, enabled, raw_settings in rows:
            if not enabled or str(impl or "").lower() != "sabnzbd":
                continue
            try:
                cfg = json.loads(raw_settings or "{}")
            except Exception:
                continue
            if not isinstance(cfg, dict):
                continue
            host = str(cfg.get("host") or "").strip()
            port = cfg.get("port") or 8080
            api_key = str(cfg.get("apiKey") or "").strip()
            use_ssl = bool(cfg.get("useSsl"))
            url_base = str(cfg.get("urlBase") or "").strip().strip("/")
            if host and not _is_masked_secret(api_key):
                scheme = "https" if use_ssl else "http"
                base = f"{scheme}://{host}:{port}" + (f"/{url_base}" if url_base else "")
                pair = (base.rstrip("/"), api_key)
                if pair not in out:
                    out.append(pair)
    return out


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


def _tokenize(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", (text or "").lower()) if t]


def _sab_slot_matches(filename: str, title: str, media_type: str, year: str = "") -> bool:
    t_tokens = _tokenize(title)
    if not t_tokens or len("".join(t_tokens)) < 4:
        return False
    f_tokens = _tokenize(filename)
    if len(f_tokens) < len(t_tokens) or f_tokens[: len(t_tokens)] != t_tokens:
        return False
    rest = f_tokens[len(t_tokens) :]
    if not rest:
        return True
    nxt = rest[0]
    if media_type == "tv":
        if re.match(r"^s\d{1,2}(e\d{1,3})?$", nxt) or nxt in ("season", "complete"):
            return True
        if re.match(r"^(19|20)\d{2}$", nxt) and len(rest) >= 2:
            if re.match(r"^s\d{1,2}(e\d{1,3})?$", rest[1]) or rest[1] in ("season", "complete"):
                return True
        return False
    if year and nxt == str(year):
        return True
    if re.match(r"^(19|20)\d{2}$", nxt):
        return True
    return nxt in ("2160p", "1080p", "720p", "4k", "uhd", "remux", "bluray", "web", "webdl", "webrip")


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
            style=discord.ButtonStyle.secondary,
            custom_id=f"seerr:decline:{request_id}",
        )
    )
    view.add_item(
        discord.ui.Button(
            label="Deny & Block",
            emoji="🚫",
            style=discord.ButtonStyle.danger,
            custom_id=f"seerr:block:{request_id}",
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
            label="Confirm Purge & Blocklist",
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
    warned = str(item.get("warned_at") or item.get("warned_30d_at") or item.get("user_notified_at") or "").strip()[:10] or "—"
    mtype = str(item.get("media_type") or "media").upper()

    embed = discord.Embed(
        title=f"🧹 {purge_days}-Day Unwatched Review: {display_title}"[:256],
        description=(
            f"Requested media has been unwatched for **≥{purge_days} days** and is taking **{size_gb:.2f} GB** on disk.\n"
            f"Choose **Keep** to exclude from future alerts or **Purge** to cancel queued downloads, delete files, exclude in Arr, and blocklist in Seerr."
        ),
        color=0xE67E22,
        timestamp=dt.datetime.now(dt.timezone.utc),
    )
    embed.add_field(name="Type / ID", value=f"{mtype} (`media:{media_id}`)", inline=True)
    embed.add_field(name="Disk Size", value=f"**{size_gb:.2f} GB**", inline=True)
    embed.add_field(name="Days Available", value=f"{days_avail:.0f} days", inline=True)
    embed.add_field(name="Requester", value=requester, inline=True)
    embed.add_field(name="Plays (Req / All)", value=f"{req_plays} / {plays}", inline=True)
    embed.add_field(name=f"{warn_days}-Day Alert", value=warned, inline=True)
    embed.set_footer(text="Seerr Watch Auditor • Keep or Purge")
    return embed


def build_warn_embeds(
    items: list[dict[str, Any]],
    warn_days: int,
    purge_days: int,
    grace_days: int,
    manual_notice: bool = False,
) -> list[discord.Embed]:
    total_gb = sum(float(x.get("size_gb") or 0.0) for x in items)
    chunk_size = 15
    chunks = [items[i : i + chunk_size] for i in range(0, len(items), chunk_size)]
    embeds: list[discord.Embed] = []
    for idx, chunk in enumerate(chunks, start=1):
        if manual_notice and len(items) == 1:
            it0 = chunk[0]
            t0 = str(it0.get("title") or f"media:{it0.get('media_id')}")
            y0 = str(it0.get("year") or "")
            disp0 = f"{t0} ({y0})" if y0 else t0
            title = f"📌 Unwatched Notice Logged: {disp0}"[:256]
            color = 0x3498DB
        else:
            part_suffix = f" [{idx}/{len(chunks)}]" if len(chunks) > 1 else ""
            plural = "" if len(items) == 1 else "s"
            title = f"⏳ {warn_days}-Day Unwatched Heads-Up ({len(items)} item{plural} • {total_gb:.2f} GB){part_suffix}"[:256]
            color = 0xF1C40F

        lines: list[str] = []
        if idx == 1:
            if manual_notice:
                lines.append("Manual unwatched notice logged to Discord (no user emails sent).")
            else:
                lines.append(
                    f"Requested media unwatched for **≥{warn_days} days** — interactive Keep/Purge review triggers in **~{grace_days} days** (Day {purge_days})."
                )
            lines.append("")

        for it in chunk:
            mid = int(it["media_id"])
            t = str(it.get("title") or f"media:{mid}")
            y = str(it.get("year") or "")
            disp = f"{t} ({y})" if y else t
            mtype = str(it.get("media_type") or "media").upper()
            size_gb = float(it.get("size_gb") or 0.0)
            days_avail = float(it.get("days_available") or 0.0)
            requester = str(it.get("requester") or "unknown")
            req_plays = int(it.get("requester_plays") or 0)
            plays = int(it.get("total_plays") or 0)
            lines.append(
                f"• `media:{mid}` **{disp}** ({mtype}) — **{size_gb:.2f} GB** • req by `{requester}` • {days_avail:.0f}d avail • {req_plays}/{plays} plays"
            )

        embed = discord.Embed(
            title=title,
            description="\n".join(lines)[:4000],
            color=color,
            timestamp=dt.datetime.now(dt.timezone.utc),
        )
        embed.set_footer(
            text=f"Seerr Watch Auditor • Discord-only (no emails sent) • Keep/Purge review at Day {purge_days}"
        )
        embeds.append(embed)
    return embeds


class SeerrApproverBot(discord.Client):
    def __init__(self) -> None:
        super().__init__(intents=discord.Intents.none())
        self.tree = app_commands.CommandTree(self)
        self.http_session: aiohttp.ClientSession | None = None
        self.web_runner: web.AppRunner | None = None
        self.state_lock = asyncio.Lock()
        self._seerr_admin_user_id: int | None = None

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
            "media_id": media.get("id"),
            "media_type": mtype,
            "tmdb_id": tmdb_id,
            "tvdb_id": media.get("tvdbId") or (details.get("externalIds") or {}).get("tvdbId"),
            "arr_id": media.get("externalServiceId"),
            "title": title,
            "year": year,
            "requester": requester,
            "overview": str(details.get("overview") or ""),
            "poster_path": details.get("posterPath"),
            "seasons": seasons,
            "total_seasons": total_seasons,
            "status": req_data.get("status"),
        }

    async def _get_seerr_admin_user_id(self) -> int:
        if self._seerr_admin_user_id is not None:
            return self._seerr_admin_user_id
        assert self.http_session is not None
        headers = {"X-Api-Key": get_seerr_api_key()}
        try:
            st, body = await api_request(self.http_session, "GET", f"{SEERR_URL}/api/v1/auth/me", headers)
            if st == 200 and isinstance(body, dict) and body.get("id"):
                self._seerr_admin_user_id = int(body["id"])
                return self._seerr_admin_user_id
        except Exception as exc:
            log.warning("Failed fetching Seerr admin user id from /auth/me: %s", exc)
        self._seerr_admin_user_id = 1
        return 1

    async def _blocklist_in_seerr(self, tmdb_id: int, media_type: str, title: str) -> bool:
        assert self.http_session is not None
        headers = {"X-Api-Key": get_seerr_api_key()}
        admin_id = await self._get_seerr_admin_user_id()
        payload = {
            "tmdbId": int(tmdb_id),
            "mediaType": media_type,
            "title": title or f"{media_type.upper()} #{tmdb_id}",
            "user": int(admin_id),
        }
        st, body = await api_request(self.http_session, "POST", f"{SEERR_URL}/api/v1/blocklist", headers, payload)
        if st == 404:
            st, body = await api_request(self.http_session, "POST", f"{SEERR_URL}/api/v1/blacklist", headers, payload)
        if st in (200, 201, 204, 412):
            log.info("Blocklisted %s tmdb=%s (%s) in Seerr (HTTP %s)", media_type, tmdb_id, title, st)
            return True
        log.warning("Seerr blocklist for %s tmdb=%s returned HTTP %s: %s", media_type, tmdb_id, st, body)
        return False

    async def _sweep_sabnzbd_queue(
        self,
        arr_url: str,
        arr_key: str,
        title: str,
        media_type: str,
        year: str = "",
        arr_cfg_path: str = "",
    ) -> int:
        assert self.http_session is not None
        if not title or len("".join(_tokenize(title))) < 4:
            return 0
        targets: list[tuple[str, str]] = []

        def _add_target(base: str, key: str) -> None:
            b = (base or "").strip().rstrip("/")
            k = (key or "").strip()
            if not b or _is_masked_secret(k):
                return
            pair = (b, k)
            if pair not in targets:
                targets.append(pair)

        fallback_key = SABNZBD_API_KEY if not _is_masked_secret(SABNZBD_API_KEY) else _read_sabnzbd_ini_apikey()
        if SABNZBD_URL and fallback_key:
            _add_target(SABNZBD_URL, fallback_key)
        else:
            for db_base, db_key in _discover_sab_clients_from_arr_db(arr_cfg_path):
                _add_target(db_base, db_key)
                if not fallback_key:
                    fallback_key = db_key

            if not targets:
                masked_skipped = False
                try:
                    st, clients = await api_request(
                        self.http_session, "GET", f"{arr_url}/api/v3/downloadclient", {"X-Api-Key": arr_key}
                    )
                    if st == 200 and isinstance(clients, list):
                        for cl in clients:
                            if not cl.get("enable") or str(cl.get("implementation") or "").lower() != "sabnzbd":
                                continue
                            fmap = {
                                f.get("name"): f.get("value") for f in (cl.get("fields") or []) if isinstance(f, dict)
                            }
                            host = str(fmap.get("host") or "").strip()
                            port = fmap.get("port") or 8080
                            api_key = str(fmap.get("apiKey") or "").strip()
                            if _is_masked_secret(api_key):
                                api_key = fallback_key
                            use_ssl = bool(fmap.get("useSsl"))
                            url_base = str(fmap.get("urlBase") or "").strip().strip("/")
                            if host and not _is_masked_secret(api_key):
                                scheme = "https" if use_ssl else "http"
                                base = f"{scheme}://{host}:{port}" + (f"/{url_base}" if url_base else "")
                                _add_target(base, api_key)
                            elif host:
                                masked_skipped = True
                except Exception as exc:
                    log.warning("Could not inspect Arr download clients for SABnzbd sweep: %s", exc)
                if masked_skipped and not targets:
                    log.warning(
                        "Arr /api/v3/downloadclient returned a masked SABnzbd apiKey; "
                        "set SABNZBD_URL/SABNZBD_API_KEY or mount Arr SQLite DB"
                    )

        removed = 0
        for sab_base, sab_key in targets:
            try:
                q_url = f"{sab_base}/api?mode=queue&output=json&apikey={urllib.parse.quote(sab_key)}"
                st, qbody = await api_request(self.http_session, "GET", q_url)
                if st != 200 or not isinstance(qbody, dict):
                    continue
                if qbody.get("status") is False or qbody.get("error"):
                    log.warning(
                        "SABnzbd queue query against %s returned error: %s",
                        sab_base,
                        qbody.get("error") or qbody,
                    )
                    continue
                slots = (qbody.get("queue") or {}).get("slots") or []
                for slot in slots:
                    fname = str(slot.get("filename") or "")
                    nzo_id = str(slot.get("nzo_id") or "")
                    if nzo_id and _sab_slot_matches(fname, title, media_type, year):
                        del_url = (
                            f"{sab_base}/api?mode=queue&name=delete&value={urllib.parse.quote(nzo_id)}"
                            f"&del_files=1&output=json&apikey={urllib.parse.quote(sab_key)}"
                        )
                        dst, _ = await api_request(self.http_session, "GET", del_url)
                        if dst == 200:
                            removed += 1
                            log.info("Removed queued SABnzbd job %s (%s)", nzo_id, fname)
            except Exception as exc:
                log.warning("SABnzbd queue sweep against %s failed: %s", sab_base, exc)
        return removed

    async def purge_and_block_media(
        self,
        *,
        media_type: str,
        tmdb_id: int | None,
        tvdb_id: int | None = None,
        arr_id: int | None = None,
        media_id: int | None = None,
        title: str = "",
        year: str = "",
        blocklist_in_seerr: bool = True,
    ) -> dict[str, Any]:
        assert self.http_session is not None
        seerr_headers = {"X-Api-Key": get_seerr_api_key()}

        # 1. Hydrate missing metadata from Seerr before deleting the media record
        if media_id and (not tmdb_id or (media_type == "tv" and not tvdb_id) or not arr_id):
            mst, mbody = await api_request(self.http_session, "GET", f"{SEERR_URL}/api/v1/media/{media_id}", seerr_headers)
            if mst == 200 and isinstance(mbody, dict):
                tmdb_id = tmdb_id or mbody.get("tmdbId")
                tvdb_id = tvdb_id or mbody.get("tvdbId")
                arr_id = arr_id or mbody.get("externalServiceId")
                if mbody.get("mediaType"):
                    media_type = str(mbody["mediaType"])

        if tmdb_id and (not title or (media_type == "tv" and not tvdb_id) or not year):
            dst, dbody = await api_request(
                self.http_session, "GET", f"{SEERR_URL}/api/v1/{media_type}/{int(tmdb_id)}", seerr_headers
            )
            if dst == 200 and isinstance(dbody, dict):
                title = title or str(dbody.get("title") or dbody.get("name") or "")
                date_str = str(dbody.get("releaseDate") or dbody.get("firstAirDate") or "")
                if not year and len(date_str) >= 4:
                    year = date_str[:4]
                if media_type == "tv" and not tvdb_id:
                    tvdb_id = (dbody.get("externalIds") or {}).get("tvdbId")

        queue_cancelled = 0
        arr_deleted = False
        arr_excluded = False

        # 2. Cancel active/queued downloads BEFORE deleting series/movie & add import-list exclusion
        if media_type == "movie":
            rkey = get_xml_api_key("RADARR_API_KEY", RADARR_CONFIG)
            if rkey:
                rhdr = {"X-Api-Key": rkey}
                if not arr_id and tmdb_id:
                    lst, lbody = await api_request(
                        self.http_session, "GET", f"{RADARR_URL}/api/v3/movie?tmdbId={int(tmdb_id)}", rhdr
                    )
                    if lst == 200 and isinstance(lbody, list) and lbody:
                        arr_id = int(lbody[0]["id"])
                        title = title or str(lbody[0].get("title") or "")
                        year = year or str(lbody[0].get("year") or "")

                if arr_id:
                    qst, qbody = await api_request(
                        self.http_session,
                        "GET",
                        f"{RADARR_URL}/api/v3/queue?pageSize=200&includeUnknownMovieItems=true",
                        rhdr,
                    )
                    if qst == 200 and isinstance(qbody, dict):
                        qids = {
                            int(rec["id"])
                            for rec in (qbody.get("records") or [])
                            if rec.get("id") is not None and rec.get("movieId") == int(arr_id)
                        }
                        for qid in qids:
                            dq_st, _ = await api_request(
                                self.http_session,
                                "DELETE",
                                f"{RADARR_URL}/api/v3/queue/{qid}?removeFromClient=true&blocklist=false",
                                rhdr,
                            )
                            if dq_st in (200, 204):
                                queue_cancelled += 1

                queue_cancelled += await self._sweep_sabnzbd_queue(
                    RADARR_URL, rkey, title, "movie", year, RADARR_CONFIG
                )

                if arr_id:
                    st, body = await api_request(
                        self.http_session,
                        "DELETE",
                        f"{RADARR_URL}/api/v3/movie/{int(arr_id)}?deleteFiles=true&addImportExclusion=true",
                        rhdr,
                    )
                    if st not in (200, 204, 404):
                        raise RuntimeError(f"Radarr DELETE HTTP {st}: {body}")
                    arr_deleted = st in (200, 204)
                    if arr_deleted:
                        arr_excluded = True

                if tmdb_id:
                    est, ebody = await api_request(self.http_session, "GET", f"{RADARR_URL}/api/v3/exclusions", rhdr)
                    existing_tmdbs = (
                        {int(x.get("tmdbId", -1)) for x in ebody if isinstance(x, dict)}
                        if (est == 200 and isinstance(ebody, list))
                        else set()
                    )
                    if int(tmdb_id) in existing_tmdbs:
                        arr_excluded = True
                    else:
                        yr_int = int(year) if str(year).isdigit() else 0
                        pst, pbody = await api_request(
                            self.http_session,
                            "POST",
                            f"{RADARR_URL}/api/v3/exclusions",
                            rhdr,
                            {"tmdbId": int(tmdb_id), "movieTitle": title or f"TMDB {tmdb_id}", "movieYear": yr_int},
                        )
                        if pst in (200, 201, 204, 409):
                            arr_excluded = True
                        else:
                            log.warning("Radarr POST /exclusions for tmdb=%s returned HTTP %s: %s", tmdb_id, pst, pbody)
        else:
            skey = get_xml_api_key("SONARR_API_KEY", SONARR_CONFIG)
            if skey:
                shdr = {"X-Api-Key": skey}
                if not arr_id and tvdb_id:
                    lst, lbody = await api_request(
                        self.http_session, "GET", f"{SONARR_URL}/api/v3/series?tvdbId={int(tvdb_id)}", shdr
                    )
                    if lst == 200 and isinstance(lbody, list) and lbody:
                        arr_id = int(lbody[0]["id"])
                        title = title or str(lbody[0].get("title") or "")
                        year = year or str(lbody[0].get("year") or "")

                if arr_id:
                    qst, qbody = await api_request(
                        self.http_session,
                        "GET",
                        f"{SONARR_URL}/api/v3/queue?pageSize=200&includeUnknownSeriesItems=true",
                        shdr,
                    )
                    if qst == 200 and isinstance(qbody, dict):
                        qids = {
                            int(rec["id"])
                            for rec in (qbody.get("records") or [])
                            if rec.get("id") is not None and rec.get("seriesId") == int(arr_id)
                        }
                        for qid in qids:
                            dq_st, _ = await api_request(
                                self.http_session,
                                "DELETE",
                                f"{SONARR_URL}/api/v3/queue/{qid}?removeFromClient=true&blocklist=false",
                                shdr,
                            )
                            if dq_st in (200, 204):
                                queue_cancelled += 1

                queue_cancelled += await self._sweep_sabnzbd_queue(
                    SONARR_URL, skey, title, "tv", year, SONARR_CONFIG
                )

                if arr_id:
                    st, body = await api_request(
                        self.http_session,
                        "DELETE",
                        f"{SONARR_URL}/api/v3/series/{int(arr_id)}?deleteFiles=true&addImportListExclusion=true",
                        shdr,
                    )
                    if st not in (200, 204, 404):
                        raise RuntimeError(f"Sonarr DELETE HTTP {st}: {body}")
                    arr_deleted = st in (200, 204)
                    if arr_deleted:
                        arr_excluded = True

                if tvdb_id:
                    est, ebody = await api_request(
                        self.http_session, "GET", f"{SONARR_URL}/api/v3/importlistexclusion", shdr
                    )
                    existing_tvdbs = (
                        {int(x.get("tvdbId", -1)) for x in ebody if isinstance(x, dict)}
                        if (est == 200 and isinstance(ebody, list))
                        else set()
                    )
                    if int(tvdb_id) in existing_tvdbs:
                        arr_excluded = True
                    else:
                        pst, pbody = await api_request(
                            self.http_session,
                            "POST",
                            f"{SONARR_URL}/api/v3/importlistexclusion",
                            shdr,
                            {"tvdbId": int(tvdb_id), "title": title or f"TVDB {tvdb_id}"},
                        )
                        if pst in (200, 201, 204, 409):
                            arr_excluded = True
                        else:
                            log.warning("Sonarr POST /importlistexclusion for tvdb=%s returned HTTP %s: %s", tvdb_id, pst, pbody)

        # 3. Clear Seerr media row FIRST (Blocklist -> Media has ON DELETE CASCADE), then add to Seerr Blocklist
        if media_id:
            s_st, s_body = await api_request(
                self.http_session, "DELETE", f"{SEERR_URL}/api/v1/media/{int(media_id)}", seerr_headers
            )
            if s_st not in (200, 204, 404):
                log.warning("Seerr media %s delete returned HTTP %s: %s", media_id, s_st, s_body)

        blocklisted = False
        if blocklist_in_seerr and tmdb_id:
            blocklisted = await self._blocklist_in_seerr(int(tmdb_id), media_type, title)

        return {
            "tmdb_id": tmdb_id,
            "tvdb_id": tvdb_id,
            "arr_id": arr_id,
            "title": title,
            "queue_cancelled": queue_cancelled,
            "arr_deleted": arr_deleted,
            "arr_excluded": arr_excluded,
            "blocklisted": blocklisted,
        }

    async def unblock_media(self, tmdb_id: int, media_type: str, tvdb_id: int | None = None) -> dict[str, Any]:
        assert self.http_session is not None
        seerr_headers = {"X-Api-Key": get_seerr_api_key()}

        if media_type == "tv" and not tvdb_id:
            dst, dbody = await api_request(
                self.http_session, "GET", f"{SEERR_URL}/api/v1/tv/{int(tmdb_id)}", seerr_headers
            )
            if dst == 200 and isinstance(dbody, dict):
                tvdb_id = (dbody.get("externalIds") or {}).get("tvdbId")

        bst, bbody = await api_request(
            self.http_session,
            "DELETE",
            f"{SEERR_URL}/api/v1/blocklist/{int(tmdb_id)}?mediaType={media_type}",
            seerr_headers,
        )
        if bst == 404:
            bst2, _ = await api_request(
                self.http_session,
                "DELETE",
                f"{SEERR_URL}/api/v1/blacklist/{int(tmdb_id)}?mediaType={media_type}",
                seerr_headers,
            )
            if bst2 in (200, 204):
                bst = bst2
        seerr_unblocked = bst in (200, 204)

        arr_unexcluded = False
        if media_type == "movie":
            rkey = get_xml_api_key("RADARR_API_KEY", RADARR_CONFIG)
            if rkey:
                rhdr = {"X-Api-Key": rkey}
                est, ebody = await api_request(self.http_session, "GET", f"{RADARR_URL}/api/v3/exclusions", rhdr)
                if est == 200 and isinstance(ebody, list):
                    for ex in ebody:
                        if int(ex.get("tmdbId", -1)) == int(tmdb_id) and ex.get("id") is not None:
                            dst, _ = await api_request(
                                self.http_session, "DELETE", f"{RADARR_URL}/api/v3/exclusions/{ex['id']}", rhdr
                            )
                            if dst in (200, 204):
                                arr_unexcluded = True
        elif tvdb_id:
            skey = get_xml_api_key("SONARR_API_KEY", SONARR_CONFIG)
            if skey:
                shdr = {"X-Api-Key": skey}
                est, ebody = await api_request(
                    self.http_session, "GET", f"{SONARR_URL}/api/v3/importlistexclusion", shdr
                )
                if est == 200 and isinstance(ebody, list):
                    for ex in ebody:
                        if int(ex.get("tvdbId", -1)) == int(tvdb_id) and ex.get("id") is not None:
                            dst, _ = await api_request(
                                self.http_session,
                                "DELETE",
                                f"{SONARR_URL}/api/v3/importlistexclusion/{ex['id']}",
                                shdr,
                            )
                            if dst in (200, 204):
                                arr_unexcluded = True

        return {
            "seerr_unblocked": seerr_unblocked,
            "seerr_status": bst,
            "arr_unexcluded": arr_unexcluded,
            "tvdb_id": tvdb_id,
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

    async def post_warn_digest(
        self,
        items: list[dict[str, Any]],
        warn_days: int,
        purge_days: int,
        grace_days: int,
        manual_notice: bool = False,
        channel: discord.abc.Messageable | None = None,
    ) -> discord.Message:
        target = channel or await self.get_channel_target()
        embeds = build_warn_embeds(items, warn_days, purge_days, grace_days, manual_notice=manual_notice)
        last_msg: discord.Message | None = None
        for embed in embeds:
            last_msg = await target.send(embed=embed)
        assert last_msg is not None
        return last_msg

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
        elif action == "block":
            info = await self.fetch_seerr_request_details(request_id)
            st, body = await api_request(self.http_session, "POST", f"{SEERR_URL}/api/v1/request/{request_id}/decline", headers)
            if st not in (200, 201, 204, 404, 409):
                raise RuntimeError(f"Seerr decline HTTP {st}: {body}")
            res = await self.purge_and_block_media(
                media_type=str(info["media_type"]),
                tmdb_id=info.get("tmdb_id"),
                tvdb_id=info.get("tvdb_id"),
                arr_id=info.get("arr_id"),
                media_id=info.get("media_id"),
                title=str(info.get("title") or ""),
                year=str(info.get("year") or ""),
                blocklist_in_seerr=True,
            )
            notes = ["blocklisted in Seerr (blocks Watchlist auto-requests)"] if res["blocklisted"] else []
            if res["arr_excluded"]:
                notes.append("excluded in Arr")
            if res["queue_cancelled"]:
                notes.append(f"cancelled {res['queue_cancelled']} queued download(s)")
            suffix = f" ({', '.join(notes)})" if notes else ""
            status_text = f"🚫 Denied & Blocklisted by {interaction.user.mention} at {now_utc_str()}{suffix}"
            color = 0x992D22
            st = 200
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
            mtype = str(item.get("media_type") or "movie")
            size_gb = float(item.get("size_gb") or 0.0)

            res = await self.purge_and_block_media(
                media_type=mtype,
                tmdb_id=item.get("tmdb_id"),
                tvdb_id=item.get("tvdb_id"),
                arr_id=item.get("arr_id"),
                media_id=media_id,
                title=str(item.get("title") or ""),
                year=str(item.get("year") or ""),
                blocklist_in_seerr=True,
            )

            await self._update_auditor_state(
                media_id,
                {
                    "deleted_at": now_iso_str(),
                    "deleted_by": str(interaction.user),
                    "blocklisted": bool(res["blocklisted"]),
                },
                remove_from_stale=True,
            )
            extras = []
            if res["queue_cancelled"]:
                extras.append(f"cancelled {res['queue_cancelled']} queued download(s)")
            if res["arr_excluded"]:
                extras.append("excluded in Arr")
            if res["blocklisted"]:
                extras.append("blocklisted against Watchlist re-requests")
            extra_txt = f" • {' • '.join(extras)}" if extras else ""
            embed = interaction.message.embeds[0].copy() if (interaction.message and interaction.message.embeds) else discord.Embed()
            embed.color = 0x992D22
            embed.add_field(
                name="Decision",
                value=f"🗑️ Purged by {interaction.user.mention} at {now_utc_str()} — reclaimed **{size_gb:.2f} GB**{extra_txt}",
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
                f"**{warn_days}-Day Warning Queue:** {len(warn_q)} items (Discord-only)\n"
                f"**Kept:** {kept_cnt} | **Purged:** {purged_cnt}\n"
                f"Run `/stale` to review the next batch with Keep/Purge buttons.",
                ephemeral=True,
            )

        @self.tree.command(name="unblock", description="Remove a title from Seerr blocklist and Radarr/Sonarr exclusions")
        @app_commands.describe(
            media_type="Media type (movie or tv)",
            tmdb_id="TMDB ID of the movie or TV show to unblock",
            tvdb_id="Optional TVDB ID (auto-resolved via Seerr for TV shows if omitted)",
        )
        async def cmd_unblock(
            interaction: discord.Interaction,
            media_type: Literal["movie", "tv"],
            tmdb_id: int,
            tvdb_id: int | None = None,
        ) -> None:
            if not is_owner(interaction.user.id):
                await interaction.response.send_message("⛔ Owner only.", ephemeral=True)
                return
            await interaction.response.defer(ephemeral=True)
            res = await self.unblock_media(tmdb_id=tmdb_id, media_type=media_type, tvdb_id=tvdb_id)
            seerr_msg = "removed ✅" if res["seerr_unblocked"] else f"not found / HTTP {res['seerr_status']}"
            arr_msg = "removed ✅" if res["arr_unexcluded"] else "none found"
            await interaction.followup.send(
                f"Unblock result for `{media_type}` TMDB `{tmdb_id}`: Seerr blocklist: {seerr_msg} | Arr exclusion: {arr_msg}",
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
        app.router.add_post("/webhook/warn", self._http_warn_webhook)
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

    async def _http_warn_webhook(self, request: web.Request) -> web.Response:
        if not self._auth_ok(request):
            return web.json_response({"error": "unauthorized"}, status=401)
        payload = await request.json()
        items = payload.get("items")
        if not isinstance(items, list) or not items:
            return web.json_response({"error": "missing items"}, status=400)
        warn_days = int(payload.get("warn_days") or WARN_DAYS)
        purge_days = int(payload.get("purge_days") or PURGE_DAYS)
        grace_days = int(payload.get("grace_days") or max(1, purge_days - warn_days))
        manual_notice = bool(payload.get("manual_notice", False))
        msg = await self.post_warn_digest(items, warn_days, purge_days, grace_days, manual_notice=manual_notice)
        return web.json_response({"ok": True, "posted": len(items), "message_id": str(msg.id)})


def main() -> None:
    if not DISCORD_BOT_TOKEN or not DISCORD_CHANNEL_ID or not OWNER_IDS:
        raise SystemExit("DISCORD_BOT_TOKEN, DISCORD_CHANNEL_ID, and DISCORD_OWNER_IDS/DISCORD_OWNER_ID are required.")
    bot = SeerrApproverBot()
    bot.run(DISCORD_BOT_TOKEN, log_handler=None)


if __name__ == "__main__":
    main()
