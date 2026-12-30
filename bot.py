"""
Seerr Discord Approver (GPL-3.0-or-later)

Lightweight Discord Gateway bot + internal aiohttp webhook receiver for:
1. Interactive Seerr request approvals (Approve / Season N Only / Deny / Deny & Block)
   with 4K UHD vs Standard profile routing
2. Interactive unwatched media review (Keep / 2-step Confirm Purge & Blocklist)
3. Permanent deletion pipeline (cancels active Arr/SABnzbd downloads, deletes files with
   Radarr/Sonarr import-list exclusion, clears Seerr media, and blocklists against Plex Watchlist sync)
4. Webhook deduplication cache, /health & /healthz readiness endpoints, and structured JSONL audit logging
5. Guild slash commands (/pending, /stale, /audit, /unblock)

All interactive buttons are stateless (encoded in custom_id) and strictly locked
to DISCORD_OWNER_IDS.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import hmac
import json
import logging
import math
import os
import re
import sqlite3
import sys
import time
import urllib.parse
from collections import OrderedDict
from contextlib import closing
from pathlib import Path
from typing import Any, Literal

try:
    import aiohttp
    from aiohttp import web
    import discord
    from discord import app_commands

    _HAS_RUNTIME_DEPS = True
except ModuleNotFoundError:  # pragma: no cover - enables CLI --help and offline unit tests
    _HAS_RUNTIME_DEPS = False

    class _FallbackTimeout:
        def __init__(self, total: float = 20) -> None:
            self.total = total

    class _FallbackAiohttp:
        ClientSession = Any
        ClientTimeout = _FallbackTimeout

    class _FallbackResponse:
        def __init__(self, payload: Any, status: int = 200) -> None:
            self.status = status
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self) -> Any:
            return self._payload

    class _FallbackWeb:
        Request = Any
        Response = _FallbackResponse
        AppRunner = Any
        TCPSite = Any
        Application = Any

        @staticmethod
        def json_response(data: Any, status: int = 200) -> _FallbackResponse:
            return _FallbackResponse(data, status=status)

    class _FallbackButtonStyle:
        success = "success"
        primary = "primary"
        secondary = "secondary"
        danger = "danger"

    class _FallbackButton:
        def __init__(self, *, label: str, emoji: str = "", style: Any = None, custom_id: str = "") -> None:
            self.label = label
            self.emoji = emoji
            self.style = style
            self.custom_id = custom_id

    class _FallbackView:
        def __init__(self, *, timeout: float | None = None) -> None:
            self.timeout = timeout
            self.children: list[Any] = []

        def add_item(self, item: Any) -> None:
            self.children.append(item)

    class _FallbackEmbedField:
        def __init__(self, name: str, value: str, inline: bool = True) -> None:
            self.name = name
            self.value = value
            self.inline = inline

    class _FallbackEmbed:
        def __init__(
            self,
            *,
            title: str | None = None,
            description: str | None = None,
            color: int | None = None,
            url: str | None = None,
            timestamp: dt.datetime | None = None,
        ) -> None:
            self.title = title
            self.description = description
            self.color = color
            self.url = url
            self.timestamp = timestamp
            self.fields: list[_FallbackEmbedField] = []
            self.thumbnail_url: str | None = None
            self.footer_text: str | None = None

        def add_field(self, *, name: str, value: str, inline: bool = True) -> None:
            self.fields.append(_FallbackEmbedField(name=name, value=value, inline=inline))

        def set_thumbnail(self, *, url: str) -> None:
            self.thumbnail_url = url

        def set_footer(self, *, text: str) -> None:
            self.footer_text = text

        def copy(self) -> _FallbackEmbed:
            dup = _FallbackEmbed(
                title=self.title,
                description=self.description,
                color=self.color,
                url=self.url,
                timestamp=self.timestamp,
            )
            dup.fields = [_FallbackEmbedField(f.name, f.value, f.inline) for f in self.fields]
            dup.thumbnail_url = self.thumbnail_url
            dup.footer_text = self.footer_text
            return dup

        def to_dict(self) -> dict[str, Any]:
            out: dict[str, Any] = {"type": "rich"}
            if self.title is not None:
                out["title"] = self.title
            if self.description is not None:
                out["description"] = self.description
            if self.color is not None:
                out["color"] = int(self.color)
            if self.url is not None:
                out["url"] = self.url
            if self.timestamp is not None:
                out["timestamp"] = self.timestamp.isoformat()
            if self.fields:
                out["fields"] = [
                    {"name": f.name, "value": f.value, "inline": bool(f.inline)}
                    for f in self.fields
                ]
            if self.thumbnail_url is not None:
                out["thumbnail"] = {"url": self.thumbnail_url}
            if self.footer_text is not None:
                out["footer"] = {"text": self.footer_text}
            return out

    class _FallbackIntents:
        @staticmethod
        def none() -> object:
            return object()

    class _FallbackInteractionType:
        component = "component"

    class _FallbackClient:
        def __init__(self, *, intents: Any = None) -> None:
            self.intents = intents
            self.user: Any = None
            self._ready = False

        def is_ready(self) -> bool:
            return self._ready

        def get_channel(self, _channel_id: int) -> Any:
            return None

        async def fetch_channel(self, _channel_id: int) -> Any:
            return None

        async def close(self) -> None:
            return None

    class _FallbackCommandTree:
        def __init__(self, client: Any) -> None:
            self.client = client
            self.commands: dict[str, Any] = {}

        def command(self, name: str, description: str = ""):
            def _dec(fn: Any) -> Any:
                self.commands[name] = fn
                return fn

            return _dec

        def copy_global_to(self, *, guild: Any) -> None:
            return None

        async def sync(self, *, guild: Any) -> list[Any]:
            return list(self.commands.values())

    class _FallbackAppCommands:
        CommandTree = _FallbackCommandTree
        Range = Any

        @staticmethod
        def describe(**_kwargs: Any):
            def _dec(fn: Any) -> Any:
                return fn

            return _dec

    class _FallbackUI:
        View = _FallbackView
        Button = _FallbackButton

    class _FallbackABC:
        Messageable = Any

    class _FallbackDiscord:
        Client = _FallbackClient
        Embed = _FallbackEmbed
        Intents = _FallbackIntents
        Interaction = Any
        InteractionType = _FallbackInteractionType
        Message = Any
        ButtonStyle = _FallbackButtonStyle
        ui = _FallbackUI
        abc = _FallbackABC

        class Object:
            def __init__(self, id: int) -> None:
                self.id = id

    aiohttp = _FallbackAiohttp()  # type: ignore[assignment]
    web = _FallbackWeb()  # type: ignore[assignment]
    discord = _FallbackDiscord()  # type: ignore[assignment]
    app_commands = _FallbackAppCommands()  # type: ignore[assignment]

VERSION = "1.5.0"

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("seerr-discord-approver")
audit_std_log = logging.getLogger("seerr-discord-approver.audit")


def _env_int(name: str, default: int = 0) -> int:
    val = os.environ.get(name, "").strip()
    if not val:
        return default
    try:
        return int(val)
    except ValueError:
        log.warning("Invalid integer for %s=%r; using default %d", name, val, default)
        return default


def _parse_int_set(raw: str) -> set[int]:
    out: set[int] = set()
    for part in (raw or "").split(","):
        p = part.strip()
        if p.isdigit():
            out.add(int(p))
    return out


def _parse_owner_ids() -> set[int]:
    raw = os.environ.get("DISCORD_OWNER_IDS") or os.environ.get("DISCORD_OWNER_ID") or ""
    return _parse_int_set(raw)


DISCORD_BOT_TOKEN = os.environ.get("DISCORD_BOT_TOKEN", "").strip()
DISCORD_GUILD_ID = _env_int("DISCORD_GUILD_ID")
DISCORD_CHANNEL_ID = _env_int("DISCORD_CHANNEL_ID")
DISCORD_4K_CHANNEL_ID = _env_int("DISCORD_4K_CHANNEL_ID")
OWNER_IDS = _parse_owner_ids()
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "").strip()
HTTP_PORT = _env_int("HTTP_PORT", 8088)
SEERR_4K_PROFILE_IDS = _parse_int_set(os.environ.get("SEERR_4K_PROFILE_IDS", ""))
WEBHOOK_DEDUP_TTL_SECONDS = max(0, _env_int("WEBHOOK_DEDUP_TTL_SECONDS", 300))
WEBHOOK_DEDUP_MAX_ENTRIES = max(1, _env_int("WEBHOOK_DEDUP_MAX_ENTRIES", 1000))
AUDIT_LOG_PATH = os.environ.get("AUDIT_LOG_PATH", "").strip()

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
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


_SENSITIVE_AUDIT_KEY_RE = re.compile(r"(secret|token|password|apikey|api_key|authorization)", re.I)
_PROFILE_4K_RE = re.compile(r"(?:^|[^a-z0-9])(4k|uhd|2160p)(?:[^a-z0-9]|$)", re.I)


def _coerce_bool(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("true", "1", "yes", "on"):
            return True
        if s in ("false", "0", "no", "off"):
            return False
    return None


def _coerce_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.isdigit():
            return int(s)
    return None


def _safe_nonneg_float(val: Any, default: float = 0.0) -> float:
    if val is None or isinstance(val, bool):
        return default
    try:
        num = float(val)
    except (ValueError, TypeError, OverflowError):
        return default
    if not math.isfinite(num) or num < 0.0:
        return default
    return num


def _safe_nonneg_int(val: Any, default: int = 0) -> int:
    parsed = _coerce_int(val)
    if parsed is None or parsed < 0:
        return default
    return parsed


def compute_seerr_dedup_key(notification_type: str, request_id: int) -> str:
    return f"seerr:{notification_type}:{int(request_id)}"


def compute_stale_dedup_key(media_id: int) -> str:
    return f"stale:{int(media_id)}"


def compute_warn_dedup_key(
    items: list[dict[str, Any]],
    warn_days: int,
    purge_days: int,
    manual_notice: bool,
) -> str:
    ids_sig = ",".join(str(x) for x in sorted(int(it["media_id"]) for it in items))
    digest_hash = hashlib.sha256(
        f"{bool(manual_notice)}:{int(warn_days)}:{int(purge_days)}:{ids_sig}".encode("utf-8")
    ).hexdigest()[:16]
    return f"warn:{digest_hash}"


def validate_warn_payload(payload: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Validate /webhook/warn JSON payload. Returns (parsed, error_code, error_message)."""
    items = payload.get("items")
    if not isinstance(items, list) or not items:
        return None, "missing_items", "missing items"
    valid_items: list[dict[str, Any]] = []
    for it in items:
        if not isinstance(it, dict):
            return None, "invalid_item", "every item must be an object with positive integer media_id"
        mid = _coerce_int(it.get("media_id"))
        if mid is None or mid <= 0:
            return None, "invalid_media_id", "every item must have a positive integer media_id"
        norm_item = dict(it)
        norm_item["media_id"] = mid
        valid_items.append(norm_item)

    def _parse_pos_day(raw_val: Any, default_val: int, field_name: str) -> tuple[int | None, str | None, str | None]:
        if raw_val is None or raw_val == "":
            return max(1, int(default_val)), None, None
        parsed = _coerce_int(raw_val)
        if parsed is None or parsed <= 0:
            return None, f"invalid_{field_name}", f"{field_name} must be a positive integer"
        return parsed, None, None

    warn_days, err_c, err_m = _parse_pos_day(payload.get("warn_days"), WARN_DAYS, "warn_days")
    if err_c is not None or warn_days is None:
        return None, err_c, err_m
    purge_days, err_c, err_m = _parse_pos_day(payload.get("purge_days"), PURGE_DAYS, "purge_days")
    if err_c is not None or purge_days is None:
        return None, err_c, err_m
    grace_days, err_c, err_m = _parse_pos_day(
        payload.get("grace_days"), max(1, purge_days - warn_days), "grace_days"
    )
    if err_c is not None or grace_days is None:
        return None, err_c, err_m
    manual_notice = bool(_coerce_bool(payload.get("manual_notice")))
    dedup_key = compute_warn_dedup_key(valid_items, warn_days, purge_days, manual_notice)
    return {
        "items": valid_items,
        "warn_days": warn_days,
        "purge_days": purge_days,
        "grace_days": grace_days,
        "manual_notice": manual_notice,
        "dedup_key": dedup_key,
    }, None, None


def embed_to_dict(embed: Any) -> dict[str, Any]:
    if hasattr(embed, "to_dict") and callable(embed.to_dict):
        return dict(embed.to_dict())
    raise TypeError(f"Unsupported embed object: {type(embed).__name__}")


def view_to_preview_list(view: Any) -> list[dict[str, Any]]:
    buttons: list[dict[str, Any]] = []
    for child in getattr(view, "children", []) or []:
        style = getattr(child, "style", None)
        style_name = getattr(style, "name", str(style)) if style is not None else ""
        buttons.append(
            {
                "label": str(getattr(child, "label", "") or ""),
                "emoji": str(getattr(child, "emoji", "") or ""),
                "style": style_name,
                "custom_id": str(getattr(child, "custom_id", "") or ""),
            }
        )
    return buttons


def _sanitize_audit_value(val: Any) -> Any:
    if isinstance(val, dict):
        return {
            str(k): ("[REDACTED]" if _SENSITIVE_AUDIT_KEY_RE.search(str(k)) else _sanitize_audit_value(v))
            for k, v in val.items()
        }
    if isinstance(val, list):
        return [_sanitize_audit_value(v) for v in val]
    return val


class WebhookDedupCache:
    """Bounded TTL cache preventing duplicate webhook deliveries from double-posting to Discord."""

    def __init__(
        self,
        ttl_seconds: float = 300.0,
        max_entries: int = 1000,
        clock: Any = None,
    ) -> None:
        self.ttl_seconds = max(0.0, float(ttl_seconds))
        self.max_entries = max(1, int(max_entries))
        self._clock = clock or time.monotonic
        self._entries: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    def prune(self) -> int:
        if self.ttl_seconds <= 0:
            dropped = len(self._entries)
            self._entries.clear()
            return dropped
        now = float(self._clock())
        expired = [k for k, (ts, _) in self._entries.items() if (now - ts) >= self.ttl_seconds]
        for k in expired:
            self._entries.pop(k, None)
        return len(expired)

    def get(self, key: str) -> dict[str, Any] | None:
        self.prune()
        if self.ttl_seconds <= 0 or not key:
            return None
        hit = self._entries.get(key)
        if hit is None:
            return None
        self._entries.move_to_end(key)
        return dict(hit[1])

    def record(self, key: str, meta: dict[str, Any] | None = None) -> None:
        if self.ttl_seconds <= 0 or not key:
            return
        self.prune()
        now = float(self._clock())
        self._entries[key] = (now, dict(meta or {}))
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    def __len__(self) -> int:
        self.prune()
        return len(self._entries)


class AuditLogger:
    """Structured JSONL audit logger with automatic secret redaction."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event": str(event),
        }
        for k, v in fields.items():
            if v is not None:
                key_s = str(k)
                entry[key_s] = "[REDACTED]" if _SENSITIVE_AUDIT_KEY_RE.search(key_s) else _sanitize_audit_value(v)
        line = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)
        audit_std_log.info("%s", line)
        if self.path is not None:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except Exception as exc:
                log.warning("Failed writing audit log %s: %s", self.path, exc)
        return entry


def resolve_request_profile(
    req_data: dict[str, Any] | None = None,
    webhook_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve 4K UHD vs Standard HD profile metadata and target Discord channel."""
    rdata = req_data if isinstance(req_data, dict) else {}
    wh = webhook_payload if isinstance(webhook_payload, dict) else {}
    wh_req = wh.get("request") if isinstance(wh.get("request"), dict) else {}
    wh_media = wh.get("media") if isinstance(wh.get("media"), dict) else {}
    r_media = rdata.get("media") if isinstance(rdata.get("media"), dict) else {}

    profile_id = (
        _coerce_int(rdata.get("profileId"))
        if _coerce_int(rdata.get("profileId")) is not None
        else (
            _coerce_int(wh_req.get("profileId"))
            if _coerce_int(wh_req.get("profileId")) is not None
            else _coerce_int(wh_req.get("profile_id"))
        )
    )
    server_id = (
        _coerce_int(rdata.get("serverId"))
        if _coerce_int(rdata.get("serverId")) is not None
        else (
            _coerce_int(wh_req.get("serverId"))
            if _coerce_int(wh_req.get("serverId")) is not None
            else _coerce_int(wh_req.get("server_id"))
        )
    )
    profile_name = str(
        rdata.get("profileName")
        or wh_req.get("profileName")
        or wh_req.get("profile_name")
        or ""
    ).strip()
    root_folder = str(
        rdata.get("rootFolder")
        or wh_req.get("rootFolder")
        or wh_req.get("root_folder")
        or ""
    ).strip()

    explicit_flags = [
        _coerce_bool(rdata.get("is4k")),
        _coerce_bool(rdata.get("is4K")),
        _coerce_bool(wh_req.get("is4k")),
        _coerce_bool(wh_req.get("is4K")),
        _coerce_bool(wh_media.get("is4k")),
        _coerce_bool(wh_media.get("is4K")),
        _coerce_bool(r_media.get("is4k")),
        _coerce_bool(wh.get("is4k")),
        _coerce_bool(wh.get("is4K")),
    ]
    explicit_4k = next((flag for flag in explicit_flags if flag is not None), None)

    is_4k = bool(explicit_4k)
    if profile_id is not None and profile_id in SEERR_4K_PROFILE_IDS:
        is_4k = True
    elif explicit_4k is not False and profile_name and _PROFILE_4K_RE.search(profile_name):
        is_4k = True
    elif explicit_4k is None and root_folder and _PROFILE_4K_RE.search(root_folder):
        is_4k = True

    target_channel_id = DISCORD_4K_CHANNEL_ID if (is_4k and DISCORD_4K_CHANNEL_ID > 0) else DISCORD_CHANNEL_ID
    return {
        "is_4k": is_4k,
        "profile_tier": "4k" if is_4k else "standard",
        "profile_id": profile_id,
        "profile_name": profile_name,
        "server_id": server_id,
        "root_folder": root_folder,
        "target_channel_id": target_channel_id,
    }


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


_BUTTON_STYLE_MAP = {
    "success": discord.ButtonStyle.success,
    "primary": discord.ButtonStyle.primary,
    "secondary": discord.ButtonStyle.secondary,
    "danger": discord.ButtonStyle.danger,
}


def request_button_specs(request_id: int, media_type: str, seasons: list[int]) -> list[dict[str, str]]:
    """Pure-data button specs for Seerr approval cards (safe outside any asyncio event loop)."""
    specs: list[dict[str, str]] = [
        {
            "label": "Approve",
            "emoji": "✅",
            "style": "success",
            "custom_id": f"seerr:approve:{request_id}",
        }
    ]
    if media_type == "tv" and len(seasons) >= 2:
        first_season = min(seasons)
        specs.append(
            {
                "label": f"Season {first_season} Only",
                "emoji": "1️⃣",
                "style": "primary",
                "custom_id": f"seerr:s1:{request_id}:{first_season}",
            }
        )
    specs.extend(
        [
            {
                "label": "Deny",
                "emoji": "❌",
                "style": "secondary",
                "custom_id": f"seerr:decline:{request_id}",
            },
            {
                "label": "Deny & Block",
                "emoji": "🚫",
                "style": "danger",
                "custom_id": f"seerr:block:{request_id}",
            },
        ]
    )
    return specs


def stale_button_specs(media_id: int) -> list[dict[str, str]]:
    """Pure-data button specs for unwatched Keep/Purge review cards (safe outside any asyncio event loop)."""
    return [
        {
            "label": "Keep",
            "emoji": "✅",
            "style": "success",
            "custom_id": f"audit:keep:{media_id}",
        },
        {
            "label": "Purge",
            "emoji": "🗑️",
            "style": "danger",
            "custom_id": f"audit:purge_ask:{media_id}",
        },
    ]


def purge_confirm_button_specs(media_id: int) -> list[dict[str, str]]:
    """Pure-data button specs for 2-step purge confirmation cards."""
    return [
        {
            "label": "Confirm Purge & Blocklist",
            "emoji": "⚠️",
            "style": "danger",
            "custom_id": f"audit:purge_confirm:{media_id}",
        },
        {
            "label": "Cancel",
            "emoji": "↩️",
            "style": "secondary",
            "custom_id": f"audit:purge_cancel:{media_id}",
        },
    ]


def _build_view_from_specs(specs: list[dict[str, str]]) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    for spec in specs:
        view.add_item(
            discord.ui.Button(
                label=spec["label"],
                emoji=spec["emoji"],
                style=_BUTTON_STYLE_MAP[spec["style"]],
                custom_id=spec["custom_id"],
            )
        )
    return view


def build_request_view(request_id: int, media_type: str, seasons: list[int]) -> discord.ui.View:
    return _build_view_from_specs(request_button_specs(request_id, media_type, seasons))


def build_stale_view(media_id: int) -> discord.ui.View:
    return _build_view_from_specs(stale_button_specs(media_id))


def build_purge_confirm_view(media_id: int) -> discord.ui.View:
    return _build_view_from_specs(purge_confirm_button_specs(media_id))


def _clamp_field_value(value: str, limit: int = 1024) -> str:
    s = str(value or "").strip()
    if not s:
        return "—"
    if len(s) <= limit:
        return s
    return s[: max(1, limit - 3)] + "..."


def _sanitize_poster_url(poster_path: Any) -> str | None:
    if not isinstance(poster_path, str):
        return None
    p_clean = poster_path.strip()
    if not p_clean or re.search(r"[\s\x00-\x1f\x7f]", p_clean):
        return None
    low = p_clean.lower()
    if low.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(p_clean)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            return p_clean
        return None
    if p_clean.startswith("/") and not p_clean.startswith("//") and len(p_clean) > 1:
        if ".." in p_clean.split("/"):
            return None
        return f"https://image.tmdb.org/t/p/w300{p_clean}"
    return None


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
    *,
    is_4k: bool = False,
    profile_id: int | None = None,
    profile_name: str = "",
    root_folder: str = "",
) -> discord.Embed:
    display_title = f"{title} ({year})" if year else title
    kind_label = "TV Show" if media_type == "tv" else "Movie"
    tier_prefix = "[4K UHD] " if is_4k else ""
    valid_tmdb_id = (
        tmdb_id if (isinstance(tmdb_id, int) and not isinstance(tmdb_id, bool) and tmdb_id > 0) else None
    )
    url = f"{SEERR_PUBLIC_URL}/{media_type}/{valid_tmdb_id}" if (SEERR_PUBLIC_URL and valid_tmdb_id) else None

    embed = discord.Embed(
        title=f"📥 {tier_prefix}New {kind_label} Request: {display_title}"[:256],
        description=(overview[:350] + "...") if len(overview) > 350 else (overview or "Pending owner approval."),
        color=0x9B59B6 if is_4k else 0xF39C12,
        url=url,
        timestamp=dt.datetime.now(dt.timezone.utc),
    )
    embed.add_field(name="Requested By", value=_clamp_field_value(requester or "unknown"), inline=True)
    embed.add_field(name="Request ID", value=_clamp_field_value(f"`#{request_id}`"), inline=True)
    profile_label = "4K UHD" if is_4k else "Standard (HD)"
    if profile_name:
        profile_label = f"{profile_label} ({profile_name})"
    elif profile_id is not None:
        profile_label = f"{profile_label} (profile #{profile_id})"
    embed.add_field(name="Quality Profile", value=_clamp_field_value(profile_label), inline=True)
    if root_folder:
        rf_clean = root_folder if len(root_folder) <= 1022 else (root_folder[:1019] + "...")
        embed.add_field(name="Root Folder", value=f"`{rf_clean}`", inline=False)
    if media_type == "tv":
        req_str = ", ".join(str(s) for s in requested_seasons) if requested_seasons else "All / unspecified"
        total_str = f" (of {total_seasons} total)" if total_seasons else ""
        warn = " ⚠️ **Multi-season**" if len(requested_seasons) >= 2 else ""
        embed.add_field(name="Seasons", value=_clamp_field_value(f"{req_str}{total_str}{warn}"), inline=False)
    safe_poster = _sanitize_poster_url(poster_path)
    if safe_poster:
        embed.set_thumbnail(url=safe_poster)
    embed.set_footer(text=f"Seerr Approver v{VERSION} • Owner action required")
    return embed


def build_stale_embed(item: dict[str, Any]) -> discord.Embed:
    title = str(item.get("title") or f"media:{item.get('media_id')}")
    year = str(item.get("year") or "")
    display_title = f"{title} ({year})" if year else title
    media_id = int(item["media_id"])
    size_gb = _safe_nonneg_float(item.get("size_gb"), 0.0)
    days_avail = _safe_nonneg_float(item.get("days_available"), 0.0)
    plays = _safe_nonneg_int(item.get("total_plays"), 0)
    req_plays = _safe_nonneg_int(item.get("requester_plays"), 0)
    warn_days = _safe_nonneg_int(item.get("warn_days"), WARN_DAYS) or WARN_DAYS
    purge_days = _safe_nonneg_int(item.get("purge_days"), PURGE_DAYS) or PURGE_DAYS
    requester = str(item.get("requester") or "unknown")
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
    embed.add_field(name="Type / ID", value=_clamp_field_value(f"{mtype} (`media:{media_id}`)"), inline=True)
    embed.add_field(name="Disk Size", value=f"**{size_gb:.2f} GB**", inline=True)
    embed.add_field(name="Days Available", value=f"{days_avail:.0f} days", inline=True)
    embed.add_field(name="Requester", value=_clamp_field_value(requester), inline=True)
    embed.add_field(name="Plays (Req / All)", value=f"{req_plays} / {plays}", inline=True)
    embed.add_field(name=f"{warn_days}-Day Alert"[:256], value=_clamp_field_value(warned), inline=True)
    embed.set_footer(text="Seerr Watch Auditor • Keep or Purge")
    return embed


def build_warn_embeds(
    items: list[dict[str, Any]],
    warn_days: int,
    purge_days: int,
    grace_days: int,
    manual_notice: bool = False,
) -> list[discord.Embed]:
    total_gb = sum(_safe_nonneg_float(x.get("size_gb"), 0.0) for x in items)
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
            size_gb = _safe_nonneg_float(it.get("size_gb"), 0.0)
            days_avail = _safe_nonneg_float(it.get("days_available"), 0.0)
            requester = str(it.get("requester") or "unknown")
            req_plays = _safe_nonneg_int(it.get("requester_plays"), 0)
            plays = _safe_nonneg_int(it.get("total_plays"), 0)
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
    def __init__(
        self,
        *,
        dedup_cache: WebhookDedupCache | None = None,
        audit_logger: AuditLogger | None = None,
        clock: Any = None,
    ) -> None:
        super().__init__(intents=discord.Intents.none())
        self.tree = app_commands.CommandTree(self)
        self.http_session: aiohttp.ClientSession | None = None
        self.web_runner: web.AppRunner | None = None
        self.state_lock = asyncio.Lock()
        self.dedup_lock = asyncio.Lock()
        self._seerr_admin_user_id: int | None = None
        self._clock = clock or time.monotonic
        self._started_monotonic = float(self._clock())
        self._metrics: dict[str, int] = {
            "webhooks_received": 0,
            "webhooks_deduped": 0,
            "routed_4k": 0,
            "routed_standard": 0,
        }
        self.dedup_cache = (
            dedup_cache
            if dedup_cache is not None
            else WebhookDedupCache(
                ttl_seconds=WEBHOOK_DEDUP_TTL_SECONDS,
                max_entries=WEBHOOK_DEDUP_MAX_ENTRIES,
                clock=self._clock,
            )
        )
        default_audit_path = Path(AUDIT_LOG_PATH) if AUDIT_LOG_PATH else (AUDITOR_DATA_DIR / "approver_audit.jsonl")
        self.audit_log = audit_logger if audit_logger is not None else AuditLogger(default_audit_path)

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

    async def get_channel_target(self, channel_id: int | None = None) -> discord.abc.Messageable | None:
        cid = int(channel_id) if (channel_id and int(channel_id) > 0) else DISCORD_CHANNEL_ID
        ch = self.get_channel(cid)
        if ch is None:
            ch = await self.fetch_channel(cid)
        return ch  # type: ignore[return-value]

    async def fetch_seerr_request_details(
        self,
        request_id: int,
        webhook_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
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
        prof = resolve_request_profile(req_data, webhook_payload=webhook_payload)
        return {
            "request_id": request_id,
            "media_id": media.get("id"),
            "media_type": mtype,
            "tmdb_id": tmdb_id,
            "tvdb_id": media.get("tvdbId") or (details.get("externalIds") or {}).get("tvdbId"),
            "arr_id": media.get("externalServiceId4k") if prof["is_4k"] and media.get("externalServiceId4k") else media.get("externalServiceId"),
            "title": title,
            "year": year,
            "requester": requester,
            "overview": str(details.get("overview") or ""),
            "poster_path": details.get("posterPath"),
            "seasons": seasons,
            "total_seasons": total_seasons,
            "status": req_data.get("status"),
            **prof,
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
        target_cid = info.get("target_channel_id")
        target = channel or await self.get_channel_target(channel_id=target_cid)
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
            is_4k=bool(info.get("is_4k", False)),
            profile_id=info.get("profile_id"),
            profile_name=str(info.get("profile_name") or ""),
            root_folder=str(info.get("root_folder") or ""),
        )
        view = build_request_view(int(info["request_id"]), str(info["media_type"]), list(info.get("seasons") or []))
        msg = await target.send(embed=embed, view=view)
        if bool(info.get("is_4k", False)):
            self._metrics["routed_4k"] += 1
        else:
            self._metrics["routed_standard"] += 1
        self.audit_log.record(
            "request_posted",
            request_id=int(info["request_id"]),
            media_type=str(info["media_type"]),
            title=str(info.get("title") or ""),
            requester=str(info.get("requester") or ""),
            is_4k=bool(info.get("is_4k", False)),
            profile_tier=str(info.get("profile_tier") or ("4k" if info.get("is_4k") else "standard")),
            profile_id=info.get("profile_id"),
            channel_id=int(target_cid) if target_cid else DISCORD_CHANNEL_ID,
            message_id=str(getattr(msg, "id", "")),
            outcome="posted",
        )
        return msg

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
        self.audit_log.record(
            f"decision_{action}",
            request_id=request_id,
            actor_id=int(interaction.user.id),
            actor=str(interaction.user),
            http_status=st,
            outcome="already_handled" if st in (404, 409) else "completed",
        )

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
            self.audit_log.record(
                "audit_keep",
                media_id=media_id,
                actor_id=int(interaction.user.id),
                actor=str(interaction.user),
                outcome="kept",
            )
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
            self.audit_log.record(
                "audit_purge",
                media_id=media_id,
                media_type=mtype,
                title=str(item.get("title") or ""),
                size_gb=size_gb,
                actor_id=int(interaction.user.id),
                actor=str(interaction.user),
                queue_cancelled=int(res["queue_cancelled"]),
                arr_excluded=bool(res["arr_excluded"]),
                blocklisted=bool(res["blocklisted"]),
                outcome="purged",
            )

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
        if xsec and hmac.compare_digest(xsec, WEBHOOK_SECRET):
            return True
        if not auth:
            return False
        if hmac.compare_digest(auth, WEBHOOK_SECRET):
            return True
        parts = auth.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return hmac.compare_digest(parts[1].strip(), WEBHOOK_SECRET)
        return False

    async def _parse_json_object(self, request: web.Request, endpoint: str) -> tuple[dict[str, Any] | None, web.Response | None]:
        try:
            payload = await request.json()
        except Exception as exc:
            self.audit_log.record("webhook_invalid", endpoint=endpoint, outcome="invalid_json", error=str(exc))
            return None, web.json_response({"error": "invalid json"}, status=400)
        if not isinstance(payload, dict):
            self.audit_log.record("webhook_invalid", endpoint=endpoint, outcome="non_object_json")
            return None, web.json_response({"error": "json object required"}, status=400)
        return payload, None

    async def _start_web_server(self) -> None:
        app = web.Application()
        app.router.add_get("/health", self._http_health)
        app.router.add_get("/healthz", self._http_healthz)
        app.router.add_post("/webhook", self._http_seerr_webhook)
        app.router.add_post("/webhook/seerr", self._http_seerr_webhook)
        app.router.add_post("/webhook/stale", self._http_stale_webhook)
        app.router.add_post("/webhook/warn", self._http_warn_webhook)
        self.web_runner = web.AppRunner(app)
        await self.web_runner.setup()
        site = web.TCPSite(self.web_runner, "0.0.0.0", HTTP_PORT)
        await site.start()
        log.info("Internal HTTP webhook server listening on 0.0.0.0:%s", HTTP_PORT)

    def _health_payload(self) -> dict[str, Any]:
        ready = bool(self.is_ready())
        return {
            "ok": ready,
            "discord_ready": ready,
            "version": VERSION,
            "uptime_seconds": round(max(0.0, float(self._clock()) - self._started_monotonic), 2),
            "dedup_cache_size": len(self.dedup_cache),
            "audit_log_enabled": self.audit_log.path is not None,
            "webhooks_received": int(self._metrics["webhooks_received"]),
            "webhooks_deduped": int(self._metrics["webhooks_deduped"]),
            "routed_4k": int(self._metrics["routed_4k"]),
            "routed_standard": int(self._metrics["routed_standard"]),
        }

    async def _http_health(self, _request: web.Request) -> web.Response:
        body = self._health_payload()
        return web.json_response(body, status=200 if body["ok"] else 503)

    async def _http_healthz(self, _request: web.Request) -> web.Response:
        body = self._health_payload()
        return web.json_response(body, status=200 if body["ok"] else 503)

    async def _http_seerr_webhook(self, request: web.Request) -> web.Response:
        endpoint = str(getattr(request, "path", "") or "/webhook/seerr")
        if not self._auth_ok(request):
            self.audit_log.record("webhook_auth_failed", endpoint=endpoint, outcome="unauthorized")
            return web.json_response({"error": "unauthorized"}, status=401)
        payload, err = await self._parse_json_object(request, endpoint)
        if err is not None or payload is None:
            return err  # type: ignore[return-value]
        self._metrics["webhooks_received"] += 1
        raw_ntype = payload.get("notification_type")
        if raw_ntype is not None and not isinstance(raw_ntype, str):
            self.audit_log.record("webhook_invalid", endpoint=endpoint, outcome="invalid_notification_type")
            return web.json_response({"error": "notification_type must be a string"}, status=400)
        ntype = (raw_ntype or "").strip()
        log.info("Received Seerr webhook notification_type=%s", ntype)
        if ntype == "TEST_NOTIFICATION":
            self.audit_log.record("webhook_received", endpoint=endpoint, notification_type=ntype, outcome="test")
            return web.json_response({"ok": True, "test": True})
        if ntype == "MEDIA_PENDING":
            raw_req = payload.get("request")
            if raw_req is not None and not isinstance(raw_req, dict):
                self.audit_log.record("webhook_invalid", endpoint=endpoint, notification_type=ntype, outcome="invalid_request_object")
                return web.json_response({"error": "request must be an object"}, status=400)
            req_obj = raw_req if isinstance(raw_req, dict) else {}
            req_id = _coerce_int(req_obj.get("request_id"))
            if req_id is None:
                req_id = _coerce_int(req_obj.get("id"))
            if req_id is None or req_id <= 0:
                self.audit_log.record("webhook_invalid", endpoint=endpoint, notification_type=ntype, outcome="missing_request_id")
                return web.json_response({"error": "missing request_id"}, status=400)
            dedup_key = compute_seerr_dedup_key(ntype, req_id)
            async with self.dedup_lock:
                cached = self.dedup_cache.get(dedup_key)
                if cached is not None:
                    self._metrics["webhooks_deduped"] += 1
                    self.audit_log.record(
                        "webhook_deduplicated",
                        endpoint=endpoint,
                        notification_type=ntype,
                        request_id=req_id,
                        profile_tier=cached.get("profile_tier"),
                        message_id=cached.get("message_id"),
                        outcome="deduplicated",
                    )
                    return web.json_response(
                        {
                            "ok": True,
                            "deduplicated": True,
                            "request_id": req_id,
                            "profile_tier": cached.get("profile_tier"),
                            "message_id": cached.get("message_id"),
                        }
                    )
                info = await self.fetch_seerr_request_details(req_id, webhook_payload=payload)
                msg = await self.post_pending_request(info)
                self.dedup_cache.record(
                    dedup_key,
                    {
                        "message_id": str(msg.id),
                        "profile_tier": info["profile_tier"],
                        "channel_id": info["target_channel_id"],
                    },
                )
            return web.json_response(
                {
                    "ok": True,
                    "request_id": req_id,
                    "is_4k": bool(info["is_4k"]),
                    "profile_tier": info["profile_tier"],
                    "channel_id": info["target_channel_id"],
                    "message_id": str(msg.id),
                }
            )
        self.audit_log.record("webhook_received", endpoint=endpoint, notification_type=ntype, outcome="ignored")
        return web.json_response({"ok": True, "ignored": ntype})

    async def _http_stale_webhook(self, request: web.Request) -> web.Response:
        if not self._auth_ok(request):
            self.audit_log.record("webhook_auth_failed", endpoint="/webhook/stale", outcome="unauthorized")
            return web.json_response({"error": "unauthorized"}, status=401)
        item, err = await self._parse_json_object(request, "/webhook/stale")
        if err is not None or item is None:
            return err  # type: ignore[return-value]
        self._metrics["webhooks_received"] += 1
        media_id = _coerce_int(item.get("media_id"))
        if media_id is None or media_id <= 0:
            self.audit_log.record("webhook_invalid", endpoint="/webhook/stale", outcome="missing_media_id")
            return web.json_response({"error": "missing media_id"}, status=400)
        for day_field in ("warn_days", "purge_days"):
            raw_d = item.get(day_field)
            if raw_d is not None and raw_d != "":
                parsed_d = _coerce_int(raw_d)
                if parsed_d is None or parsed_d <= 0:
                    self.audit_log.record("webhook_invalid", endpoint="/webhook/stale", outcome=f"invalid_{day_field}")
                    return web.json_response({"error": f"{day_field} must be a positive integer"}, status=400)
        dedup_key = compute_stale_dedup_key(media_id)
        async with self.dedup_lock:
            cached = self.dedup_cache.get(dedup_key)
            if cached is not None:
                self._metrics["webhooks_deduped"] += 1
                self.audit_log.record(
                    "webhook_deduplicated",
                    endpoint="/webhook/stale",
                    media_id=media_id,
                    message_id=cached.get("message_id"),
                    outcome="deduplicated",
                )
                return web.json_response(
                    {"ok": True, "deduplicated": True, "media_id": media_id, "message_id": cached.get("message_id")}
                )
            msg = await self.post_stale_item(item)
            self.dedup_cache.record(dedup_key, {"message_id": str(msg.id)})
        self.audit_log.record(
            "stale_card_posted",
            endpoint="/webhook/stale",
            media_id=media_id,
            title=str(item.get("title") or ""),
            message_id=str(msg.id),
            outcome="posted",
        )
        return web.json_response({"ok": True, "media_id": media_id, "message_id": str(msg.id)})

    async def _http_warn_webhook(self, request: web.Request) -> web.Response:
        if not self._auth_ok(request):
            self.audit_log.record("webhook_auth_failed", endpoint="/webhook/warn", outcome="unauthorized")
            return web.json_response({"error": "unauthorized"}, status=401)
        payload, err = await self._parse_json_object(request, "/webhook/warn")
        if err is not None or payload is None:
            return err  # type: ignore[return-value]
        self._metrics["webhooks_received"] += 1
        validated, err_code, err_msg = validate_warn_payload(payload)
        if err_code is not None or validated is None:
            self.audit_log.record("webhook_invalid", endpoint="/webhook/warn", outcome=err_code)
            return web.json_response({"error": err_msg or "invalid payload"}, status=400)
        valid_items = validated["items"]
        warn_days = validated["warn_days"]
        purge_days = validated["purge_days"]
        grace_days = validated["grace_days"]
        manual_notice = validated["manual_notice"]
        dedup_key = validated["dedup_key"]
        async with self.dedup_lock:
            cached = self.dedup_cache.get(dedup_key)
            if cached is not None:
                self._metrics["webhooks_deduped"] += 1
                self.audit_log.record(
                    "webhook_deduplicated",
                    endpoint="/webhook/warn",
                    item_count=len(valid_items),
                    manual_notice=manual_notice,
                    message_id=cached.get("message_id"),
                    outcome="deduplicated",
                )
                return web.json_response(
                    {
                        "ok": True,
                        "deduplicated": True,
                        "posted": len(valid_items),
                        "message_id": cached.get("message_id"),
                    }
                )
            msg = await self.post_warn_digest(valid_items, warn_days, purge_days, grace_days, manual_notice=manual_notice)
            self.dedup_cache.record(dedup_key, {"message_id": str(msg.id)})
        self.audit_log.record(
            "warn_digest_posted",
            endpoint="/webhook/warn",
            item_count=len(valid_items),
            warn_days=warn_days,
            purge_days=purge_days,
            manual_notice=manual_notice,
            message_id=str(msg.id),
            outcome="posted",
        )
        return web.json_response({"ok": True, "posted": len(valid_items), "message_id": str(msg.id)})


REPLAY_ENDPOINTS = ("/webhook", "/webhook/seerr", "/webhook/stale", "/webhook/warn")
_REPLAY_MAX_BYTES = 2 * 1024 * 1024
_TITLE_YEAR_RE = re.compile(r"^(.*?)\s*\(((?:19|20)\d{2})\)\s*$")


def _extract_seasons_from_webhook(payload: dict[str, Any], req_obj: dict[str, Any]) -> list[int]:
    seasons: set[int] = set()
    raw_seasons = req_obj.get("seasons")
    if isinstance(raw_seasons, list):
        for s in raw_seasons:
            if isinstance(s, dict):
                num = _coerce_int(s.get("seasonNumber"))
            else:
                num = _coerce_int(s)
            if num is not None and num > 0:
                seasons.add(num)
    elif isinstance(raw_seasons, str):
        for tok in re.findall(r"\d+", raw_seasons):
            val = int(tok)
            if val > 0:
                seasons.add(val)

    raw_extra = payload.get("extra")
    if isinstance(raw_extra, list):
        for extra in raw_extra:
            if not isinstance(extra, dict):
                continue
            name = str(extra.get("name") or "").strip().lower()
            if "season" in name:
                val_str = str(extra.get("value") or "")
                for tok in re.findall(r"\d+", val_str):
                    val = int(tok)
                    if val > 0:
                        seasons.add(val)
    return sorted(seasons)


def simulate_webhook_replay(
    payload: Any,
    endpoint: str = "/webhook/seerr",
) -> dict[str, Any]:
    """Offline webhook parser, router, dedup-key generator, and Discord embed simulator (zero network calls)."""
    norm_ep = (endpoint or "/webhook/seerr").strip()
    if norm_ep not in REPLAY_ENDPOINTS:
        raise ValueError(f"Unsupported endpoint {endpoint!r}; expected one of: {', '.join(REPLAY_ENDPOINTS)}")
    if not isinstance(payload, dict):
        raise ValueError("Webhook payload must be a JSON object")

    if norm_ep in ("/webhook", "/webhook/seerr"):
        raw_ntype = payload.get("notification_type")
        if raw_ntype is not None and not isinstance(raw_ntype, str):
            raise ValueError("notification_type must be a string")
        ntype = (raw_ntype or "").strip()
        if ntype == "TEST_NOTIFICATION":
            return {
                "ok": True,
                "version": VERSION,
                "offline": True,
                "endpoint": norm_ep,
                "notification_type": ntype,
                "action": "test_notification",
                "dedup_key": None,
                "routing": None,
                "embeds": [],
                "buttons": [],
            }
        if ntype != "MEDIA_PENDING":
            return {
                "ok": True,
                "version": VERSION,
                "offline": True,
                "endpoint": norm_ep,
                "notification_type": ntype,
                "action": "ignored",
                "ignored": ntype,
                "dedup_key": None,
                "routing": None,
                "embeds": [],
                "buttons": [],
            }

        raw_req = payload.get("request")
        if raw_req is not None and not isinstance(raw_req, dict):
            raise ValueError("request must be a JSON object")
        req_obj = raw_req if isinstance(raw_req, dict) else {}
        raw_media = payload.get("media")
        if raw_media is not None and not isinstance(raw_media, dict):
            raise ValueError("media must be a JSON object")
        media_obj = raw_media if isinstance(raw_media, dict) else {}

        req_id = _coerce_int(req_obj.get("request_id"))
        if req_id is None:
            req_id = _coerce_int(req_obj.get("id"))
        if req_id is None or req_id <= 0:
            raise ValueError("missing or invalid positive integer request_id")

        raw_mtype = str(
            media_obj.get("media_type")
            or media_obj.get("mediaType")
            or req_obj.get("type")
            or payload.get("media_type")
            or "movie"
        ).strip().lower()
        mtype = "tv" if raw_mtype in ("tv", "series", "show") else "movie"

        tmdb_id = _coerce_int(media_obj.get("tmdbId"))
        if tmdb_id is None:
            tmdb_id = _coerce_int(media_obj.get("tmdb_id"))
        if tmdb_id is not None and tmdb_id <= 0:
            tmdb_id = None

        raw_title = str(
            payload.get("title")
            or media_obj.get("title")
            or media_obj.get("name")
            or payload.get("subject")
            or ""
        ).strip()
        year = str(payload.get("year") or media_obj.get("year") or "").strip()
        if not year and raw_title:
            m_yr = _TITLE_YEAR_RE.match(raw_title)
            if m_yr:
                raw_title = m_yr.group(1).strip()
                year = m_yr.group(2)
        title = raw_title or f"{mtype.upper()} #{tmdb_id or req_id}"

        req_by = req_obj.get("requestedBy") if isinstance(req_obj.get("requestedBy"), dict) else {}
        requester = str(
            req_obj.get("requestedBy_username")
            or req_obj.get("requestedBy_email")
            or req_obj.get("requester")
            or req_by.get("plexUsername")
            or req_by.get("displayName")
            or req_by.get("username")
            or req_by.get("email")
            or payload.get("requestedBy_username")
            or "unknown"
        ).strip() or "unknown"

        overview = str(payload.get("message") or payload.get("overview") or media_obj.get("overview") or "").strip()
        poster_path = str(payload.get("image") or media_obj.get("posterPath") or media_obj.get("poster_path") or "").strip() or None
        seasons = _extract_seasons_from_webhook(payload, req_obj) if mtype == "tv" else []
        total_seasons = _coerce_int(media_obj.get("numberOfSeasons"))
        if total_seasons is None:
            total_seasons = _coerce_int(payload.get("total_seasons"))

        prof = resolve_request_profile(req_data={}, webhook_payload=payload)
        dedup_key = compute_seerr_dedup_key(ntype, req_id)
        embed = build_request_embed(
            request_id=req_id,
            media_type=mtype,
            title=title,
            year=year,
            requester=requester,
            overview=overview,
            poster_path=poster_path,
            requested_seasons=seasons,
            total_seasons=total_seasons,
            tmdb_id=tmdb_id,
            is_4k=bool(prof["is_4k"]),
            profile_id=prof["profile_id"],
            profile_name=str(prof["profile_name"] or ""),
            root_folder=str(prof["root_folder"] or ""),
        )
        buttons = request_button_specs(req_id, mtype, seasons)
        channel_slot = "4k" if (prof["is_4k"] and DISCORD_4K_CHANNEL_ID > 0) else "standard"
        return {
            "ok": True,
            "version": VERSION,
            "offline": True,
            "endpoint": norm_ep,
            "notification_type": ntype,
            "action": "post_pending_request",
            "request_id": req_id,
            "media_type": mtype,
            "title": title,
            "year": year,
            "requester": requester,
            "seasons": seasons,
            "dedup_key": dedup_key,
            "routing": {
                **prof,
                "channel_slot": channel_slot,
            },
            "embeds": [embed_to_dict(embed)],
            "buttons": buttons,
        }

    if norm_ep == "/webhook/stale":
        media_id = _coerce_int(payload.get("media_id"))
        if media_id is None or media_id <= 0:
            raise ValueError("missing or invalid positive integer media_id")
        for day_field in ("warn_days", "purge_days"):
            raw_d = payload.get(day_field)
            if raw_d is not None and raw_d != "":
                parsed_d = _coerce_int(raw_d)
                if parsed_d is None or parsed_d <= 0:
                    raise ValueError(f"{day_field} must be a positive integer")
        norm_item = dict(payload)
        norm_item["media_id"] = media_id
        dedup_key = compute_stale_dedup_key(media_id)
        embed = build_stale_embed(norm_item)
        buttons = stale_button_specs(media_id)
        return {
            "ok": True,
            "version": VERSION,
            "offline": True,
            "endpoint": norm_ep,
            "action": "post_stale_item",
            "media_id": media_id,
            "dedup_key": dedup_key,
            "routing": {
                "target_channel_id": DISCORD_CHANNEL_ID,
                "channel_slot": "standard",
            },
            "embeds": [embed_to_dict(embed)],
            "buttons": buttons,
        }

    # /webhook/warn
    validated, err_code, err_msg = validate_warn_payload(payload)
    if err_code is not None or validated is None:
        raise ValueError(err_msg or "invalid warn payload")
    embeds = build_warn_embeds(
        validated["items"],
        validated["warn_days"],
        validated["purge_days"],
        validated["grace_days"],
        manual_notice=validated["manual_notice"],
    )
    return {
        "ok": True,
        "version": VERSION,
        "offline": True,
        "endpoint": norm_ep,
        "action": "post_warn_digest",
        "item_count": len(validated["items"]),
        "warn_days": validated["warn_days"],
        "purge_days": validated["purge_days"],
        "grace_days": validated["grace_days"],
        "manual_notice": validated["manual_notice"],
        "dedup_key": validated["dedup_key"],
        "routing": {
            "target_channel_id": DISCORD_CHANNEL_ID,
            "channel_slot": "standard",
        },
        "embeds": [embed_to_dict(e) for e in embeds],
        "buttons": [],
    }


def _load_replay_payload(source: str) -> Any:
    if source == "-":
        stdin_buf = getattr(sys.stdin, "buffer", None)
        if stdin_buf is not None:
            raw_bytes = stdin_buf.read(_REPLAY_MAX_BYTES + 1)
            if len(raw_bytes) > _REPLAY_MAX_BYTES:
                raise ValueError(f"Stdin payload exceeds {_REPLAY_MAX_BYTES} bytes")
            raw = raw_bytes.decode("utf-8")
        else:
            raw = sys.stdin.read(_REPLAY_MAX_BYTES + 1)
            if len(raw.encode("utf-8", errors="replace")) > _REPLAY_MAX_BYTES:
                raise ValueError(f"Stdin payload exceeds {_REPLAY_MAX_BYTES} bytes")
    else:
        p = Path(source)
        if not p.is_file():
            raise ValueError(f"Webhook payload file not found: {source}")
        size = p.stat().st_size
        if size > _REPLAY_MAX_BYTES:
            raise ValueError(f"Webhook payload file exceeds {_REPLAY_MAX_BYTES} bytes: {source}")
        raw = p.read_text(encoding="utf-8")
    if not raw.strip():
        raise ValueError("Webhook payload is empty")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON payload: {exc}") from exc


def format_replay_report(result: dict[str, Any]) -> str:
    lines = [
        f"=== Seerr Discord Approver Offline Webhook Replay (v{result.get('version', VERSION)}) ===",
        f"Endpoint : {result.get('endpoint')}",
        f"Action   : {result.get('action')}",
        f"Dedup Key: {result.get('dedup_key') or '(none)'}",
    ]
    routing = result.get("routing")
    if isinstance(routing, dict):
        tier = routing.get("profile_tier")
        tier_str = f" | tier={tier}" if tier else ""
        ch_id = routing.get("target_channel_id")
        ch_slot = routing.get("channel_slot", "standard")
        lines.append(f"Routing  : channel_slot={ch_slot} (channel_id={ch_id}){tier_str}")
    buttons = result.get("buttons") or []
    if buttons:
        btn_str = ", ".join(f"{b['label']} [{b['custom_id']}]" for b in buttons)
        lines.append(f"Buttons  : {btn_str}")
    embeds = result.get("embeds") or []
    lines.append(f"Embeds   : {len(embeds)}")
    if embeds:
        lines.append(json.dumps(embeds, indent=2))
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seerr-discord-approver",
        description="Discord Gateway bot + webhook receiver for Seerr request approvals and unwatched media reviews.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate required environment configuration and exit without connecting to Discord",
    )
    parser.add_argument(
        "--replay-webhook",
        metavar="JSON_FILE|-",
        default=None,
        help="Offline webhook simulator: parse payload from JSON file (or '-' for stdin), resolve routing & dedup key, and render Discord embed preview with zero network calls",
    )
    parser.add_argument(
        "--endpoint",
        choices=REPLAY_ENDPOINTS,
        default=None,
        help="Target webhook endpoint for --replay-webhook (default: /webhook/seerr)",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit pure JSON output for --replay-webhook",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.replay_webhook is not None and args.check_config:
        parser.error("--replay-webhook cannot be combined with --check-config.")
    if args.endpoint is not None and args.replay_webhook is None:
        parser.error("--endpoint requires --replay-webhook.")

    if args.replay_webhook is not None:
        endpoint = args.endpoint or "/webhook/seerr"
        try:
            payload = _load_replay_payload(args.replay_webhook)
            result = simulate_webhook_replay(payload, endpoint=endpoint)
        except (ValueError, OSError, UnicodeDecodeError) as exc:
            if args.json_output:
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "version": VERSION,
                            "offline": True,
                            "endpoint": endpoint,
                            "error": str(exc),
                        },
                        indent=2,
                    ),
                    flush=True,
                )
            else:
                print(f"ERROR: {exc}", file=sys.stderr, flush=True)
            raise SystemExit(2)
        if args.json_output:
            print(json.dumps(result, indent=2), flush=True)
        else:
            print(format_replay_report(result), flush=True)
        return

    missing = [
        name
        for name, ok in (
            ("DISCORD_BOT_TOKEN", bool(DISCORD_BOT_TOKEN)),
            ("DISCORD_CHANNEL_ID", bool(DISCORD_CHANNEL_ID)),
            ("DISCORD_OWNER_IDS/DISCORD_OWNER_ID", bool(OWNER_IDS)),
        )
        if not ok
    ]
    if args.check_config:
        if missing:
            raise SystemExit(f"Missing required configuration: {', '.join(missing)}")
        if not (1 <= HTTP_PORT <= 65535):
            raise SystemExit(f"Invalid HTTP_PORT={HTTP_PORT}; must be between 1 and 65535.")
        warnings: list[str] = []
        if not WEBHOOK_SECRET:
            warnings.append("WEBHOOK_SECRET is empty; webhook endpoints will accept unauthenticated requests")
            log.warning("%s", warnings[-1])
        print(
            json.dumps(
                {
                    "ok": True,
                    "version": VERSION,
                    "http_port": HTTP_PORT,
                    "has_4k_channel": DISCORD_4K_CHANNEL_ID > 0,
                    "webhook_auth_enabled": bool(WEBHOOK_SECRET),
                    "warnings": warnings,
                }
            )
        )
        return
    if not _HAS_RUNTIME_DEPS:
        raise SystemExit("Missing runtime dependencies (discord.py, aiohttp). Install with: pip install -r requirements.txt")
    if missing:
        raise SystemExit("DISCORD_BOT_TOKEN, DISCORD_CHANNEL_ID, and DISCORD_OWNER_IDS/DISCORD_OWNER_ID are required.")
    bot = SeerrApproverBot()
    bot.run(DISCORD_BOT_TOKEN, log_handler=None)


if __name__ == "__main__":
    main()
