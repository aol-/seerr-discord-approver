#!/usr/bin/env python3
"""Comprehensive unit & async handler tests for Seerr Discord Approver."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import bot as approver  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeRequest:
    def __init__(
        self,
        body: Any = None,
        *,
        headers: dict[str, str] | None = None,
        raw_error: Exception | None = None,
        path: str = "/webhook/seerr",
    ) -> None:
        self.headers = headers or {}
        self.path = path
        self._body = body
        self._raw_error = raw_error

    async def json(self) -> Any:
        if self._raw_error is not None:
            raise self._raw_error
        return self._body


class FakeMessage:
    def __init__(self, msg_id: int, *, embed: Any = None, view: Any = None) -> None:
        self.id = msg_id
        self.embeds = [embed] if embed is not None else []
        self.view = view
        self.edits: list[dict[str, Any]] = []

    async def edit(self, *, embed: Any = None, view: Any = None) -> None:
        if embed is not None:
            self.embeds = [embed]
        self.view = view
        self.edits.append({"embed": embed, "view": view})


class FakeChannel:
    def __init__(self, channel_id: int) -> None:
        self.id = channel_id
        self.sent: list[dict[str, Any]] = []
        self._counter = channel_id * 1000

    async def send(self, *, embed: Any = None, view: Any = None) -> FakeMessage:
        self._counter += 1
        msg = FakeMessage(self._counter, embed=embed, view=view)
        self.sent.append({"embed": embed, "view": view, "message": msg})
        return msg


class FakeUser:
    def __init__(self, user_id: int, name: str = "owner") -> None:
        self.id = user_id
        self.name = name
        self.mention = f"<@{user_id}>"

    def __str__(self) -> str:
        return self.name


class FakeInteractionResponse:
    def __init__(self) -> None:
        self._done = False
        self.deferred = False
        self.messages: list[dict[str, Any]] = []
        self.edited_views: list[Any] = []

    def is_done(self) -> bool:
        return self._done

    async def defer(self, *, ephemeral: bool = False) -> None:
        self._done = True
        self.deferred = True

    async def send_message(self, content: str, *, ephemeral: bool = False) -> None:
        self._done = True
        self.messages.append({"content": content, "ephemeral": ephemeral})

    async def edit_message(self, *, view: Any = None) -> None:
        self._done = True
        self.edited_views.append(view)


class FakeFollowup:
    def __init__(self) -> None:
        self.messages: list[dict[str, Any]] = []

    async def send(self, content: str, *, ephemeral: bool = False) -> None:
        self.messages.append({"content": content, "ephemeral": ephemeral})


class FakeInteraction:
    def __init__(self, user_id: int, custom_id: str, message: FakeMessage | None = None) -> None:
        self.type = approver.discord.InteractionType.component
        self.user = FakeUser(user_id)
        self.data = {"custom_id": custom_id}
        self.message = message or FakeMessage(999, embed=approver.discord.Embed(title="Test"))
        self.response = FakeInteractionResponse()
        self.followup = FakeFollowup()


def _response_json(resp: Any) -> dict[str, Any]:
    if hasattr(resp, "json") and callable(resp.json):
        return resp.json()
    return json.loads(resp.text)


class TestWebhookAuthAndDedup(unittest.TestCase):
    def test_auth_validation_bearer_raw_header_and_rejection(self) -> None:
        bot = approver.SeerrApproverBot(audit_logger=approver.AuditLogger(None))
        with mock.patch.object(approver, "WEBHOOK_SECRET", "s3cr3t-token"):
            self.assertTrue(bot._auth_ok(FakeRequest(headers={"Authorization": "Bearer s3cr3t-token"})))
            self.assertTrue(bot._auth_ok(FakeRequest(headers={"Authorization": "bearer s3cr3t-token"})))
            self.assertTrue(bot._auth_ok(FakeRequest(headers={"Authorization": "s3cr3t-token"})))
            self.assertTrue(bot._auth_ok(FakeRequest(headers={"X-Webhook-Secret": "s3cr3t-token"})))
            self.assertFalse(bot._auth_ok(FakeRequest(headers={})))
            self.assertFalse(bot._auth_ok(FakeRequest(headers={"Authorization": "Bearer wrong"})))
            self.assertFalse(bot._auth_ok(FakeRequest(headers={"Authorization": "Basic s3cr3t-token"})))
            self.assertFalse(bot._auth_ok(FakeRequest(headers={"X-Webhook-Secret": "s3cr3t-token-extra"})))

        with mock.patch.object(approver, "WEBHOOK_SECRET", ""):
            self.assertTrue(bot._auth_ok(FakeRequest(headers={})))

    def test_dedup_cache_ttl_and_max_entries_eviction(self) -> None:
        clock = FakeClock(500.0)
        cache = approver.WebhookDedupCache(ttl_seconds=60.0, max_entries=2, clock=clock)
        self.assertIsNone(cache.get("k1"))
        cache.record("k1", {"message_id": "1"})
        cache.record("k2", {"message_id": "2"})
        self.assertEqual(cache.get("k1"), {"message_id": "1"})
        # k1 moved to most-recent; inserting k3 must evict k2
        cache.record("k3", {"message_id": "3"})
        self.assertIsNotNone(cache.get("k1"))
        self.assertIsNone(cache.get("k2"))
        self.assertIsNotNone(cache.get("k3"))
        self.assertEqual(len(cache), 2)

        clock.advance(61.0)
        self.assertIsNone(cache.get("k1"))
        self.assertEqual(len(cache), 0)

    def test_audit_logger_redacts_secrets_and_writes_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "audit.jsonl"
            al = approver.AuditLogger(log_path)
            rec = al.record(
                "webhook_received",
                request_id=42,
                authorization="Bearer topsecret",
                nested={"api_key": "abc123", "safe": "ok"},
                custom_path=Path("/tmp/example"),
            )
            self.assertEqual(rec["authorization"], "[REDACTED]")
            self.assertEqual(rec["nested"]["api_key"], "[REDACTED]")
            self.assertEqual(rec["nested"]["safe"], "ok")
            lines = log_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            parsed = json.loads(lines[0])
            self.assertEqual(parsed["event"], "webhook_received")
            self.assertEqual(parsed["request_id"], 42)
            self.assertEqual(parsed["custom_path"], "/tmp/example")
            self.assertNotIn("topsecret", lines[0])
            self.assertNotIn("abc123", lines[0])


class TestProfileRoutingAndHelpers(unittest.TestCase):
    def test_resolve_request_profile_4k_and_standard_variants(self) -> None:
        with (
            mock.patch.object(approver, "DISCORD_CHANNEL_ID", 111),
            mock.patch.object(approver, "DISCORD_4K_CHANNEL_ID", 444),
            mock.patch.object(approver, "SEERR_4K_PROFILE_IDS", {6, 9}),
        ):
            # Explicit boolean is4k on Seerr request
            p1 = approver.resolve_request_profile({"is4k": True, "profileId": 4, "rootFolder": "/movies-4k"})
            self.assertTrue(p1["is_4k"])
            self.assertEqual(p1["profile_tier"], "4k")
            self.assertEqual(p1["target_channel_id"], 444)

            # Standard request
            p2 = approver.resolve_request_profile({"is4k": False, "profileId": 4, "rootFolder": "/movies"})
            self.assertFalse(p2["is_4k"])
            self.assertEqual(p2["profile_tier"], "standard")
            self.assertEqual(p2["target_channel_id"], 111)

            # Mapped 4K profile ID overrides is4k=False
            p3 = approver.resolve_request_profile({"is4k": False, "profileId": 6})
            self.assertTrue(p3["is_4k"])
            self.assertEqual(p3["target_channel_id"], 444)

            # Webhook string boolean + profile name hint
            p4 = approver.resolve_request_profile(
                {},
                webhook_payload={"request": {"is4k": "true", "profileName": "Ultra-HD 2160p"}},
            )
            self.assertTrue(p4["is_4k"])
            self.assertEqual(p4["profile_name"], "Ultra-HD 2160p")
            self.assertEqual(p4["target_channel_id"], 444)

            # Root folder 4K hint when is4k omitted
            p5 = approver.resolve_request_profile({"rootFolder": "/media/movies-4k"})
            self.assertTrue(p5["is_4k"])

        # Fallback to DISCORD_CHANNEL_ID when DISCORD_4K_CHANNEL_ID is unset
        with (
            mock.patch.object(approver, "DISCORD_CHANNEL_ID", 111),
            mock.patch.object(approver, "DISCORD_4K_CHANNEL_ID", 0),
        ):
            p6 = approver.resolve_request_profile({"is4k": True})
            self.assertTrue(p6["is_4k"])
            self.assertEqual(p6["target_channel_id"], 111)

    def test_build_request_embed_4k_vs_standard_and_views(self) -> None:
        e_std = approver.build_request_embed(
            request_id=7,
            media_type="movie",
            title="Arrival",
            year="2016",
            requester="alice",
            overview="Linguist meets visitors.",
            poster_path="/poster.jpg",
            requested_seasons=[],
            total_seasons=None,
            tmdb_id=329865,
            is_4k=False,
        )
        self.assertIn("New Movie Request: Arrival (2016)", e_std.title)
        self.assertNotIn("[4K UHD]", e_std.title)

        e_4k = approver.build_request_embed(
            request_id=8,
            media_type="tv",
            title="Severance",
            year="2022",
            requester="bob",
            overview="Office workers.",
            poster_path=None,
            requested_seasons=[1, 2],
            total_seasons=2,
            tmdb_id=95396,
            is_4k=True,
            profile_id=6,
            root_folder="/tv-4k",
        )
        self.assertIn("[4K UHD]", e_4k.title)
        field_map = {f.name: f.value for f in e_4k.fields}
        self.assertIn("4K UHD", field_map["Quality Profile"])
        self.assertEqual(field_map["Root Folder"], "`/tv-4k`")
        self.assertIn("Multi-season", field_map["Seasons"])

        v_multi = approver.build_request_view(8, "tv", [2, 3])
        cids = [c.custom_id for c in v_multi.children]
        self.assertEqual(cids, ["seerr:approve:8", "seerr:s1:8:2", "seerr:decline:8", "seerr:block:8"])

        v_single = approver.build_request_view(9, "tv", [1])
        self.assertEqual([c.custom_id for c in v_single.children], ["seerr:approve:9", "seerr:decline:9", "seerr:block:9"])

    def test_sab_slot_matching_and_warn_embed_chunking(self) -> None:
        self.assertTrue(approver._sab_slot_matches("Dune.Part.Two.2024.2160p.WEB-DL", "Dune: Part Two", "movie", "2024"))
        self.assertFalse(approver._sab_slot_matches("Dune.Messiah.2026.1080p", "Dune: Part Two", "movie", "2024"))
        self.assertTrue(approver._sab_slot_matches("Severance.S02E01.2160p", "Severance", "tv", "2022"))
        self.assertFalse(approver._sab_slot_matches("IT.2017.1080p", "IT", "movie", "2017"))

        items = [
            {
                "media_id": i,
                "title": f"Movie {i}",
                "year": "2020",
                "media_type": "movie",
                "size_gb": 10.5,
                "days_available": 95,
                "requester": "alice",
                "requester_plays": 0,
                "total_plays": 0,
            }
            for i in range(1, 18)
        ]
        embeds = approver.build_warn_embeds(items, warn_days=90, purge_days=120, grace_days=30)
        self.assertEqual(len(embeds), 2)
        self.assertIn("[1/2]", embeds[0].title)
        self.assertIn("[2/2]", embeds[1].title)


class TestAsyncWebhookAndButtonHandlers(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmpdir.name)
        self.clock = FakeClock(2000.0)
        self.audit_path = self.tmp_path / "audit.jsonl"
        self.bot = approver.SeerrApproverBot(
            dedup_cache=approver.WebhookDedupCache(ttl_seconds=120.0, max_entries=50, clock=self.clock),
            audit_logger=approver.AuditLogger(self.audit_path),
            clock=self.clock,
        )
        self.bot.http_session = object()  # mocked via api_request patch
        self.ch_std = FakeChannel(101)
        self.ch_4k = FakeChannel(404)

        async def _fake_get_channel(channel_id: int | None = None) -> FakeChannel:
            cid = channel_id or 101
            return self.ch_4k if cid == 404 else self.ch_std

        self.bot.get_channel_target = _fake_get_channel  # type: ignore[method-assign]

    async def asyncTearDown(self) -> None:
        self.tmpdir.cleanup()

    async def test_health_and_healthz_readiness(self) -> None:
        with mock.patch.object(self.bot, "is_ready", return_value=False):
            r_unready = await self.bot._http_healthz(FakeRequest())
            self.assertEqual(r_unready.status, 503)
            body = _response_json(r_unready)
            self.assertFalse(body["ok"])
            self.assertFalse(body["discord_ready"])
            self.assertEqual(body["version"], approver.VERSION)

        with mock.patch.object(self.bot, "is_ready", return_value=True):
            self.clock.advance(42.5)
            r_ready = await self.bot._http_healthz(FakeRequest())
            self.assertEqual(r_ready.status, 200)
            body = _response_json(r_ready)
            self.assertTrue(body["ok"])
            self.assertTrue(body["audit_log_enabled"])
            self.assertEqual(body["uptime_seconds"], 42.5)
            self.assertEqual(body["webhooks_received"], 0)
            self.assertEqual(body["webhooks_deduped"], 0)
            self.assertEqual(body["routed_4k"], 0)
            self.assertEqual(body["routed_standard"], 0)
            # Zero secrets ever exposed in /healthz
            serialized = json.dumps(body)
            self.assertNotIn("token", serialized.lower())
            self.assertNotIn("secret", serialized.lower())
            r_legacy = await self.bot._http_health(FakeRequest())
            self.assertEqual(r_legacy.status, 200)

    async def test_seerr_webhook_routing_dedup_and_errors(self) -> None:
        async def _fake_api(_sess: Any, method: str, url: str, _hdrs: Any = None, _body: Any = None) -> tuple[int, Any]:
            if url.endswith("/api/v1/request/55"):
                return 200, {
                    "id": 55,
                    "type": "movie",
                    "is4k": True,
                    "profileId": 6,
                    "rootFolder": "/movies-4k",
                    "media": {"id": 500, "tmdbId": 999, "mediaType": "movie"},
                    "requestedBy": {"plexUsername": "cinephile"},
                }
            if url.endswith("/api/v1/movie/999"):
                return 200, {"title": "Blade Runner 2049", "releaseDate": "2017-10-06", "overview": "Replicant blade runner."}
            if url.endswith("/api/v1/request/56"):
                return 200, {
                    "id": 56,
                    "type": "movie",
                    "is4k": False,
                    "profileId": 4,
                    "media": {"id": 501, "tmdbId": 998, "mediaType": "movie"},
                    "requestedBy": {"plexUsername": "viewer"},
                }
            if url.endswith("/api/v1/movie/998"):
                return 200, {"title": "Memento", "releaseDate": "2000-10-11", "overview": "Short-term memory."}
            return 404, {}

        with (
            mock.patch.object(approver, "WEBHOOK_SECRET", "top-secret"),
            mock.patch.object(approver, "DISCORD_CHANNEL_ID", 101),
            mock.patch.object(approver, "DISCORD_4K_CHANNEL_ID", 404),
            mock.patch.object(approver, "api_request", side_effect=_fake_api),
        ):
            # Unauthorized
            r_unauth = await self.bot._http_seerr_webhook(FakeRequest({"notification_type": "TEST_NOTIFICATION"}))
            self.assertEqual(r_unauth.status, 401)

            hdrs = {"Authorization": "Bearer top-secret"}
            # Malformed JSON
            r_bad = await self.bot._http_seerr_webhook(
                FakeRequest(headers=hdrs, raw_error=json.JSONDecodeError("bad", "{", 1))
            )
            self.assertEqual(r_bad.status, 400)

            # Non-object JSON
            r_list = await self.bot._http_seerr_webhook(FakeRequest(["not", "an", "object"], headers=hdrs))
            self.assertEqual(r_list.status, 400)

            # Test notification (never deduped)
            for _ in range(2):
                r_test = await self.bot._http_seerr_webhook(
                    FakeRequest({"notification_type": "TEST_NOTIFICATION"}, headers=hdrs)
                )
                self.assertEqual(r_test.status, 200)
                self.assertTrue(_response_json(r_test)["test"])

            # Missing request_id
            r_missing = await self.bot._http_seerr_webhook(
                FakeRequest({"notification_type": "MEDIA_PENDING", "request": {}}, headers=hdrs)
            )
            self.assertEqual(r_missing.status, 400)

            # 4K request routes to channel 404
            payload_4k = {"notification_type": "MEDIA_PENDING", "request": {"request_id": "55", "is4k": True}}
            r_4k = await self.bot._http_seerr_webhook(FakeRequest(payload_4k, headers=hdrs))
            self.assertEqual(r_4k.status, 200)
            b_4k = _response_json(r_4k)
            self.assertTrue(b_4k["is_4k"])
            self.assertEqual(b_4k["profile_tier"], "4k")
            self.assertEqual(b_4k["channel_id"], 404)
            self.assertEqual(len(self.ch_4k.sent), 1)
            self.assertEqual(len(self.ch_std.sent), 0)

            # Duplicate within TTL is deduplicated even if retry omits is4k metadata or arrives on /webhook alias
            payload_4k_retry = {"notification_type": "MEDIA_PENDING", "request": {"request_id": "55"}}
            r_dup = await self.bot._http_seerr_webhook(FakeRequest(payload_4k_retry, headers=hdrs, path="/webhook"))
            self.assertEqual(r_dup.status, 200)
            self.assertTrue(_response_json(r_dup)["deduplicated"])
            self.assertEqual(len(self.ch_4k.sent), 1)
            audit_rows = [json.loads(ln) for ln in self.audit_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(audit_rows[-1]["endpoint"], "/webhook")
            self.assertEqual(audit_rows[-1]["event"], "webhook_deduplicated")

            # After TTL expiry, same request posts again
            self.clock.advance(125.0)
            r_after = await self.bot._http_seerr_webhook(FakeRequest(payload_4k, headers=hdrs))
            self.assertEqual(r_after.status, 200)
            self.assertFalse(_response_json(r_after).get("deduplicated", False))
            self.assertEqual(len(self.ch_4k.sent), 2)

            # Standard HD request routes to channel 101
            r_std = await self.bot._http_seerr_webhook(
                FakeRequest({"notification_type": "MEDIA_PENDING", "request": {"id": 56}}, headers=hdrs)
            )
            self.assertEqual(r_std.status, 200)
            self.assertEqual(_response_json(r_std)["channel_id"], 101)
            self.assertEqual(len(self.ch_std.sent), 1)

            # Verify /healthz runtime counters accurately reflect deliveries, dedups, 4K & standard routing
            with mock.patch.object(self.bot, "is_ready", return_value=True):
                hz = _response_json(await self.bot._http_healthz(FakeRequest()))
            # 2 TEST_NOTIFICATION + 1 missing_req_id + 1 initial 4K + 1 dup 4K + 1 post-TTL 4K + 1 std = 7 received
            self.assertEqual(hz["webhooks_received"], 7)
            self.assertEqual(hz["webhooks_deduped"], 1)
            self.assertEqual(hz["routed_4k"], 2)
            self.assertEqual(hz["routed_standard"], 1)

    async def test_warn_and_stale_webhook_parsing_and_dedup(self) -> None:
        with mock.patch.object(approver, "WEBHOOK_SECRET", "warn-secret"):
            hdrs = {"X-Webhook-Secret": "warn-secret"}
            # Missing / invalid items & negative media_id / non-positive warn_days
            r_empty = await self.bot._http_warn_webhook(FakeRequest({"items": []}, headers=hdrs))
            self.assertEqual(r_empty.status, 400)
            r_bad_item = await self.bot._http_warn_webhook(
                FakeRequest({"items": [{"title": "No ID"}]}, headers=hdrs)
            )
            self.assertEqual(r_bad_item.status, 400)
            r_neg_id = await self.bot._http_warn_webhook(
                FakeRequest({"items": [{"media_id": -5, "title": "Neg"}]}, headers=hdrs)
            )
            self.assertEqual(r_neg_id.status, 400)
            r_zero_id = await self.bot._http_warn_webhook(
                FakeRequest({"items": [{"media_id": 0, "title": "Zero"}]}, headers=hdrs)
            )
            self.assertEqual(r_zero_id.status, 400)
            r_bad_days = await self.bot._http_warn_webhook(
                FakeRequest({"warn_days": -10, "items": [{"media_id": 77, "title": "Tenet"}]}, headers=hdrs)
            )
            self.assertEqual(r_bad_days.status, 400)

            warn_payload = {
                "warn_days": 90,
                "purge_days": 120,
                "manual_notice": False,
                "items": [
                    {
                        "media_id": 77,
                        "title": "Tenet",
                        "year": "2020",
                        "media_type": "movie",
                        "size_gb": 22.5,
                        "days_available": 92,
                        "requester": "bob",
                    }
                ],
            }
            r_ok = await self.bot._http_warn_webhook(FakeRequest(warn_payload, headers=hdrs))
            self.assertEqual(r_ok.status, 200)
            self.assertEqual(_response_json(r_ok)["posted"], 1)
            self.assertEqual(len(self.ch_std.sent), 1)

            # Duplicate digest within TTL deduped
            r_dup = await self.bot._http_warn_webhook(FakeRequest(warn_payload, headers=hdrs))
            self.assertTrue(_response_json(r_dup)["deduplicated"])
            self.assertEqual(len(self.ch_std.sent), 1)

            # Stale webhook validation & dedup
            r_stale_bad = await self.bot._http_stale_webhook(FakeRequest({"title": "Missing"}, headers=hdrs))
            self.assertEqual(r_stale_bad.status, 400)

            stale_payload = {"media_id": 88, "title": "Old Film", "media_type": "movie", "size_gb": 15.0}
            r_stale = await self.bot._http_stale_webhook(FakeRequest(stale_payload, headers=hdrs))
            self.assertEqual(r_stale.status, 200)
            r_stale_dup = await self.bot._http_stale_webhook(FakeRequest(stale_payload, headers=hdrs))
            self.assertTrue(_response_json(r_stale_dup)["deduplicated"])
            self.assertEqual(len(self.ch_std.sent), 2)

            # Verify audit JSONL recorded structured events
            audit_lines = [json.loads(ln) for ln in self.audit_path.read_text(encoding="utf-8").splitlines()]
            events = [row["event"] for row in audit_lines]
            self.assertIn("warn_digest_posted", events)
            self.assertIn("stale_card_posted", events)
            self.assertIn("webhook_deduplicated", events)

            with mock.patch.object(self.bot, "is_ready", return_value=True):
                hz = _response_json(await self.bot._http_healthz(FakeRequest()))
            self.assertGreaterEqual(hz["webhooks_received"], 4)
            self.assertEqual(hz["webhooks_deduped"], 2)

    async def test_owner_lock_and_audit_keep_button_state_update(self) -> None:
        with (
            mock.patch.object(approver, "OWNER_IDS", {9001}),
            mock.patch.object(approver, "AUDITOR_DATA_DIR", self.tmp_path),
        ):
            (self.tmp_path / "stale_review_queue.json").write_text(
                json.dumps([{"media_id": 321, "title": "Solaris", "media_type": "movie", "size_gb": 12.0}]),
                encoding="utf-8",
            )
            # Non-owner rejected
            intr_bad = FakeInteraction(user_id=1234, custom_id="audit:keep:321")
            await self.bot.on_interaction(intr_bad)
            self.assertEqual(len(intr_bad.response.messages), 1)
            self.assertIn("Only the server owner", intr_bad.response.messages[0]["content"])

            # Owner Keep updates state.json and removes from stale_review_queue.json
            intr_ok = FakeInteraction(user_id=9001, custom_id="audit:keep:321")
            await self.bot.on_interaction(intr_ok)
            state = json.loads((self.tmp_path / "state.json").read_text(encoding="utf-8"))
            self.assertIn("kept_at", state["321"])
            stale_after = json.loads((self.tmp_path / "stale_review_queue.json").read_text(encoding="utf-8"))
            self.assertEqual(stale_after, [])


class TestOfflineWebhookReplayCLI(unittest.TestCase):
    def test_replay_seerr_4k_and_standard_from_file_and_stdin(self) -> None:
        with (
            mock.patch.object(approver, "DISCORD_CHANNEL_ID", 111),
            mock.patch.object(approver, "DISCORD_4K_CHANNEL_ID", 444),
            mock.patch.object(approver, "SEERR_4K_PROFILE_IDS", {6}),
            mock.patch.object(approver, "api_request", side_effect=AssertionError("no live network calls")),
            tempfile.TemporaryDirectory() as td,
        ):
            payload_4k = {
                "notification_type": "MEDIA_PENDING",
                "subject": "Dune: Part Two (2024)",
                "message": "Paul Atreides unites with the Fremen.",
                "image": "https://image.tmdb.org/t/p/w300/dune2.jpg",
                "media": {"media_type": "movie", "tmdbId": 693134},
                "request": {
                    "request_id": "101",
                    "requestedBy_username": "cinephile",
                    "is4k": True,
                    "profileId": 6,
                    "rootFolder": "/movies-4k",
                },
            }
            p_file = Path(td) / "seerr_4k.json"
            p_file.write_text(json.dumps(payload_4k), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                approver.main(["--replay-webhook", str(p_file), "--endpoint", "/webhook/seerr", "--json"])
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])
            self.assertTrue(out["offline"])
            self.assertEqual(out["endpoint"], "/webhook/seerr")
            self.assertEqual(out["action"], "post_pending_request")
            self.assertEqual(out["dedup_key"], "seerr:MEDIA_PENDING:101")
            self.assertTrue(out["routing"]["is_4k"])
            self.assertEqual(out["routing"]["profile_tier"], "4k")
            self.assertEqual(out["routing"]["target_channel_id"], 444)
            self.assertEqual(out["routing"]["channel_slot"], "4k")
            self.assertEqual(len(out["embeds"]), 1)
            self.assertIn("[4K UHD]", out["embeds"][0]["title"])
            self.assertIn("Dune: Part Two (2024)", out["embeds"][0]["title"])
            self.assertEqual(out["embeds"][0]["color"], 0x9B59B6)
            self.assertEqual(
                [b["custom_id"] for b in out["buttons"]],
                ["seerr:approve:101", "seerr:decline:101", "seerr:block:101"],
            )

            # Standard multi-season TV request piped via stdin ("-") on /webhook alias
            payload_tv = {
                "notification_type": "MEDIA_PENDING",
                "subject": "Severance (2022)",
                "media": {"media_type": "tv", "tmdbId": 95396, "numberOfSeasons": 2},
                "request": {"id": 202, "requestedBy_username": "alice", "is4k": False},
                "extra": [{"name": "Requested Seasons", "value": "1, 2"}],
            }
            buf_tv = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(payload_tv))),
                redirect_stdout(buf_tv),
            ):
                approver.main(["--replay-webhook", "-", "--endpoint", "/webhook", "--json"])
            out_tv = json.loads(buf_tv.getvalue())
            self.assertTrue(out_tv["ok"])
            self.assertFalse(out_tv["routing"]["is_4k"])
            self.assertEqual(out_tv["routing"]["target_channel_id"], 111)
            self.assertEqual(out_tv["dedup_key"], "seerr:MEDIA_PENDING:202")
            self.assertEqual(out_tv["seasons"], [1, 2])
            self.assertIn("seerr:s1:202:1", [b["custom_id"] for b in out_tv["buttons"]])

    def test_replay_stale_and_warn_and_human_output(self) -> None:
        with mock.patch.object(approver, "DISCORD_CHANNEL_ID", 111):
            stale_payload = {
                "media_id": 88,
                "title": "Old Film",
                "year": "2019",
                "media_type": "movie",
                "size_gb": 18.25,
                "days_available": 135,
                "requester": "bob",
                "warn_days": 90,
                "purge_days": 120,
            }
            buf_s = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(stale_payload))),
                redirect_stdout(buf_s),
            ):
                approver.main(["--replay-webhook", "-", "--endpoint", "/webhook/stale", "--json"])
            out_s = json.loads(buf_s.getvalue())
            self.assertTrue(out_s["ok"])
            self.assertEqual(out_s["dedup_key"], "stale:88")
            self.assertEqual(len(out_s["embeds"]), 1)
            self.assertIn("Old Film (2019)", out_s["embeds"][0]["title"])
            self.assertEqual([b["custom_id"] for b in out_s["buttons"]], ["audit:keep:88", "audit:purge_ask:88"])

            warn_payload = {
                "warn_days": 90,
                "purge_days": 120,
                "manual_notice": False,
                "items": [
                    {
                        "media_id": 77,
                        "title": "Tenet",
                        "year": "2020",
                        "media_type": "movie",
                        "size_gb": 22.5,
                        "days_available": 95,
                        "requester": "alice",
                    }
                ],
            }
            buf_w = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(warn_payload))),
                redirect_stdout(buf_w),
            ):
                approver.main(["--replay-webhook", "-", "--endpoint", "/webhook/warn", "--json"])
            out_w = json.loads(buf_w.getvalue())
            self.assertTrue(out_w["ok"])
            self.assertTrue(out_w["dedup_key"].startswith("warn:"))
            self.assertEqual(out_w["item_count"], 1)
            self.assertIn("Tenet (2020)", out_w["embeds"][0]["description"])

            # Human-readable preview mode
            buf_txt = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(warn_payload))),
                redirect_stdout(buf_txt),
            ):
                approver.main(["--replay-webhook", "-", "--endpoint", "/webhook/warn"])
            txt = buf_txt.getvalue()
            self.assertIn("Offline Webhook Replay", txt)
            self.assertIn(out_w["dedup_key"], txt)

    def test_replay_error_handling_and_cli_conflicts(self) -> None:
        # Missing file under --json emits pure JSON error and exits 2
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                approver.main(["--replay-webhook", "/tmp/does-not-exist-999999.json", "--json"])
        self.assertEqual(ctx.exception.code, 2)
        err = json.loads(buf.getvalue())
        self.assertFalse(err["ok"])
        self.assertIn("not found", err["error"].lower())

        # Invalid payloads (malformed JSON, non-object JSON, non-string notification_type, missing request_id, invalid warn items)
        for ep, raw_in in (
            ("/webhook/seerr", "{bad-json"),
            ("/webhook/seerr", "[]"),
            ("/webhook/seerr", json.dumps({"notification_type": 123})),
            ("/webhook/seerr", json.dumps({"notification_type": "MEDIA_PENDING", "request": {}})),
            ("/webhook/stale", json.dumps({"media_id": -3, "title": "Bad"})),
            ("/webhook/warn", json.dumps({"items": []})),
            ("/webhook/warn", json.dumps({"warn_days": 0, "items": [{"media_id": 1}]})),
        ):
            buf_e = io.StringIO()
            with (
                mock.patch.object(sys, "stdin", io.StringIO(raw_in)),
                redirect_stdout(buf_e),
            ):
                with self.assertRaises(SystemExit) as ctx:
                    approver.main(["--replay-webhook", "-", "--endpoint", ep, "--json"])
            self.assertEqual(ctx.exception.code, 2)
            err_obj = json.loads(buf_e.getvalue())
            self.assertFalse(err_obj["ok"])

        # Malformed non-list extra, javascript: image URL, and NaN size_gb handled safely without crashing
        res_safe = approver.simulate_webhook_replay(
            {
                "notification_type": "MEDIA_PENDING",
                "subject": "Safe Show",
                "image": "javascript:alert(1)",
                "media": {"media_type": "tv"},
                "request": {"id": 99},
                "extra": 123,
            },
            endpoint="/webhook/seerr",
        )
        self.assertTrue(res_safe["ok"])
        self.assertNotIn("thumbnail", res_safe["embeds"][0])
        res_stale_nan = approver.simulate_webhook_replay(
            {"media_id": 5, "title": "Float Guard Test", "size_gb": "nan", "days_available": "inf"},
            endpoint="/webhook/stale",
        )
        self.assertTrue(res_stale_nan["ok"])
        stale_blob = json.dumps(res_stale_nan["embeds"])
        self.assertIn("**0.00 GB**", stale_blob)
        self.assertIn("0 days", stale_blob)
        self.assertNotIn("nan", stale_blob.lower())

        # Conflicting --check-config + --replay-webhook and standalone --endpoint exit 2
        for bad_args in (
            ["--check-config", "--replay-webhook", "-"],
            ["--endpoint", "/webhook/warn"],
        ):
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    approver.main(bad_args)
            self.assertEqual(ctx.exception.code, 2)

    def test_replay_discord_py_event_loop_compat_poster_and_field_clamping(self) -> None:
        # 1. Real discord.py 2.x raises RuntimeError("no running event loop") inside discord.ui.View.__init__()
        def _boom_view(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("no running event loop")

        with (
            mock.patch.object(approver.discord.ui, "View", side_effect=_boom_view),
            mock.patch.object(approver, "SEERR_PUBLIC_URL", "https://seerr.example.test"),
            mock.patch.object(approver, "DISCORD_CHANNEL_ID", 111),
        ):
            # Protocol-relative poster URL, negative tmdbId, and oversized (>1024) embed fields
            res_seerr = approver.simulate_webhook_replay(
                {
                    "notification_type": "MEDIA_PENDING",
                    "subject": "Long Fields Movie (2025)",
                    "image": "//evil.example/x.png",
                    "media": {"media_type": "tv", "tmdbId": -99},
                    "request": {
                        "id": 303,
                        "requestedBy_username": "u" * 2000,
                        "profileName": "Ultra-HD " + ("p" * 2000),
                        "rootFolder": "/media/" + ("r" * 2000),
                        "seasons": list(range(1, 500)),
                    },
                },
                endpoint="/webhook/seerr",
            )
            self.assertTrue(res_seerr["ok"])
            self.assertEqual(
                [b["custom_id"] for b in res_seerr["buttons"]],
                ["seerr:approve:303", "seerr:s1:303:1", "seerr:decline:303", "seerr:block:303"],
            )
            emb = res_seerr["embeds"][0]
            self.assertNotIn("thumbnail", emb)
            self.assertNotIn("url", emb)
            for fld in emb["fields"]:
                self.assertLessEqual(len(fld["value"]), 1024, f"Field {fld['name']} exceeded 1024 chars")

            # Stale replay also succeeds without instantiating discord.ui.View & clamps oversized requester
            res_stale = approver.simulate_webhook_replay(
                {"media_id": 404, "title": "Stale Show", "requester": "x" * 2000},
                endpoint="/webhook/stale",
            )
            self.assertTrue(res_stale["ok"])
            self.assertEqual([b["custom_id"] for b in res_stale["buttons"]], ["audit:keep:404", "audit:purge_ask:404"])
            for fld in res_stale["embeds"][0]["fields"]:
                self.assertLessEqual(len(fld["value"]), 1024)

        # 2. Additional bad poster URLs rejected
        for bad_poster in ("//evil.com/p.jpg", "https://", "http:///nohost.jpg", "/foo/../etc/passwd", "https://ok.com/a b.jpg"):
            self.assertIsNone(approver._sanitize_poster_url(bad_poster))
        self.assertEqual(approver._sanitize_poster_url("/abc.jpg"), "https://image.tmdb.org/t/p/w300/abc.jpg")
        self.assertEqual(approver._sanitize_poster_url("https://image.tmdb.org/t/p/w300/a.jpg"), "https://image.tmdb.org/t/p/w300/a.jpg")

        # 3. _FallbackEmbed.to_dict() preserves explicit color=0
        emb_black = approver.discord.Embed(title="Black", color=0)
        self.assertEqual(approver.embed_to_dict(emb_black)["color"], 0)

        # 4. Raw stdin byte cap enforces byte limit on multi-byte UTF-8 via sys.stdin.buffer
        class _FakeStdinWithBuffer:
            def __init__(self, raw_bytes: bytes) -> None:
                self.buffer = io.BytesIO(raw_bytes)

        oversized_utf8 = ("€" * (approver._REPLAY_MAX_BYTES // 3 + 100)).encode("utf-8")
        with mock.patch.object(sys, "stdin", _FakeStdinWithBuffer(oversized_utf8)):
            with self.assertRaises(ValueError) as ctx:
                approver._load_replay_payload("-")
        self.assertIn("exceeds", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
