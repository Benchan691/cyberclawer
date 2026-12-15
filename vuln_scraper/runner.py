from __future__ import annotations

import asyncio
import inspect
import json
import logging
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import scrape_runs
from .client import (
    CaptchaRequiredError,
    FetchError,
    FetchResult,
    WAFChallengeError,
    ScraperClient,
    looks_like_captcha_gate,
    looks_like_waf_challenge,
)
from .config import ScraperSettings, error_log_path_for_settings, random_user_agent
from .email_alerts import load_email_alert_config, notify_scrape_failures
from .error_log import ScraperErrorLog, install_run_log_handler
from .models import ListEntry, ListPage, VulnerabilityId
from .mongo import (
    MongoClientFactory,
    MongoSyncResult,
    build_mongo_document,
    collection_from_settings,
    documents_content_match,
    existing_documents_by_id,
    existing_identity_keys,
    sync_records_to_collection,
)
from .schema_v2 import PROVIDER_SCHEMAS
from .scrapers import ScraperProvider
from .table_extractor import extract_raw_tables
from .timestamps import record_updated_at_or_after
from .sync_state import SyncContext

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[dict[str, Any]], None]


@dataclass(slots=True)
class Checkpoint:
    completed_identity_keys: set[str] = field(default_factory=set)
    last_list_page: int = 0
    total_pages: int | None = None
    total_records: int | None = None
    failed: dict[str, dict[str, Any]] = field(default_factory=dict)
    providers: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> "Checkpoint":
        if not path.exists():
            return cls()

        text = path.read_text(encoding="utf-8")
        if not text.strip():
            return cls()
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("checkpoint JSON must be an object")
        failed_items = data.get("failed", [])
        failed = {
            item["identity"]: item
            for item in failed_items
            if isinstance(item, dict) and item.get("identity")
        }
        raw_providers = data.get("providers", {})
        providers = {
            str(key): dict(value)
            for key, value in raw_providers.items()
            if isinstance(value, dict)
        } if isinstance(raw_providers, dict) else {}
        return cls(
            completed_identity_keys=set(
                data.get("completed_identity_keys", data.get("completed_avd_ids", []))
            ),
            last_list_page=int(data.get("last_list_page", 0)),
            total_pages=data.get("total_pages"),
            total_records=data.get("total_records"),
            failed=failed,
            providers=providers,
        )

    def provider_value(self, provider: str, key: str) -> Any:
        return self.providers.get(provider, {}).get(key)

    def set_provider_value(self, provider: str, key: str, value: Any) -> None:
        self.providers.setdefault(provider, {})[key] = value

    def save(self, path: Path) -> None:
        payload = {
            "updated_at": datetime.now(UTC).isoformat(),
            "completed_identity_keys": sorted(self.completed_identity_keys),
            "last_list_page": self.last_list_page,
            "total_pages": self.total_pages,
            "total_records": self.total_records,
            "failed": sorted(self.failed.values(), key=lambda item: item.get("identity", "")),
            "providers": self.providers,
        }
        _write_json_atomic(path, payload)


class ScraperRunner:
    def __init__(
        self,
        settings: ScraperSettings,
        *,
        progress_callback: ProgressCallback | None = None,
        mongo_client_factory: MongoClientFactory | None = None,
        provider: ScraperProvider | None = None,
        cnvd_session: object | None = None,
        stop_on_first_known: bool | None = None,
        stop_on_unchanged_content: bool = False,
        updated_since: datetime | None = None,
        sync_context: SyncContext | None = None,
        recover_abandoned_scrapes: bool = False,
    ) -> None:
        self.progress_callback = progress_callback
        self.mongo_client_factory = mongo_client_factory
        if provider is None:
            raise ValueError("provider is required")
        self.provider = provider
        self._cnvd_session = cnvd_session
        self._stop_on_first_known_override = stop_on_first_known
        self._stop_on_unchanged_content = stop_on_unchanged_content
        self._updated_since = updated_since
        self.sync_context = sync_context
        self.recover_abandoned_scrapes = recover_abandoned_scrapes
        self._active_sync_context: SyncContext | None = None
        self._existing_documents: dict[str, dict[str, Any]] = {}
        self.stop_reason: str | None = None
        self.settings = settings.for_provider(
            self.provider.key,
            default_collection=self.provider.default_mongo_collection,
            default_request_delay=getattr(self.provider, "default_request_delay", None),
            default_concurrency=getattr(self.provider, "default_concurrency", None),
        ).normalized()
        self.checkpoint = Checkpoint.load(self.settings.checkpoint_file)
        if sync_context is None:
            self._prune_stale_provider_failures()
        effective_updated_since = getattr(self.provider, "updated_since_for_run", None)
        if effective_updated_since is not None and sync_context is None:
            self._updated_since = effective_updated_since(self._updated_since)
        self._recovered_ids: list[str] = []
        self._recovery_attempted_ids: set[str] = set()
        self.run_failed: dict[str, dict[str, Any]] = {}
        self.records_by_id: dict[str, dict[str, Any]] = {}
        self.list_order: list[str] = []
        self.selected_ids: list[str] = []
        self.selection_finalized = False
        self.detail_fetch_count = 0
        self.expanded_entry_ids: dict[str, list[str]] = {}
        self.mongo_result = MongoSyncResult()
        self._cnvd_session_refreshed_urls: set[str] = set()
        self._error_log = ScraperErrorLog.for_settings(
            self.settings.data_dir,
            self.settings.error_log,
        )
        install_run_log_handler(self.settings.data_dir, self.settings.error_log)

    async def run(self) -> dict[str, Any]:
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)

        self._emit(phase="starting")
        if self.provider.key == "cnvd":
            await self._prepare_cnvd_session()

        client_headers = None
        request_headers = getattr(self.provider, "request_headers", None)
        if request_headers is not None:
            client_headers = request_headers()

        client_kwargs = {
            "delay": self.settings.request_delay,
            "retries": self.settings.retries,
            "backoff_base": self.settings.backoff_base,
            "backoff_max": self.settings.backoff_max,
            "backoff_jitter": self.settings.backoff_jitter,
            "timeout": self.settings.timeout,
            "headers": client_headers,
        }
        dns_fallback = getattr(self.provider, "dns_fallback", None)
        if dns_fallback is not None:
            client_kwargs["dns_fallback"] = dns_fallback
        async with ScraperClient(**client_kwargs) as client:
            self._inject_cnvd_cookies(client)
            return await self._finalize_run_output(await self._run_with_client(client))

    async def _run_with_client(self, client: ScraperClient) -> dict[str, Any]:
        if self.sync_context is None:
            await self._retry_cnvd_details(client)
        elif not self.settings.mongo_enabled:
            raise ValueError("resumable catch-up requires MongoDB sync")
        if self.settings.mongo_enabled:
            return await self._run_mongo_update_with_client(client)

        await self._scrape_matching_records(client)
        output = self._build_output()
        _write_json_atomic(self.settings.output_file, output)
        self.checkpoint.save(self.settings.checkpoint_file)
        self._emit(phase="completed")
        return output

    async def _run_mongo_update_with_client(self, client: ScraperClient) -> dict[str, Any]:
        mongo_client, collection = collection_from_settings(
            self.settings,
            client_factory=self.mongo_client_factory,
        )
        runs = None
        run_id = None
        failed = True
        try:
            if scrape_runs.enabled():
                runs = mongo_client[self.settings.mongo_database][f"{self.settings.mongo_collection}_scrape_runs"]
                run_id = scrape_runs.begin(
                    collection, runs, self.provider.key, self.settings.data_dir,
                    recover_abandoned=self.recover_abandoned_scrapes,
                )
            output = await self._update_mongo(client, mongo_client, collection, run_id)
            failed = output.get("stop_reason") == "error" or bool(self.run_failed or self.mongo_result.errors)
            if run_id:
                output["scrape_run_id"] = run_id
            return output
        finally:
            try:
                if run_id:
                    scrape_runs.finish(runs, run_id, failed=failed)
            finally:
                close = getattr(mongo_client, "close", None)
                if close is not None:
                    close()

    async def _update_mongo(
        self, client: ScraperClient, mongo_client: Any, collection: Any, run_id: str | None,
    ) -> dict[str, Any]:
        if self.sync_context is not None:
            from .sync_engine import SyncEngine
            database = mongo_client[self.settings.mongo_database]
            state_collection = database[f"{self.settings.mongo_collection}_sync_state"]
            return await SyncEngine(
                self, collection, state_collection, scrape_run_id=run_id,
            ).run(client)
        storage_provider = self.provider.key
        if storage_provider not in PROVIDER_SCHEMAS:
            storage_provider = self.provider.default_mongo_collection
        if self._stop_on_unchanged_content:
            self._existing_documents = existing_documents_by_id(
                collection,
                provider=storage_provider,
            )
            known_ids = set(self._existing_documents)
        else:
            self._existing_documents = {}
            known_ids = existing_identity_keys(
                collection,
                provider=storage_provider,
            )
        await self._scrape_newest_records(client, known_ids=known_ids)
        output = self._build_output()
        self.checkpoint.save(self.settings.checkpoint_file)
        self._emit(phase="mongo")
        scraped_at = output["scraped_at"]
        self.mongo_result = sync_records_to_collection(
            output["vulnerabilities"],
            self.settings,
            collection,
            scraped_at=scraped_at,
            source={"provider": self.provider.key, "url": self.provider.source_url},
            scrape_run_id=run_id,
        )
        output["mongo_sync"] = self.mongo_result.to_dict()
        if self.mongo_result.errors:
            self.stop_reason = "error"
            output["stop_reason"] = self.stop_reason
        self._emit(phase="mongo-complete", mongo_sync=output["mongo_sync"])
        self._emit(phase="completed")
        return output

    async def _scrape_newest_records(self, client: ScraperClient, *, known_ids: set[str]) -> None:
        if self._updated_since is not None and getattr(self.provider, "catch_up_full_feed", False):
            # Reconcile the bounded feed even when its advisory dates are old or
            # missing, and continue past known items to fill gaps in MongoDB.
            await self._scrape_matching_records(client)
            if self.run_failed:
                self.stop_reason = self.stop_reason or "error"
            elif len(self.selected_ids) >= self.settings.limit:
                self.stop_reason = "limit"
            else:
                self.stop_reason = "exhausted"
            return
        if self._updated_since is not None:
            await self._scrape_updated_since_records(client)
            return
        if self._stop_on_unchanged_content:
            await self._scrape_newest_records_compare_content(client, known_ids=known_ids)
            return

        self.stop_reason = None
        page = 1
        total_pages: int | None = None
        selected_ids: list[str] = list(self._recovered_ids)
        pages_without_new = 0

        while len(selected_ids) < self.settings.limit:
            if total_pages is not None and page > total_pages:
                self.stop_reason = "limit"
                break

            url = self.provider.list_url(page, checkpoint=self.checkpoint)
            logger.info("Fetching newest-update list page %s", page)
            self._emit(phase="list", page=page)
            try:
                list_page = await self._fetch_list_page(client, url, page)
            except CaptchaRequiredError as exc:
                logger.error("captcha required for %s list page %s at %s: %s", self.provider.key, page, url, exc)
                raise
            except FetchError as exc:
                self._record_failure(self._list_failure_identity(), url, exc, phase="list")
                self.stop_reason = "error"
                break

            if not list_page.entries:
                self._handle_empty_list_page(list_page, url=url, page=page)
                break

            self._clear_list_failures(page=page)
            self._merge_list_entries(list_page.entries)
            self.checkpoint.last_list_page = page
            if list_page.total_pages is not None:
                total_pages = list_page.total_pages
                self.checkpoint.total_pages = list_page.total_pages
            if list_page.total_records is not None:
                self.checkpoint.total_records = list_page.total_records

            page_ids = [entry.key for entry in list_page.entries]
            all_known_on_page = bool(page_ids) and all(identity in known_ids for identity in page_ids)
            candidates, hit_overlap_boundary = self._newest_update_targets_for_page(
                list_page.entries,
                known_ids=known_ids,
                selected_count=len(selected_ids),
            )
            await self._fetch_details_for_page(client, candidates, len(selected_ids))

            for entry in candidates:
                for record_id in self._record_ids_for_entry(entry):
                    if record_id in selected_ids:
                        continue
                    record = self.records_by_id.get(record_id)
                    if record:
                        selected_ids.append(record_id)
                        if len(selected_ids) >= self.settings.limit:
                            self.stop_reason = "limit"
                            break
                if len(selected_ids) >= self.settings.limit:
                    break

            self.selected_ids = selected_ids.copy()
            self.checkpoint.save(self.settings.checkpoint_file)
            self._emit(phase="page-complete", page=page)
            if hit_overlap_boundary:
                self.stop_reason = "overlap"
                break
            if all_known_on_page and not candidates:
                if self._stop_on_first_known():
                    pages_without_new += 1
                    if pages_without_new >= 2:
                        self.stop_reason = "overlap"
                        break
                elif page == 1 and total_pages == 2 and not selected_ids:
                    # Heuristic: when there's only a single "older" page, and the
                    # newest page is fully known, stop to avoid overlap churn.
                    self.stop_reason = "overlap"
                    break
                page += 1
                continue
            pages_without_new = 0
            page += 1

        if self.stop_reason is None and len(selected_ids) >= self.settings.limit:
            self.stop_reason = "limit"

        self.selected_ids = selected_ids[: self.settings.limit]
        self.selection_finalized = True

    async def _scrape_updated_since_records(self, client: ScraperClient) -> None:
        if self._updated_since is None:
            raise ValueError("updated-since scrape requires a timestamp boundary")

        self.stop_reason = None
        page = 1
        total_pages: int | None = None
        selected_ids: list[str] = list(self._recovered_ids)

        while len(selected_ids) < self.settings.limit:
            if total_pages is not None and page > total_pages:
                self.stop_reason = "timestamp_boundary"
                break

            url = self.provider.list_url(page, checkpoint=self.checkpoint)
            logger.info("Fetching updated-since list page %s", page)
            self._emit(phase="list", page=page)
            try:
                list_page = await self._fetch_list_page(client, url, page)
            except CaptchaRequiredError as exc:
                logger.error("captcha required for %s list page %s at %s: %s", self.provider.key, page, url, exc)
                raise
            except FetchError as exc:
                self._record_failure(self._list_failure_identity(), url, exc, phase="list")
                self.stop_reason = "error"
                break

            if not list_page.entries:
                self._handle_empty_list_page(list_page, url=url, page=page)
                break

            self._clear_list_failures(page=page)
            self._merge_list_entries(list_page.entries)
            self.checkpoint.last_list_page = page
            if list_page.total_pages is not None:
                total_pages = list_page.total_pages
                self.checkpoint.total_pages = list_page.total_pages
            if list_page.total_records is not None:
                self.checkpoint.total_records = list_page.total_records

            page_has_parseable_timestamps = False
            hit_timestamp_boundary = False
            for entry in list_page.entries:
                if entry.key in self._recovery_attempted_ids:
                    continue
                if self._detail_url_for_entry(entry) is not None and not self._has_detail(entry.key):
                    await self._scrape_detail(client, entry)

                for record_id in self._record_ids_for_entry(entry):
                    record = self.records_by_id.get(record_id)
                    if not record:
                        continue
                    comparison = record_updated_at_or_after(record, self._updated_since)
                    if comparison is None:
                        continue
                    page_has_parseable_timestamps = True
                    if not comparison:
                        if getattr(self.provider, "stop_on_timestamp_boundary", True):
                            hit_timestamp_boundary = True
                            self.stop_reason = "timestamp_boundary"
                            break
                        continue
                    if record_id not in selected_ids:
                        selected_ids.append(record_id)
                    if len(selected_ids) >= self.settings.limit:
                        self.stop_reason = "limit"
                        break
                if self.stop_reason in {"limit", "timestamp_boundary"}:
                    break

            self.selected_ids = selected_ids.copy()
            self.checkpoint.save(self.settings.checkpoint_file)
            self._emit(phase="page-complete", page=page)

            if self.stop_reason in {"limit", "timestamp_boundary"}:
                break
            if not page_has_parseable_timestamps or hit_timestamp_boundary:
                self.stop_reason = "timestamp_boundary"
                break
            page += 1

        if self.stop_reason is None:
            self.stop_reason = "timestamp_boundary"

        self.selected_ids = selected_ids[: self.settings.limit]
        self.selection_finalized = True

    async def _scrape_newest_records_compare_content(
        self,
        client: ScraperClient,
        *,
        known_ids: set[str],
    ) -> None:
        self.stop_reason = None
        page = 1
        total_pages: int | None = None
        selected_ids: list[str] = list(self._recovered_ids)

        while len(selected_ids) < self.settings.limit:
            if total_pages is not None and page > total_pages:
                self.stop_reason = "limit"
                break

            url = self.provider.list_url(page, checkpoint=self.checkpoint)
            logger.info("Fetching newest-update list page %s", page)
            self._emit(phase="list", page=page)
            try:
                list_page = await self._fetch_list_page(client, url, page)
            except CaptchaRequiredError as exc:
                logger.error("captcha required for %s list page %s at %s: %s", self.provider.key, page, url, exc)
                raise
            except FetchError as exc:
                self._record_failure(self._list_failure_identity(), url, exc, phase="list")
                self.stop_reason = "error"
                break

            if not list_page.entries:
                self._handle_empty_list_page(list_page, url=url, page=page)
                break

            self._clear_list_failures(page=page)
            self._merge_list_entries(list_page.entries)
            self.checkpoint.last_list_page = page
            if list_page.total_pages is not None:
                total_pages = list_page.total_pages
                self.checkpoint.total_pages = list_page.total_pages
            if list_page.total_records is not None:
                self.checkpoint.total_records = list_page.total_records

            for entry in list_page.entries:
                if entry.key in self._recovery_attempted_ids:
                    continue
                if len(selected_ids) >= self.settings.limit:
                    self.stop_reason = "limit"
                    break

                if self._detail_url_for_entry(entry) is not None and not self._has_detail(entry.key):
                    await self._scrape_detail(client, entry)

                entry_record_ids = self._record_ids_for_entry(entry)
                record = self.records_by_id.get(entry_record_ids[0]) if entry_record_ids else None
                if not record:
                    continue

                if entry.key in known_ids:
                    if self._record_matches_existing_mongo(record):
                        self.stop_reason = "overlap"
                        break
                    self._existing_documents[entry.key] = build_mongo_document(
                        record,
                        self._mongo_compare_output(),
                    )

                for record_id in entry_record_ids:
                    if record_id not in selected_ids and self.records_by_id.get(record_id):
                        selected_ids.append(record_id)
                        if len(selected_ids) >= self.settings.limit:
                            self.stop_reason = "limit"
                            break

            self.selected_ids = selected_ids.copy()
            self.checkpoint.save(self.settings.checkpoint_file)
            self._emit(phase="page-complete", page=page)
            if self.stop_reason in {"overlap", "limit"}:
                break
            page += 1

        if self.stop_reason is None and len(selected_ids) >= self.settings.limit:
            self.stop_reason = "limit"

        self.selected_ids = selected_ids[: self.settings.limit]
        self.selection_finalized = True

    def _should_refresh_existing_before_stop(self) -> bool:
        return self.settings.mongo_conflict == "overwrite" or (
            self.settings.mongo_conflict == "prompt" and self.settings.mongo_interactive
        )

    def _newest_update_targets_for_page(
        self,
        entries: list[ListEntry],
        *,
        known_ids: set[str],
        selected_count: int,
    ) -> tuple[list[ListEntry], bool]:
        remaining = self.settings.limit - selected_count
        targets: list[ListEntry] = []
        refresh_existing = self._should_refresh_existing_before_stop()
        stop_on_first_known = self._stop_on_first_known() and not refresh_existing
        saw_new = False
        hit_overlap_boundary = False
        for entry in entries:
            if entry.key in self._recovery_attempted_ids:
                continue
            if remaining <= 0:
                break
            if entry.key in known_ids and not refresh_existing:
                if stop_on_first_known and saw_new:
                    hit_overlap_boundary = True
                    break
                continue
            targets.append(entry)
            remaining -= 1
            saw_new = True
        return targets, hit_overlap_boundary

    def _mongo_compare_output(self) -> dict[str, Any]:
        return {
            "scraped_at": datetime.now(UTC).isoformat(),
            "source": {"provider": self.provider.key, "url": self.provider.source_url},
        }

    def _record_matches_existing_mongo(self, record: dict[str, Any]) -> bool:
        if not self._stop_on_unchanged_content:
            return False
        id_type = str(record.get("type") or "").strip().lower()
        code = str(record.get("code") or "").strip()
        if not id_type or not code:
            return False
        key = f"{id_type}:{code}"
        existing = self._existing_documents.get(key)
        if existing is None:
            return False
        document = build_mongo_document(record, self._mongo_compare_output())
        return documents_content_match(existing, document)

    def _stop_on_first_known(self) -> bool:
        if self._stop_on_first_known_override is not None:
            return self._stop_on_first_known_override
        return bool(getattr(self.provider, "stop_on_first_known", False))

    def _uses_cnvd_session(self) -> bool:
        return self.provider.key == "cnvd" and self._cnvd_session is not None

    async def _prepare_cnvd_session(self) -> None:
        from .scrapers.cnvd.session import CNVDSession, CNVDSessionError

        self._cnvd_session_refreshed_urls.clear()
        session = self._cnvd_session
        if session is None:
            session = CNVDSession.for_data_dir(
                self.settings.data_dir,
                max_retries=self.settings.session_max_retries or 50,
                retry_delay=self.settings.session_retry_delay or 0.3,
            )
            self._cnvd_session = session

        if getattr(session, "is_authenticated", False):
            logger.info("Using pre-authenticated CNVD session (%d cookies)", len(session.cookies_for_httpx()))
            return

        logger.info("Refreshing CNVD session cookies before scrape")
        try:
            await asyncio.to_thread(
                session.ensure_authenticated,
                refresh_cookies=True,
                persist_cookies=False,
            )
        except CNVDSessionError as exc:
            raise FetchError(str(exc)) from exc

    def _inject_cnvd_cookies(self, client: ScraperClient) -> None:
        if not self._uses_cnvd_session():
            return
        cookies = self._cnvd_session.cookies_for_httpx()  # type: ignore[union-attr]
        client.inject_cookies(cookies)

    async def _refresh_cnvd_session(self, client: ScraperClient, url: str) -> None:
        if url in self._cnvd_session_refreshed_urls or not self._uses_cnvd_session():
            return
        self._cnvd_session_refreshed_urls.add(url)
        logger.info("Refreshing CNVD session cookies after gate response for %s", url)
        await asyncio.to_thread(
            self._cnvd_session.ensure_authenticated,  # type: ignore[union-attr]
            refresh_cookies=True,
            persist_cookies=False,
        )
        self._inject_cnvd_cookies(client)

    @staticmethod
    def _cnvd_html_blocked(html: str) -> bool:
        return looks_like_captcha_gate(html) or looks_like_waf_challenge(html)

    async def _fetch_cnvd_html(self, client: ScraperClient, url: str) -> Any:
        try:
            result = await client.get_html(url)
        except WAFChallengeError:
            result = None
        if result is not None and not self._cnvd_html_blocked(result.html):
            return result
        await self._refresh_cnvd_session(client, url)
        try:
            result = await client.get_html(url)
        except WAFChallengeError as exc:
            raise FetchError(f"CNVD gate blocked content for {url}", status_code=exc.status_code) from exc
        if self._cnvd_html_blocked(result.html):
            raise FetchError(f"CNVD gate blocked content for {url}")
        return result

    async def _fetch_provider_html(self, client: ScraperClient, url: str) -> Any:
        if self._uses_cnvd_session():
            return await self._fetch_cnvd_html(client, url)
        if self.provider.key == "avd":
            return await self._fetch_avd_html(client, url)
        return await client.get_html(url)

    @staticmethod
    def _client_cookies_snapshot(client: ScraperClient) -> list[dict[str, Any]]:
        cookies: list[dict[str, Any]] = []
        for cookie in client._client.cookies.jar:
            if not cookie.name:
                continue
            cookies.append(
                {
                    "name": cookie.name,
                    "value": cookie.value,
                    "domain": cookie.domain,
                    "path": cookie.path or "/",
                }
            )
        return cookies

    async def _fetch_avd_html(self, client: ScraperClient, url: str) -> FetchResult:
        import requests

        from vuln_scraper.scrapers.avd.h import AVDSigchlError, fetch_via_redirect

        await client.rate_limiter.wait()
        headers = None
        request_headers = getattr(self.provider, "request_headers", None)
        if request_headers is not None:
            headers = request_headers()

        try:
            fetch_kwargs: dict[str, Any] = {
                "headers": headers,
                "cookies": self._client_cookies_snapshot(client),
                "timeout": self.settings.timeout,
            }
            html, final_url, cookies = await asyncio.to_thread(
                fetch_via_redirect,
                url,
                **fetch_kwargs,
            )
            client.inject_cookies(cookies)
            if looks_like_waf_challenge(html) and "<table" not in html.lower():
                logger.info("AVD redirect fetch still blocked for %s; using standard fetch", url)
                return await client.get_html(url)
            return FetchResult(html=html, status_code=200, url=final_url)
        except ImportError as exc:
            logger.warning("AVD sigchl unavailable (%s); using standard fetch for %s", exc, url)
            return await client.get_html(url)
        except AVDSigchlError as exc:
            logger.warning("AVD sigchl solve failed for %s: %s", url, exc)
            return await client.get_html(url)
        except requests.RequestException as exc:
            logger.warning("AVD redirect fetch failed for %s: %s; using standard fetch", url, exc)
            return await client.get_html(url)

    async def _scrape_matching_records(self, client: ScraperClient) -> None:
        page = 1
        total_pages: int | None = None
        selected_ids: list[str] = list(self._recovered_ids)

        while len(selected_ids) < self.settings.limit:
            if total_pages is not None and page > total_pages:
                break

            url = self.provider.list_url(page, checkpoint=self.checkpoint)
            logger.info("Fetching list page %s", page)
            self._emit(phase="list", page=page)
            try:
                list_page = await self._fetch_list_page(client, url, page)
            except CaptchaRequiredError as exc:
                logger.error("captcha required for %s list page %s at %s: %s", self.provider.key, page, url, exc)
                raise
            except FetchError as exc:
                self._record_failure(self._list_failure_identity(), url, exc, phase="list")
                break

            if not list_page.entries:
                self._handle_empty_list_page(list_page, url=url, page=page)
                break

            self._clear_list_failures(page=page)
            self._merge_list_entries(list_page.entries)
            self.checkpoint.last_list_page = page
            if list_page.total_pages is not None:
                total_pages = list_page.total_pages
                self.checkpoint.total_pages = list_page.total_pages
            if list_page.total_records is not None:
                self.checkpoint.total_records = list_page.total_records

            await self._fetch_details_for_page(client, list_page.entries, len(selected_ids))

            for entry in list_page.entries:
                for record_id in self._record_ids_for_entry(entry):
                    if record_id in selected_ids:
                        continue
                    record = self.records_by_id.get(record_id)
                    if record:
                        selected_ids.append(record_id)
                        if len(selected_ids) >= self.settings.limit:
                            break
                if len(selected_ids) >= self.settings.limit:
                    break

            self.selected_ids = selected_ids.copy()
            _write_json_atomic(self.settings.output_file, self._build_output())
            self.checkpoint.save(self.settings.checkpoint_file)
            self._emit(phase="page-complete", page=page)
            page += 1

        self.selected_ids = selected_ids[: self.settings.limit]
        self.selection_finalized = True

    async def _fetch_details_for_page(
        self,
        client: ScraperClient,
        entries: list[ListEntry],
        selected_count: int,
        *,
        ignore_limit: bool = False,
    ) -> None:
        targets = self._detail_targets_for_page(entries, selected_count, ignore_limit=ignore_limit)
        if not targets:
            logger.info("No detail pages to fetch for this page.")
            return

        semaphore = asyncio.Semaphore(max(1, self.settings.concurrency))

        async def scrape_one(entry: ListEntry) -> None:
            async with semaphore:
                await self._scrape_detail(client, entry)

        await asyncio.gather(*(scrape_one(entry) for entry in targets))

    async def _fetch_list_page(self, client: ScraperClient, url: str, page: int) -> Any:
        attempt = 0
        while True:
            try:
                list_type = getattr(self.provider, "list_content_type", getattr(self.provider, "content_type", "html"))
                if list_type == "json":
                    request_factory = getattr(self.provider, "list_json_request", None)
                    if request_factory is not None:
                        request = request_factory(page, checkpoint=self.checkpoint)
                        result = await self._fetch_json_request(client, request)
                    else:
                        headers = await self._provider_request_headers()
                        request_method = str(getattr(self.provider, "request_method", "GET")).upper()
                        if request_method == "POST":
                            payload_factory = getattr(self.provider, "request_payload", None)
                            payload = payload_factory(page) if callable(payload_factory) else None
                            result = await client.post_json(url, json=payload, headers=headers)
                        else:
                            result = await client.get_json(url, headers=headers)
                    parse_kwargs: dict[str, Any] = {"page": page}
                    sync_parser = getattr(self.provider, "parse_sync_list", None)
                    if self._active_sync_context is not None and sync_parser is not None:
                        return sync_parser(result.data, page=page, context=self._active_sync_context,
                                           headers=getattr(result, "headers", {}))
                    if self.provider.key == "cve" and self._updated_since is not None:
                        parse_kwargs["updated_since"] = self._updated_since
                    return self.provider.parse_list(result.data, **parse_kwargs)

                result = await self._fetch_provider_html(client, url)
                return self.provider.parse_list(result.html, page=page)
            except CaptchaRequiredError as exc:
                if attempt + 1 >= self._captcha_attempts():
                    raise
                await self._wait_before_captcha_retry(
                    client,
                    exc,
                    phase="list",
                    url=url,
                    page=page,
                )
                attempt += 1
            except FetchError as exc:
                list_fetch_fallback = getattr(self.provider, "list_fetch_fallback", None)
                if list_fetch_fallback is None:
                    raise
                return await list_fetch_fallback(client, url=url, page=page, error=exc)

        raise FetchError(f"captcha retry attempts exhausted for {url}")

    async def _fetch_json_request(self, client: ScraperClient, request: dict[str, Any]) -> Any:
        finalize_json_request = getattr(self.provider, "finalize_json_request", None)
        if finalize_json_request is not None:
            finalized = finalize_json_request(client, request)
            request = await finalized if inspect.isawaitable(finalized) else finalized
        method = str(request.get("method") or "GET")
        url = str(request.get("url") or "")
        if not url:
            raise FetchError("provider JSON request did not include a URL")
        headers = dict(request.get("headers") or {})
        try:
            if method.upper() == "GET" and "json" not in request and "data" not in request:
                return await client.get_json(url, headers=headers)
            return await client.request_json(
                method,
                url,
                headers=headers,
                json_body=request.get("json"),
                data=request.get("data"),
            )
        except FetchError:
            direct_json_request = getattr(self.provider, "direct_json_request", None)
            if direct_json_request is None:
                raise
            direct_result = direct_json_request(request)
            return await direct_result if inspect.isawaitable(direct_result) else direct_result

    async def _provider_request_headers(self) -> dict[str, str]:
        async_request_headers = getattr(self.provider, "async_request_headers", None)
        if async_request_headers is not None:
            try:
                headers = async_request_headers()
                if inspect.isawaitable(headers):
                    headers = await headers
            except Exception as exc:
                raise FetchError(str(exc)) from exc
            return dict(headers)

        request_headers = getattr(self.provider, "request_headers", None)
        if request_headers is None:
            return {}
        try:
            return dict(request_headers())
        except Exception as exc:
            raise FetchError(str(exc)) from exc

    def _detail_targets_for_page(
        self,
        entries: list[ListEntry],
        selected_count: int,
        *,
        ignore_limit: bool = False,
    ) -> list[ListEntry]:
        remaining = self.settings.limit - selected_count
        targets: list[ListEntry] = []

        for entry in entries:
            if entry.key in self._recovery_attempted_ids:
                continue
            if remaining <= 0 and not ignore_limit:
                break
            if not self._has_detail(entry.key):
                if self._detail_url_for_entry(entry) is None:
                    continue
                targets.append(entry)
                self.detail_fetch_count += 1
            if not ignore_limit:
                remaining -= 1

        return targets

    async def _scrape_detail(self, client: ScraperClient, entry: ListEntry) -> None:
        url = self._detail_url_for_entry(entry)
        if url is None:
            self.records_by_id[entry.key] = entry.to_record(entry.embedded_detail, detail_url=None)
            return
        logger.info("Fetching detail %s", entry.key)
        self._emit(phase="detail", identity=entry.key, type=entry.identity.type, code=entry.identity.code)
        try:
            if getattr(self.provider, "content_type", "html") == "json":
                result, detail = await self._fetch_json_detail(client, entry, url)
                raw_detail_content = result.data
            elif (fetch_html_detail := getattr(self.provider, "fetch_html_detail", None)) is not None:
                raw_detail_content, detail = await fetch_html_detail(client, url)
            else:
                result = await self._fetch_provider_html(client, url)
                raw_detail_content = result.html
                detail = self.provider.parse_detail(result.html).to_dict()
            enrich_detail = getattr(self.provider, "enrich_detail", None)
            if enrich_detail is not None:
                detail = await enrich_detail(client, detail, entry=entry, detail_url=url)
            finalize_detail = getattr(self.provider, "finalize_detail", None)
            if finalize_detail is not None:
                detail = finalize_detail(detail, entry=entry, detail_url=url)
            expand_detail_records = getattr(self.provider, "expand_detail_records", None)
            if expand_detail_records is not None:
                expanded_records = list(expand_detail_records(entry, detail, detail_url=url))
                expanded_ids: list[str] = []
                for record in expanded_records:
                    record_type = str(record.get("type") or "").strip().lower()
                    code = str(record.get("code") or "").strip()
                    if not record_type or not code:
                        continue
                    record_id = f"{record_type}:{code}"
                    if record_id == entry.key or record_id not in self.records_by_id:
                        self.records_by_id[record_id] = record
                    if record_id not in self.list_order:
                        self.list_order.append(record_id)
                    expanded_ids.append(record_id)
                    self.checkpoint.completed_identity_keys.add(record_id)
                    self.checkpoint.failed.pop(record_id, None)
                self.expanded_entry_ids[entry.key] = expanded_ids
                if expanded_ids:
                    self.checkpoint.completed_identity_keys.add(entry.key)
                    self.checkpoint.failed.pop(entry.key, None)
                    return
            raw_tables = extract_raw_tables(raw_detail_content)
            if raw_tables:
                detail["raw_tables"] = raw_tables
            self.records_by_id[entry.key] = entry.to_record(detail, detail_url=url)
            self.checkpoint.completed_identity_keys.add(entry.key)
            self.checkpoint.failed.pop(entry.key, None)
            self.run_failed.pop(entry.key, None)
        except CaptchaRequiredError as exc:
            logger.error(
                "captcha required for %s detail %s at %s: %s",
                self.provider.key,
                entry.key,
                url,
                exc,
            )
            raise
        except Exception as exc:
            detail_failure_fallback = getattr(self.provider, "detail_failure_fallback", None)
            fallback_detail = detail_failure_fallback(entry, error=exc, detail_url=url) if detail_failure_fallback else None
            if fallback_detail is not None:
                self.records_by_id[entry.key] = entry.to_record(fallback_detail, detail_url=url)
                self.checkpoint.completed_identity_keys.add(entry.key)
                self.checkpoint.failed.pop(entry.key, None)
                return
            self.records_by_id[entry.key] = entry.to_record(None, detail_url=url)
            self._record_failure(entry, url, exc, phase="detail")
        finally:
            if self.sync_context is None:
                self.checkpoint.save(self.settings.checkpoint_file)
            self._emit(phase="detail-complete", identity=entry.key, type=entry.identity.type, code=entry.identity.code)

    async def _fetch_json_detail(
        self,
        client: ScraperClient,
        entry: ListEntry,
        detail_url: str,
    ) -> tuple[Any, dict[str, Any]]:
        requests_factory = getattr(self.provider, "detail_json_requests", None)
        if requests_factory is not None:
            requests = list(requests_factory(entry, detail_url=detail_url))
            if not requests:
                raise FetchError("provider JSON detail requests did not include any requests")
            last_error: Exception | None = None
            for request in requests:
                attempt = 0
                refreshed_after_unparseable = False
                while True:
                    try:
                        result = await self._fetch_json_request(client, request)
                        return result, self.provider.parse_detail(result.data).to_dict()
                    except CaptchaRequiredError as exc:
                        if attempt + 1 >= self._captcha_attempts():
                            raise
                        await self._wait_before_captcha_retry(
                            client,
                            exc,
                            phase="detail",
                            url=detail_url,
                            identity=entry.key,
                        )
                        request["headers"] = self.provider.request_headers()
                        attempt += 1
                    except Exception as exc:
                        if (
                            not refreshed_after_unparseable
                            and "did not contain a vulnerability object" in str(exc)
                        ):
                            response_snippet = _short_repr(result.data) if "result" in locals() else "<no response>"
                            logger.warning(
                                "unparseable detail response for %s at %s: %s",
                                entry.key,
                                detail_url,
                                response_snippet,
                            )
                            await self._refresh_captcha_session(client)
                            request["headers"] = self.provider.request_headers()
                            refreshed_after_unparseable = True
                            continue
                        response_snippet = ""
                        if "result" in locals():
                            response_snippet = f"; response={_short_repr(result.data)}"
                        last_error = FetchError(f"{exc}; request_json={request.get('json')!r}{response_snippet}")
                        break
            raise FetchError(f"all provider JSON detail requests failed: {last_error}") from last_error

        request_factory = getattr(self.provider, "detail_json_request", None)
        if request_factory is not None:
            result = await self._fetch_json_request(client, request_factory(entry, detail_url=detail_url))
        else:
            result = await client.get_json(detail_url, headers=await self._provider_request_headers())
        return result, self.provider.parse_detail(result.data).to_dict()

    def _merge_list_entries(self, entries: list[ListEntry]) -> None:
        for entry in entries:
            if entry.key not in self.list_order:
                self.list_order.append(entry.key)
            existing_detail = self.records_by_id.get(entry.key, {}).get("details", {}).get(entry.provider)
            effective_detail = existing_detail if existing_detail is not None else entry.embedded_detail
            detail_url = self._detail_url_for_entry(entry)
            self.records_by_id[entry.key] = entry.to_record(effective_detail, detail_url=detail_url)

    def _build_output(self) -> dict[str, Any]:
        if self.selected_ids or self.selection_finalized:
            ordered_ids = self.selected_ids
        else:
            ordered_ids = [
                identity
                for identity in self.list_order
                if identity in self.records_by_id
            ][: self.settings.limit]
        vulnerabilities = [
            self.records_by_id[identity]
            for identity in ordered_ids[: self.settings.limit]
            if identity in self.records_by_id
            and identity not in self.run_failed
        ]
        return {
            "scraped_at": datetime.now(UTC).isoformat(),
            "source": {"provider": self.provider.key, "url": self.provider.source_url},
            "total": self.checkpoint.total_records or len(self.list_order),
            "result_count": len(vulnerabilities),
            "raw_limit": self.settings.limit,
            "stop_reason": self.stop_reason,
            "failed": sorted(self.run_failed.values(), key=lambda item: item.get("identity", "")),
            "vulnerabilities": vulnerabilities,
        }

    def _list_failure_identity(self) -> str:
        return f"{self.provider.key}:LIST"

    def _list_page_failure_identity(self, page: int) -> str:
        return f"{self.provider.key}:LIST-PAGE-{page}"

    def _handle_empty_list_page(self, list_page: ListPage, *, url: str, page: int) -> None:
        if not list_page.exhausted:
            self._record_failure(self._list_page_failure_identity(page), url, "No rows parsed", phase="list")
            self.stop_reason = "no_rows"
            return

        self._clear_list_failures(page=page)
        self.checkpoint.last_list_page = page
        if list_page.total_pages is not None:
            self.checkpoint.total_pages = list_page.total_pages
        if list_page.total_records is not None:
            self.checkpoint.total_records = list_page.total_records
        self.stop_reason = "timestamp_boundary" if self._updated_since is not None else "exhausted"
        logger.info("Reached the end of %s results at list page %s", self.provider.key, page)

    def _prune_stale_provider_failures(self) -> None:
        prefix = f"{self.provider.key}:"
        current_list_url = self.provider.list_url(1, checkpoint=self.checkpoint)
        for key in list(self.checkpoint.failed):
            if key.startswith(prefix):
                if self.provider.key in {"cnvd", "nvd"} and _transient_fetch_failure(self.checkpoint.failed[key]):
                    continue
                self.checkpoint.failed.pop(key, None)
                continue
            if key in ("LIST",) or key.startswith("LIST-PAGE-"):
                item = self.checkpoint.failed.get(key)
                if isinstance(item, dict) and item.get("url") != current_list_url:
                    self.checkpoint.failed.pop(key, None)

    def _clear_list_failures(self, *, page: int) -> None:
        pending = self.checkpoint.failed.get(self._list_failure_identity())
        if self.provider.key != "nvd" or not pending or pending.get("url") == self.provider.list_url(page, checkpoint=self.checkpoint):
            self.checkpoint.failed.pop(self._list_failure_identity(), None)
        self.checkpoint.failed.pop(self._list_page_failure_identity(page), None)
        self.checkpoint.failed.pop("LIST", None)
        self.checkpoint.failed.pop(f"LIST-PAGE-{page}", None)

    async def _retry_cnvd_details(self, client: ScraperClient) -> None:
        if self.provider.key != "cnvd":
            return
        failures = sorted(list(self.checkpoint.failed.values()), key=lambda item: str(item.get("updated_at", "")))
        for failure in failures:
            if len(self._recovery_attempted_ids) >= self.settings.limit:
                break
            if not str(failure.get("identity", "")).startswith("cnvd:") or failure.get("phase") != "detail":
                continue
            if not _transient_fetch_failure(failure):
                continue
            url = str(failure.get("url") or "")
            parsed_url = urlparse(url)
            if parsed_url.scheme != "https" or parsed_url.netloc != "www.cnvd.org.cn" or not parsed_url.path.startswith("/flaw/show/"):
                continue
            saved = failure.get("entry") or {}
            embedded = dict(saved.get("embedded_detail") or {})
            embedded["_list_summary"] = True
            embedded["reference_links"] = [url]
            code = str(failure.get("code") or str(failure["identity"]).partition(":")[2])
            entry = ListEntry(
                identity=VulnerabilityId(type="CNVD", code=code),
                title=str(saved.get("title") or f"CNVD-{code}"),
                vuln_type=saved.get("vuln_type"),
                disclosure_date=saved.get("disclosure_date"),
                status=saved.get("status"),
                provider="cnvd", source_url=self.provider.source_url,
                embedded_detail=embedded,
            )
            logger.info("Retrying pending CNVD detail %s", entry.key)
            self._recovery_attempted_ids.add(entry.key)
            if entry.key not in self.list_order:
                self.list_order.append(entry.key)
            await self._scrape_detail(client, entry)
            if entry.key not in self.run_failed:
                if not saved.get("title"):
                    record = self.records_by_id[entry.key]
                    record["title"] = record["details"]["cnvd"].get("title") or entry.title
                self._recovered_ids.append(entry.key)

    def _has_detail(self, identity: str) -> bool:
        if identity in self.expanded_entry_ids:
            return bool(self.expanded_entry_ids[identity])
        details = self.records_by_id.get(identity, {}).get("details")
        detail = details.get(self.provider.key) if isinstance(details, dict) else None
        return isinstance(detail, dict) and not detail.get("_list_summary")

    def _record_ids_for_entry(self, entry: ListEntry) -> list[str]:
        expanded_ids = self.expanded_entry_ids.get(entry.key)
        if expanded_ids is not None:
            return expanded_ids
        return [entry.key]

    def _captcha_attempts(self) -> int:
        return max(1, int(getattr(self.provider, "captcha_retries", 0) or 0) + 1)

    def _rotate_provider_user_agent(self) -> None:
        if not hasattr(self.provider, "user_agent"):
            return
        current = self.provider.user_agent
        new_ua = random_user_agent(exclude=current)
        self.provider = replace(self.provider, user_agent=new_ua)
        logger.warning(
            "rotated user-agent for %s after verification required: %s -> %s",
            self.provider.key,
            current,
            new_ua,
        )

    async def _refresh_captcha_session(self, client: ScraperClient) -> None:
        self._rotate_provider_user_agent()
        refresh_session = getattr(client, "refresh_session", None)
        if refresh_session is None:
            return
        request_headers = getattr(self.provider, "request_headers", None)
        headers = request_headers() if request_headers is not None else None
        refreshed = refresh_session(headers)
        if inspect.isawaitable(refreshed):
            await refreshed

    async def _wait_before_captcha_retry(
        self,
        client: ScraperClient,
        error: CaptchaRequiredError,
        **context: Any,
    ) -> None:
        delay = float(getattr(self.provider, "captcha_retry_delay", 10.0) or 0)
        await self._refresh_captcha_session(client)
        logger.warning(
            "captcha required for %s %s; retrying in %.1fs: %s",
            self.provider.key,
            " ".join(f"{key}={value}" for key, value in context.items()),
            delay,
            error,
        )
        await asyncio.sleep(delay)

    def _detail_url_for_entry(self, entry: ListEntry) -> str | None:
        detail_url_for_entry = getattr(self.provider, "detail_url_for_entry", None)
        if detail_url_for_entry is not None:
            return detail_url_for_entry(entry)
        return self.provider.detail_url(entry.display_id)

    def _record_failure(self, identity: str | ListEntry, url: str, error: object, *, phase: str) -> None:
        if isinstance(identity, ListEntry):
            identity_key = identity.key
            id_type = identity.identity.type
            code = identity.identity.code
        else:
            identity_key = identity
            id_type, _, code = identity.partition(":")
        message = str(error)
        logger.warning("%s failed for %s: %s", phase, identity_key, message)
        failure = {
            "identity": identity_key,
            "type": id_type,
            "code": code,
            "phase": phase,
            "url": url,
            "error": message,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        if isinstance(error, FetchError) and error.status_code is not None:
            failure["status_code"] = error.status_code
        if self.provider.key == "cnvd" and isinstance(identity, ListEntry):
            failure["entry"] = asdict(identity)
        self.checkpoint.failed[identity_key] = failure
        self.checkpoint.completed_identity_keys.discard(identity_key)
        self.run_failed[identity_key] = failure
        self._emit(phase=f"{phase}-failed", identity=identity_key, type=id_type, code=code, error=message)
        self._error_log.append(
            provider=self.provider.key,
            phase=phase,
            identity=identity_key,
            url=url,
            error=message,
        )

    async def _finalize_run_output(self, output: dict[str, Any]) -> dict[str, Any]:
        stop_reason = output.get("stop_reason")
        if stop_reason in ("error", "no_rows"):
            failed_count = len(self.run_failed)
            self._error_log.append(
                provider=self.provider.key,
                phase="run-summary",
                identity="",
                url="",
                error=f"run stopped: {stop_reason} ({failed_count} failed item(s))",
                stop_reason=stop_reason,
            )
        self._send_failure_alert(stop_reason)
        error_log_path = error_log_path_for_settings(self.settings)
        if error_log_path is not None:
            output["error_log"] = str(error_log_path)
        return output

    def _send_failure_alert(self, stop_reason: str | None) -> None:
        if not self.run_failed:
            return
        try:
            notify_scrape_failures(
                load_email_alert_config(self.settings.scrapers_config_file),
                data_dir=self.settings.data_dir,
                provider=self.provider.key,
                failures=sorted(self.run_failed.values(), key=lambda item: item.get("identity", "")),
                stop_reason=stop_reason,
            )
        except Exception:
            logger.exception("scrape failure email alert failed for %s", self.provider.key)

    def _emit(self, **event: Any) -> None:
        if self.progress_callback is None:
            return
        payload = {
            "selected_count": len(self.selected_ids),
            "completed_count": len(self.checkpoint.completed_identity_keys),
            "failed_count": len(self.run_failed),
            **event,
        }
        self.progress_callback(payload)


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False),
        encoding="utf-8",
    )
    tmp_path.replace(path)


def _short_repr(value: Any, *, limit: int = 500) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "..."


def _transient_fetch_failure(failure: dict[str, Any]) -> bool:
    status = failure.get("status_code")
    if status is None:
        match = re.search(r"\bHTTP\s+(\d{3})\b", str(failure.get("error") or ""))
        status = int(match.group(1)) if match else None
    return status in {429, 500, 502, 503, 504, 521} or (
        status is None and str(failure.get("error") or "").startswith("Failed to fetch ")
    )
