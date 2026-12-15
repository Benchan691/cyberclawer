from __future__ import annotations

import copy
import logging
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from . import scrape_runs
from .config import ScraperSettings
from .news_normalizer import NewsNormalizationError, normalize_news_document, source_summary
from .schema_v2 import build_v2_document, ensure_v2_indexes, validate_v2_document
from .sync_state import RSS_CVE_PROVIDERS


MongoClientFactory = Callable[[str], Any]
logger = logging.getLogger(__name__)


@dataclass(slots=True)
class MongoSyncResult:
    inserted: int = 0
    overwritten: int = 0
    deleted: int = 0
    skipped: int = 0
    conflicts: int = 0
    unchanged: int = 0
    errors: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sync_output_to_mongo(
    output: dict[str, Any],
    settings: ScraperSettings,
    *,
    client_factory: MongoClientFactory | None = None,
) -> MongoSyncResult:
    normalized = settings.normalized()
    if not normalized.mongo_enabled:
        return MongoSyncResult()

    factory = client_factory or _default_client_factory
    client = factory(normalized.mongo_uri or "")
    try:
        collection = client[normalized.mongo_database][normalized.mongo_collection]
        _ensure_indexes(collection, normalized.mongo_collection)
        return _sync_records(collection, output, normalized)
    finally:
        close = getattr(client, "close", None)
        if close is not None:
            close()


def sync_records_to_collection(
    records: list[dict[str, Any]],
    settings: ScraperSettings,
    collection: Any,
    *,
    scraped_at: str,
    source: Any,
    scrape_run_id: str | None = None,
) -> MongoSyncResult:
    _ensure_indexes(collection, settings.normalized().mongo_collection)
    output = {
        "scraped_at": scraped_at,
        "source": source,
        "vulnerabilities": records,
    }
    return _sync_records(collection, output, settings.normalized(), scrape_run_id=scrape_run_id)


def redact_mongo_uri(uri: str | None) -> str | None:
    if not uri:
        return uri
    parsed = urlsplit(uri)
    if "@" not in parsed.netloc:
        return uri
    credentials, host = parsed.netloc.rsplit("@", 1)
    username = credentials.split(":", 1)[0]
    redacted_netloc = f"{username}:***@{host}" if username else f"***@{host}"
    return urlunsplit((parsed.scheme, redacted_netloc, parsed.path, parsed.query, parsed.fragment))


def _default_client_factory(uri: str) -> Any:
    try:
        from pymongo import MongoClient
    except ImportError as exc:
        raise RuntimeError("pymongo is required for --mongo-sync. Install this package again.") from exc

    return MongoClient(uri, serverSelectionTimeoutMS=5000)


def create_mongo_client(uri: str) -> Any:
    return _default_client_factory(uri)


def collection_from_settings(
    settings: ScraperSettings,
    *,
    client_factory: MongoClientFactory | None = None,
) -> tuple[Any, Any]:
    normalized = settings.normalized()
    factory = client_factory or create_mongo_client
    client = factory(normalized.mongo_uri or "")
    collection = client[normalized.mongo_database][normalized.mongo_collection]
    return client, collection


def existing_identity_keys(collection: Any, *, provider: str | None = None) -> set[str]:
    return set(existing_documents_by_id(collection, provider=provider))


def existing_documents_by_id(
    collection: Any,
    *,
    provider: str | None = None,
) -> dict[str, dict[str, Any]]:
    documents: dict[str, dict[str, Any]] = {}
    query = (
        {
            "$or": [
                {"source.provider": provider},
                {"_id": {"$regex": rf"^{re.escape(provider)}:"}},
            ]
        }
        if provider
        else {}
    )
    for document in collection.find(query):
        identity = document.get("_id")
        if not identity and document.get("type") and document.get("code"):
            identity = f"{str(document['type']).lower()}:{document['code']}"
        if identity:
            documents[_canonical_identity_key(str(identity))] = document
    return documents


def documents_match(existing: dict[str, Any], document: dict[str, Any]) -> bool:
    return _documents_match(existing, document)


def documents_content_match(existing: dict[str, Any], document: dict[str, Any]) -> bool:
    return document_content_payload(existing) == document_content_payload(document)


def sanitize_details_for_storage(details: dict[str, Any]) -> dict[str, Any]:
    """Compatibility helper for callers comparing already-built v2 documents."""
    return copy.deepcopy(details) if isinstance(details, dict) else {}


def sanitize_details_for_content_compare(details: dict[str, Any]) -> dict[str, Any]:
    cleaned = sanitize_details_for_storage(details)
    scrape_runs.strip_provenance(cleaned)
    return cleaned


def document_content_payload(document: dict[str, Any]) -> dict[str, Any]:
    payload = {
        key: copy.deepcopy(value)
        for key, value in document.items()
        if key not in {"_id", "observed_at", "source", "classification"}
    }
    if "details" in payload:
        payload["details"] = sanitize_details_for_content_compare(payload["details"])
    source = document.get("source") if isinstance(document.get("source"), dict) else {}
    payload["source_provider"] = source.get("provider")
    return _mongo_comparison_value(payload)


def _mongo_comparison_value(value: Any) -> Any:
    """Compare timestamps as BSON stores them: UTC with millisecond precision."""
    if isinstance(value, datetime):
        normalized = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        return normalized.replace(microsecond=(normalized.microsecond // 1000) * 1000)
    if isinstance(value, dict):
        return {key: _mongo_comparison_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_mongo_comparison_value(item) for item in value]
    return value


def _ensure_indexes(collection: Any, provider: str | None = None) -> None:
    # The configured collection name is operator-defined and no longer carries
    # provider meaning.  Every runtime collection uses the unified indexes.
    ensure_v2_indexes(collection, "news")


def _sync_records(
    collection: Any,
    output: dict[str, Any],
    settings: ScraperSettings,
    *,
    scrape_run_id: str | None = None,
) -> MongoSyncResult:
    result = MongoSyncResult()
    for record in output.get("vulnerabilities", []):
        try:
            document = build_mongo_document(record, output)
            _sync_one(collection, document, settings, result, scrape_run_id=scrape_run_id)
        except Exception as exc:
            identity = _identity_key(record)
            normalization_failed = isinstance(exc, NewsNormalizationError)
            if normalization_failed:
                logger.warning("News normalization failed for %s: %s", identity, exc)
            result.errors.append(
                {
                    "identity": identity,
                    "type": record.get("type"),
                    "code": record.get("code"),
                    "error": str(exc),
                    **({"phase": "news-normalization"} if normalization_failed else {}),
                }
            )
    return result


def build_mongo_document(record: dict[str, Any], output: dict[str, Any]) -> dict[str, Any]:
    return build_v2_document(record, output)


def _sync_one(
    collection: Any,
    document: dict[str, Any],
    settings: ScraperSettings,
    result: MongoSyncResult,
    *,
    scrape_run_id: str | None = None,
) -> None:
    identity = document["_id"]
    existing = collection.find_one({"_id": identity})
    provider = document["source"]["provider"]
    if provider == "the_hacker_news" and existing and document["details"].get("content_source") == "rss":
        existing_detail = existing.get("details")
        if isinstance(existing_detail, dict) and (
            existing_detail.get("content")
            or (source_summary(existing_detail) and not source_summary(document["details"]))
        ):
            result.skipped += 1
            return

    if provider in RSS_CVE_PROVIDERS:
        normalize_news_document(document, existing)
        validate_v2_document(document, provider)

    details = document["details"]
    details.pop("scrape_run_id", None)
    details.pop("vendor_advisory_keys", None)
    if scrape_run_id:
        scrape_runs.attach(document, scrape_run_id)
    details.pop("vendor_advisory_links", None)

    if existing is None:
        written = collection.insert_one(document)
        if getattr(written, "acknowledged", True) is False:
            raise RuntimeError("MongoDB insert was not acknowledged")
        result.inserted += 1
        return

    if _documents_match(existing, document):
        result.skipped += 1
        result.unchanged += 1
        return

    existing_source = existing.get("source") if isinstance(existing.get("source"), dict) else {}
    result.conflicts += 1
    repairs_provider = existing_source.get("provider") != provider
    if repairs_provider or _should_overwrite(document, existing, settings):
        if document["_id"].startswith("cve:") and isinstance(existing.get("classification"), dict):
            document["classification"] = existing["classification"]
        written = collection.replace_one({"_id": identity}, document, upsert=True)
        if getattr(written, "acknowledged", True) is False:
            raise RuntimeError("MongoDB replacement was not acknowledged")
        result.overwritten += 1
    else:
        result.skipped += 1


def _documents_match(existing: dict[str, Any], document: dict[str, Any]) -> bool:
    ignored = {"scraped_at", "observed_at", "source", "classification"}
    existing_core = copy.deepcopy({key: value for key, value in existing.items() if key not in ignored})
    document_core = copy.deepcopy({key: value for key, value in document.items() if key not in ignored})
    if "details" in existing_core:
        existing_core["details"] = sanitize_details_for_content_compare(existing_core["details"])
    if "details" in document_core:
        document_core["details"] = sanitize_details_for_content_compare(document_core["details"])
    existing_source = existing.get("source") if isinstance(existing.get("source"), dict) else {}
    document_source = document.get("source") if isinstance(document.get("source"), dict) else {}
    return (
        _mongo_comparison_value(existing_core) == _mongo_comparison_value(document_core)
        and existing_source.get("provider") == document_source.get("provider")
    )


def _should_overwrite(
    document: dict[str, Any],
    existing: dict[str, Any],
    settings: ScraperSettings,
) -> bool:
    if settings.mongo_conflict == "overwrite":
        return True
    if settings.mongo_conflict != "prompt" or not settings.mongo_interactive:
        return False

    identity = document["_id"]
    title = document.get("title") or existing.get("title") or ""
    prompt = f"MongoDB conflict for {identity} {title!r}. Overwrite? [y/N]: "
    answer = input(prompt).strip().lower()
    return answer in {"y", "yes"}


def _identity_key(record: dict[str, Any]) -> str | None:
    if record.get("type") and record.get("code"):
        return f"{str(record['type']).lower()}:{record['code']}"
    return None


def _canonical_identity_key(identity: str) -> str:
    id_type, separator, code = identity.partition(":")
    if not separator:
        return identity
    return f"{id_type.lower()}:{code}"
