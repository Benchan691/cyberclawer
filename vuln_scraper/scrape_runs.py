from __future__ import annotations

import hashlib
import os
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4


_FEATURE_FLAG = "NEWSLETTER_CVE_GROUPING_ENABLED"
_PUBLISHER_BULLETIN_FIELDS = {
    "cisco": "advisory_id",
    "fortiguard": "advisory_id",
    "github_advisory": "ghsa_id",
    "hpe": "bulletin_id",
    "huawei_sa": "advisory_id",
    "msrc": "document_id",
    "paloalto": "advisory_id",
    "splunk": "advisory_id",
}
_SCRAPE_FIELDS = ("scrape_run_id", "vendor_advisory_keys", "vendor_advisory_links")


def enabled() -> bool:
    return os.environ.get(_FEATURE_FLAG, "").lower() in {"1", "true", "yes", "on"}


def begin(news: Any, runs: Any, provider: str, data_dir: Path, *, recover_abandoned: bool) -> str:
    news.create_index("details.scrape_run_id", sparse=True)
    runs.create_index([("finished_at", 1), ("_id", 1)], sparse=True)
    writer = hashlib.sha256(f"{socket.gethostname()}:{data_dir.resolve()}".encode()).hexdigest()
    if recover_abandoned:
        # The CLI holds the progress lock for this data directory.
        runs.update_many(
            {"provider": provider, "writer": writer, "status": "running"},
            {"$set": {"status": "failed"}, "$currentDate": {"finished_at": True}},
        )
    run_id = uuid4().hex
    runs.insert_one({"_id": run_id, "provider": provider, "writer": writer, "status": "running"})
    return run_id


def finish(runs: Any, run_id: str, *, failed: bool) -> None:
    result = runs.update_one(
        {"_id": run_id, "status": "running"},
        {
            "$set": {"status": "failed" if failed else "completed"},
            "$currentDate": {"finished_at": True},
        },
    )
    if result.matched_count != 1:
        raise RuntimeError(f"Unable to finalize scrape {run_id}")


def vendor_advisory_links(references: list[Any]) -> list[str]:
    links = set()
    for reference in references:
        if not isinstance(reference, dict):
            continue
        tags = reference.get("tags")
        if not isinstance(tags, list) or not any(
            str(tag).strip().lower().replace("_", "-").replace(" ", "-") == "vendor-advisory"
            for tag in tags
        ):
            continue
        url = _bulletin_url(reference.get("url"))
        if url:
            links.add(url)
    return sorted(links)


def attach(document: dict[str, Any], run_id: str) -> None:
    details = document["details"]
    details["scrape_run_id"] = run_id
    field = _PUBLISHER_BULLETIN_FIELDS.get(document["source"]["provider"])
    bulletin_id = details.get(field) if field else None
    if isinstance(bulletin_id, str) and bulletin_id.strip():
        details["vendor_advisory_keys"] = [f"id:{bulletin_id.strip().casefold()}"]
        return

    references = details.get("references")
    urls = vendor_advisory_links(references) if isinstance(references, list) else []
    saved_links = details.get("vendor_advisory_links")
    if isinstance(saved_links, list):
        urls.extend(url for link in saved_links if (url := _bulletin_url(link)))
    if urls:
        details["vendor_advisory_keys"] = [f"url:{url}" for url in sorted(set(urls))]


def strip_provenance(details: dict[str, Any]) -> None:
    for field in _SCRAPE_FIELDS:
        details.pop(field, None)


def _bulletin_url(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value.strip())
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or (parts.path in {"", "/"} and not (parts.query or parts.fragment))
        ):
            return None
        return urlunsplit(parts._replace(netloc=parts.netloc.lower()))
    except ValueError:
        return None
