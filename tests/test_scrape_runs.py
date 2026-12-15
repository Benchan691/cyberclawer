import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vuln_scraper.config import ScraperSettings
from vuln_scraper.mongo import documents_content_match, documents_match
from vuln_scraper.runner import ScraperRunner
from vuln_scraper.schema_v2 import mongo_json_schema
from vuln_scraper.scrapers.nvd.parsers.list import parse_advisory_list
from vuln_scraper.scrapers.nvd.provider import NvdProvider
from vuln_scraper.sync_state import SyncContext


BULLETIN = "https://security.example.test/bulletins/gateway-december"


def advisory(number: int, product: str, published: datetime) -> dict[str, Any]:
    return {
        "cve": {
            "id": f"CVE-2026-{number}",
            "published": published.isoformat(),
            "lastModified": published.isoformat(),
            "vulnStatus": "Analyzed",
            "descriptions": [
                {"lang": "en", "value": f"Acme released a security update for {product.title()}."},
            ],
            "metrics": {"cvssMetricV31": [{
                "type": "Primary", "cvssData": {"baseSeverity": "HIGH", "baseScore": 7.5},
            }]},
            "configurations": [{"nodes": [{"cpeMatch": [{
                "criteria": f"cpe:2.3:a:acme:{product}:1.0:*:*:*:*:*:*:*",
            }]}]}],
            "references": [
                {"url": BULLETIN, "tags": ["Vendor Advisory"]},
                {"url": "https://security.example.test", "tags": ["Vendor Advisory"]},
                {"url": "https://example.test/resources"},
            ],
        },
    }


def scrape_newsletter_fixture(uri: str, database: Any, directory: Path) -> str:
    """Run the real writer with two offline NVD pages and a strict news collection."""
    database.create_collection("news", validator={"$jsonSchema": mongo_json_schema("news")})
    now = datetime.now(UTC)
    rows = [advisory(number, "gateway", now) for number in range(91000, 91004)]
    rows.append(advisory(91004, "console", now))
    stored_while_running = False
    runner = ScraperRunner(
        ScraperSettings(
            mongo_enabled=True, mongo_uri=uri, mongo_database=database.name, mongo_collection="news",
            mongo_conflict="overwrite", data_dir=directory, mongo_config_file=None,
            scrapers_config_file=None, request_delay=0, retries=0, limit=10,
        ),
        provider=NvdProvider(page_size=3),
        sync_context=SyncContext(until=now, batch_size=2),
    )

    async def fetch(_client, _url, page):
        nonlocal stored_while_running
        start = (page - 1) * 3
        if page == 2:
            run = database.news_scrape_runs.find_one({"status": "running"})
            assert run and "finished_at" not in run
            stored_while_running |= database.news.count_documents({"details.scrape_run_id": run["_id"]}) > 0
        items = rows[start:start + 3]
        return parse_advisory_list(
            {
                "resultsPerPage": len(items), "totalResults": len(rows),
                "startIndex": start, "vulnerabilities": items,
            },
            page=page, page_size=3,
        )

    runner._fetch_list_page = fetch
    output = asyncio.run(runner._run_with_client(object()))
    run_id = output["scrape_run_id"]
    run = database.news_scrape_runs.find_one({"_id": run_id})
    assert stored_while_running
    assert run["status"] == "completed" and run["finished_at"]
    assert database.news.count_documents({
        "details.scrape_run_id": run_id,
        "details.vendor_advisory_keys": [f"url:{BULLETIN}"],
    }) == len(rows)
    return run_id


def test_provenance_does_not_make_an_unchanged_advisory_a_revision():
    base = {"_id": "nvd:CVE-2026-91000", "source": {"provider": "nvd"}, "details": {"description": "Example."}}
    tagged = {
        **base,
        "details": {**base["details"], "scrape_run_id": "old-run", "vendor_advisory_keys": [f"url:{BULLETIN}"]},
    }
    assert documents_match(tagged, base)
    assert documents_content_match(tagged, base)
