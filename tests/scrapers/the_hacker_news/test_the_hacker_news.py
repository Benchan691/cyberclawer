import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.etree import ElementTree

import pytest

from tests.test_runner import FakeMongoCollection, fake_mongo_factory
from vuln_scraper.client import FetchError, FetchResult
from vuln_scraper.config import ScraperSettings
from vuln_scraper.mongo import build_mongo_document
from vuln_scraper.runner import ScraperRunner
from vuln_scraper.schema_v2 import validate_v2_document
from vuln_scraper.scrapers import get_provider, provider_keys
from vuln_scraper.scrapers.the_hacker_news.config import LIST_URL
from vuln_scraper.scrapers.the_hacker_news.parsers.detail import parse_detail_page
from vuln_scraper.scrapers.the_hacker_news.parsers.list import parse_rss_list
from vuln_scraper.scrapers.the_hacker_news.provider import TheHackerNewsProvider
from vuln_scraper.source_catalog import configured_source_keys
from vuln_scraper.sync_state import SnapshotCache, SyncContext, SyncStateStore


FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 11, 23, 14, tzinfo=UTC)
FIRST_URL = "https://thehackernews.com/2026/11/new-parser-research.html"
SECOND_URL = "https://thehackernews.com/2026/11/older-research.html"
SECOND_ID = "the_hacker_news:2026-11-older-research"
pytestmark = pytest.mark.usefixtures("mock_news_model")


def test_provider_is_discovered_and_enabled_by_all(tmp_path):
    config = tmp_path / "scrapers.toml"
    config.write_text('[scrapers.catch_up]\nproviders = ["all"]\n')
    provider = get_provider("the_hacker_news")
    assert isinstance(provider, TheHackerNewsProvider)
    assert "the_hacker_news" in provider_keys()
    assert "the_hacker_news" in configured_source_keys(config)
    assert provider.catch_up_full_feed
    assert not provider.stop_on_first_known
    assert provider.list_url(1) == provider.list_url(2) == LIST_URL
    assert provider.detail_url("THN-2026-11-new-parser-research") == FIRST_URL
    with pytest.raises(ValueError):
        provider.detail_url("THN-../../other-host")


def test_feed_uses_stable_permalink_ids_and_source_dates():
    xml = (FIXTURES / "list.xml").read_text()
    page = parse_rss_list(xml, page=1)
    first = page.entries[0]
    assert page.total_records == 2
    assert page.total_pages == 1
    assert first.key == "the_hacker_news:2026-11-new-parser-research"
    assert first.embedded_detail["article_url"] == FIRST_URL
    assert first.embedded_detail["published_at"] == "2026-11-23T13:22:20+00:00"
    assert first.embedded_detail["cve_ids"] == ["CVE-2026-12345"]
    assert first.embedded_detail["categories"] == ["Security", "Research"]
    changed = xml.replace("New parser research", "Revised title").replace("utm_source=rss", "utm_source=other")
    assert parse_rss_list(changed, page=1).entries[0].key == first.key


def test_feedburner_original_links_deduplication_and_untrusted_hosts():
    xml = (FIXTURES / "list.xml").read_text()
    xml = xml.replace(f"{FIRST_URL}?utm_source=rss</link>",
                      f"https://feedproxy.google.com/example</link><feedburner:origLink>{FIRST_URL}</feedburner:origLink>")
    root = ElementTree.fromstring(xml)
    channel = root.find("channel")
    duplicate = ElementTree.fromstring(ElementTree.tostring(channel.find("item")))
    channel.append(duplicate)
    without_cve = ElementTree.fromstring(ElementTree.tostring(duplicate))
    without_cve.find("description").text = "No CVE in this duplicate"
    channel.insert(0, without_cve)
    assert len(parse_rss_list(ElementTree.tostring(root), page=1).entries) == 2
    hostile = xml.replace("thehackernews.com", "thehackernews.com.evil.example")
    with pytest.raises(ValueError, match="no valid articles"):
        parse_rss_list(hostile, page=1)


@pytest.mark.parametrize("xml", ["<rss>", "<html>Denied</html>", "<rss/>",
                                     "<rss><channel><item><title>Bad item</title></item></channel></rss>"])
def test_malformed_feeds_are_failures(xml):
    with pytest.raises(ValueError, match="The Hacker News"):
        parse_rss_list(xml, page=1)


def test_empty_feed_and_more_than_fifty_articles():
    assert parse_rss_list("<rss><channel/></rss>", page=1).exhausted
    items = "".join(f"<item><title>Story {i}: CVE-2026-12345</title>"
                    f"<link>https://thehackernews.com/2026/11/story-{i}.html</link></item>"
                    for i in range(60))
    assert len(parse_rss_list(f"<rss><channel>{items}</channel></rss>", page=1).entries) == 60


def test_full_article_extraction_and_shared_mongo_schema():
    provider = TheHackerNewsProvider()
    entry = provider.parse_list((FIXTURES / "list.xml").read_text(), page=1).entries[0]
    detail = provider.finalize_detail(provider.parse_detail((FIXTURES / "detail.html").read_text()).to_dict(),
                                      entry=entry, detail_url=FIRST_URL)
    assert "complete second paragraph" in detail["content"]
    assert "First finding\nSecond finding" in detail["content"]
    assert "must not be included" not in detail["content"]
    assert detail["author"] == "Example Researcher"
    assert detail["published_at"] == "2026-11-23T13:22:00+00:00"
    assert detail["updated_at"] == "2026-11-23T13:22:20+00:00"
    assert detail["categories"] == ["Application Security", "Security", "Research"]
    assert "https://example.org/research" in detail["reference_links"]
    assert "https://example.org/image.jpg" not in detail["reference_links"]
    document = build_mongo_document(entry.to_record(detail, detail_url=FIRST_URL), {"scraped_at": NOW.isoformat()})
    validate_v2_document(document, "news")
    assert document["_id"] == entry.key
    assert document["source"]["provider"] == "the_hacker_news"
    assert document["published_at"] == datetime(2026, 11, 23, 13, 22, tzinfo=UTC)
    assert document["cve_ids"] == ["CVE-2026-12345", "CVE-2026-54321"]
    assert "severity" not in document
    assert "_list_summary" not in document["details"]


@pytest.mark.parametrize("html", ["<html><h1>Access denied</h1></html>",
                                      '<h1 class="story-title">Story</h1><div class="articlebody"></div>'])
def test_missing_full_article_is_not_a_successful_detail(html):
    with pytest.raises(ValueError, match="The Hacker News detail page"):
        parse_detail_page(html)


class FakeClient:
    def __init__(self):
        self.feed = (FIXTURES / "list.xml").read_text()
        self.detail = (FIXTURES / "detail.html").read_text()
        self.detail_status = 200
        self.old_updated_today = False
        self.urls = []

    async def get_html(self, url):
        self.urls.append(url)
        if url == LIST_URL:
            return FetchResult(html=self.feed, status_code=200, url=url)
        assert url in {FIRST_URL, SECOND_URL}
        if self.detail_status != 200:
            raise FetchError(f"HTTP {self.detail_status}", status_code=self.detail_status)
        html = self.detail
        if url == SECOND_URL:
            html = html.replace("new-parser-research", "older-research")
            html = html.replace("New parser research", "Older research")
            html = html.replace("2026-11-23", "2026-11-10")
            html = html.replace("CVE-2026-12345", "CVE-2026-76543").replace("CVE-2026-54321", "research")
            if self.old_updated_today:
                html = html.replace('dateModified" content="2026-11-10', 'dateModified" content="2026-11-23')
        return FetchResult(html=html, status_code=200, url=url)


def run_sync(tmp_path, collection, client, *, limit=10, hour=0):
    settings = ScraperSettings(data_dir=tmp_path, mongo_enabled=True, mongo_config_file=None,
                               mongo_collection="news", mongo_conflict="overwrite", scrapers_config_file=None,
                               request_delay=0, retries=0, concurrency=1, limit=limit)
    runner = ScraperRunner(settings, provider=TheHackerNewsProvider(),
                           mongo_client_factory=fake_mongo_factory(collection),
                           sync_context=SyncContext(until=NOW + timedelta(minutes=hour), max_pages=10, batch_size=2))
    return asyncio.run(runner._run_with_client(client))


def test_catch_up_excludes_old_articles_and_is_idempotent(tmp_path, mock_news_model):
    collection, client = FakeMongoCollection(), FakeClient()
    first = run_sync(tmp_path, collection, client)
    assert first["mongo_sync"]["inserted"] == 1
    assert first["sync"]["outside_window"] == 1
    assert first["sync"]["incremental_status"] == "up_to_date"
    assert len(mock_news_model.requests) == 1
    second = run_sync(tmp_path, collection, client, hour=1)
    assert second["mongo_sync"]["inserted"] == second["mongo_sync"]["overwritten"] == 0
    assert second["mongo_sync"]["unchanged"] == 1
    assert len(mock_news_model.requests) == 1
    client.detail = client.detail.replace("complete second paragraph", "revised full paragraph")
    revised = run_sync(tmp_path, collection, client, hour=2)
    assert revised["mongo_sync"]["overwritten"] == 1
    assert len(mock_news_model.requests) == 2


def test_old_article_with_current_revision_is_eligible(tmp_path):
    collection, client = FakeMongoCollection(), FakeClient()
    client.old_updated_today = True
    result = run_sync(tmp_path, collection, client)
    assert result["mongo_sync"]["inserted"] == 2
    story = collection.documents[SECOND_ID]
    assert story["cve_ids"] == ["CVE-2026-76543"]
    assert story["severity"] == "Critical"


def test_cve_in_article_body_only_is_not_fetched(tmp_path):
    collection, client = FakeMongoCollection(), FakeClient()
    client.old_updated_today = True
    client.feed = f"""<rss xmlns:media="http://search.yahoo.com/mrss/"><channel><item>
        <title>Older research</title><link>{SECOND_URL}</link>
        <category>CVE-2026-76543</category>
        <description><![CDATA[<a href="https://example.test/CVE-2026-76543">Read more</a>]]></description>
        <media:description>Illustration of CVE-2026-76543</media:description>
        </item></channel></rss>"""

    result = run_sync(tmp_path, collection, client)
    assert client.urls == [LIST_URL]
    assert result["sync"]["incremental_status"] == "up_to_date"
    assert result["sync"]["checked"] == 0
    assert result["mongo_sync"]["inserted"] == result["mongo_sync"]["overwritten"] == 0
    assert not collection.documents


def test_limit_resumes_unfinished_feed(tmp_path):
    collection, client = FakeMongoCollection(), FakeClient()
    client.old_updated_today = True
    first = run_sync(tmp_path, collection, client, limit=1)
    assert first["sync"]["incremental_status"] == "partial"
    second = run_sync(tmp_path, collection, client, limit=1, hour=1)
    assert second["sync"]["incremental_status"] == "up_to_date"
    assert len(collection.documents) == 2


def test_filter_rebuilds_unfiltered_snapshot_and_retires_old_write_retry(tmp_path):
    collection, client = FakeMongoCollection(), FakeClient()
    first = run_sync(tmp_path, collection, client, limit=1)
    assert first["sync"]["incremental_status"] == "partial"
    saved_news = dict(collection.documents)
    store = SyncStateStore(collection.sync_collections["news_sync_state"], "the_hacker_news")
    state = store.load(collection, NOW)
    task = state["tasks"][0]
    cache = SnapshotCache(tmp_path / "sync-cache" / "the_hacker_news")
    snapshot = cache.read(task["cache"])
    old_entry = snapshot["entries"][1]
    old_entry["title"] = old_entry["embedded_detail"]["title"] = "Older research"
    old_entry["embedded_detail"]["cve_ids"] = []
    task["cache"] = cache.write(snapshot)
    state.pop("discovery_version")
    store.save(state)

    # The older RSS item never mentioned a CVE, even though its full article did.
    client.old_updated_today = True
    provider = TheHackerNewsProvider()
    entry = provider.parse_list(client.feed, page=1).entries[1]
    html = asyncio.run(client.get_html(SECOND_URL)).html
    record = entry.to_record(provider.parse_detail(html).to_dict(), detail_url=SECOND_URL)
    store.defer(SECOND_ID, {"entry": old_entry, "cache": cache.write({
        "records": [record], "observed_at": NOW.isoformat(),
    })})

    client.feed = "<rss><channel/></rss>"
    client.urls.clear()
    result = run_sync(tmp_path, collection, client, hour=1)
    assert client.urls == [LIST_URL]
    assert result["sync"]["incremental_status"] == "up_to_date"
    assert result["sync"]["pending_retries"] == 0
    assert collection.documents == saved_news


def test_summary_only_match_without_rss_date_can_retry(tmp_path):
    identity = "the_hacker_news:2026-11-new-parser-research"
    collection, client = FakeMongoCollection(fail_insert_once_for=identity), FakeClient()
    client.feed = client.feed.replace("<pubDate>Mon, 23 Nov 2026 18:52:20 +0530</pubDate>", "")
    first = run_sync(tmp_path, collection, client)
    assert first["sync"]["pending_retries"] == 1
    for path in (tmp_path / "sync-cache" / "the_hacker_news").glob("*.json"):
        path.unlink()

    client.feed = "<rss><channel/></rss>"
    client.urls.clear()
    recovered = run_sync(tmp_path, collection, client, hour=1)
    assert client.urls == [LIST_URL, FIRST_URL]
    assert recovered["sync"]["pending_retries"] == 0
    assert recovered["mongo_sync"]["inserted"] == 1
    assert collection.documents[identity]["cve_ids"] == ["CVE-2026-12345", "CVE-2026-54321"]


def test_failed_detail_keeps_full_record_and_recovers(tmp_path):
    collection, client = FakeMongoCollection(), FakeClient()
    run_sync(tmp_path, collection, client)
    client.detail_status = 503
    failed = run_sync(tmp_path, collection, client, hour=1)
    assert failed["sync"]["pending_retries"] >= 1
    assert all("complete second paragraph" in d["details"]["content"] for d in collection.documents.values())
    client.detail_status = 200
    recovered = run_sync(tmp_path, collection, client, hour=2)
    assert recovered["sync"]["pending_retries"] == 0


def test_denied_article_access_uses_feed_excerpts_for_current_news(tmp_path, mock_news_model):
    collection, client = FakeMongoCollection(), FakeClient()
    client.detail_status = 403
    result = run_sync(tmp_path, collection, client)
    assert client.urls == [LIST_URL, FIRST_URL]
    assert result["sync"]["outside_window"] == 1
    assert result["sync"]["pending_retries"] == 0
    assert result["sync"]["incremental_status"] == "up_to_date"
    assert result["mongo_sync"]["inserted"] == 1
    entry = collection.documents["the_hacker_news:2026-11-new-parser-research"]
    assert entry["source"]["detail_url"] == FIRST_URL
    assert entry["published_at"] == datetime(2026, 11, 23, 13, 22, 20, tzinfo=UTC)
    assert entry["cve_ids"] == ["CVE-2026-12345"]
    assert entry["details"]["content_source"] == "rss"
    assert entry["details"]["source_summary"] == "A truncated CVE-2026-12345 summary..."
    assert "content" not in entry["details"]
    validate_v2_document(entry, "news")

    client.detail_status = 200
    recovered = run_sync(tmp_path, collection, client, hour=1)
    assert recovered["mongo_sync"]["overwritten"] == 1
    entry = collection.documents[entry["_id"]]
    assert "complete second paragraph" in entry["details"]["content"]
    assert "content_source" not in entry["details"]

    client.detail_status = 403
    denied = run_sync(tmp_path, collection, client, hour=2)
    assert denied["mongo_sync"]["overwritten"] == 0
    assert denied["sync"]["pending_retries"] == 0
    assert collection.documents[entry["_id"]] == entry
    assert len(mock_news_model.requests) == 2


def test_malformed_feed_does_not_fall_back_or_advance_sync(tmp_path):
    collection, client = FakeMongoCollection(), FakeClient()
    client.feed = "<html>Not RSS</html>"
    result = run_sync(tmp_path, collection, client)
    assert client.urls == [LIST_URL]
    assert not collection.documents
    assert result["sync"]["incremental_status"] == "error"
