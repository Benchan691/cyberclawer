from __future__ import annotations

from xml.etree import ElementTree

from vuln_scraper.models import ListEntry, ListPage, VulnerabilityId, cve_ids_from_text
from vuln_scraper.scrapers.the_hacker_news.config import SOURCE_URL
from vuln_scraper.scrapers.the_hacker_news.parsers.common import (
    article_code, article_url, clean_text, normalized_date,
)


def parse_rss_list(
    xml: str, *, page: int, provider: str = "the_hacker_news", source_url: str = SOURCE_URL,
) -> ListPage:
    try:
        root = ElementTree.fromstring(xml)
    except (ElementTree.ParseError, TypeError, ValueError) as exc:
        raise ValueError("Invalid The Hacker News RSS feed") from exc
    channel = next((child for child in root if _name(child.tag) == "channel"), None)
    if _name(root.tag) != "rss" or channel is None:
        raise ValueError("The Hacker News RSS feed is missing its RSS channel")

    entries: list[ListEntry] = []
    seen: set[str] = set()
    items = [child for child in channel if _name(child.tag) == "item"]
    has_valid_items = False
    for item in items:
        namespace = item.tag.removesuffix("item")
        fields = {
            name: "".join(child.itertext()).strip()
            for child in item
            if (name := _name(child.tag)) not in {"title", "description"} or child.tag == f"{namespace}{name}"
        }
        url = next((url for field in ("origLink", "link", "guid")
                    if (url := article_url(fields.get(field, "")))), None)
        title = clean_text(fields.get("title", ""))
        if not url or not title:
            continue
        has_valid_items = True
        code = article_code(url)
        summary = clean_text(fields.get("description", ""))
        cve_ids = cve_ids_from_text(f"{title}\n{summary}")
        if not cve_ids or code in seen:
            continue
        seen.add(code)
        published_at = normalized_date(fields.get("pubDate", ""))
        categories = list(dict.fromkeys(clean_text("".join(child.itertext())) for child in item
                                       if _name(child.tag) == "category" and "".join(child.itertext()).strip()))
        entries.append(ListEntry(
            identity=VulnerabilityId(type="THN", code=code),
            title=title, vuln_type=None,
            disclosure_date=published_at[:10] if published_at else None,
            status=None, provider=provider, source_url=source_url,
            embedded_detail={
                "_list_summary": True,
                "feed_guid": fields.get("guid") or url,
                "title": title, "article_url": url,
                "published_at": published_at, "summary": summary or None,
                "author": fields.get("creator") or fields.get("author") or None,
                "categories": categories, "cve_ids": cve_ids,
                "reference_links": [url],
            },
        ))
    if items and not has_valid_items:
        raise ValueError("The Hacker News RSS feed contains items but no valid articles")
    return ListPage(page=page, entries=entries, total_pages=1, total_records=len(entries),
                    start_index=0, results_per_page=len(entries), exhausted=not entries)


def _name(tag: object) -> str:
    return str(tag).rsplit("}", 1)[-1]
