# The Hacker News

Provider key: `the_hacker_news`. Discovery URL:
<https://feeds.feedburner.com/TheHackersNews>. Article discovery is RSS-only.
The bounded feed is checked each run; it has no historical pagination or fallback.
Only items with a complete CVE ID in their RSS headline or visible summary qualify.
Matching is case-insensitive and IDs are stored once in uppercase. The scraper
applies the filter before fetching article pages. A valid feed with zero matches
is successful.

```bash
vuln-scrape run the_hacker_news --days 1 --limit 1000
vuln-scrape catch-up --days 1
vuln-scrape sync-source-catalog
```

`catch-up` includes this provider when `scrapers.toml` selects `all`. Existing cron
entries need no change. Both commands use the shared Hong Kong calendar-day window:
`--days 1` is today, based on source publication or revision dates. Older feed
entries that mention a CVE may need an article fetch to check their edit dates.
Limits, retry/checkpoint batches, the catch-up process lock, and unchanged-content
comparison use the shared engine.

Documents use schema v2 in `vulnerabilities.news`:

| Field | Meaning |
| --- | --- |
| `_id` | `the_hacker_news:YYYY-MM-permalink-slug` |
| `code` | `YYYY-MM-permalink-slug`; independent of title, CVEs, and tracking parameters |
| `source.provider` | `the_hacker_news` |
| `source.url` | `https://thehackernews.com/` |
| `source.detail_url` | Canonical HTTPS permalink used for the article fetch |
| `published_at`, `updated_at` | UTC BSON dates from the article; RSS publication date fills a missing publication date |
| `observed_at` | Time collected; excluded from unchanged-content comparison |
| `cve_ids` | CVE references from the qualifying RSS fields and any fetched article content |
| `details.content` | Full plain text, with paragraph/list boundaries |
| `severity`, `details.risk_level` | `Critical` on newly normalized records |
| `details.source_summary`, `author`, `categories`, `reference_links` | Source excerpt, metadata, and HTTP(S) references |
| `details.summary`, `intro`, `impact`, `systems_affected`, `solutions`, `table` | Validated HKCERT fields extracted by AI when supported by the article |
| `details.content_source` | `rss` when only the feed summary is available |

An HTTP 403 or access challenge switches the run to RSS summaries. Cyberclawer
uses the item's publication date to determine eligibility and keeps any full
article already stored. A later run can upgrade an eligible RSS record to the
full article. Malformed feeds, missing article bodies, and transient network
failures remain retryable. The CLI reports the number of items outside the date
window and the number of pending retries.

MongoDB writes require a validated summary, including when only the RSS excerpt
is available. Existing articles may still have their source excerpt in
`details.summary`. [Model settings](../README.md#ai-normalization-for-publisher-news)

The shared MongoDB source catalog makes this provider available to downstream
source selectors. Previously stored articles remain available for review.
