import json

import httpx
import pytest

from tests.test_runner import FakeMongoCollection
from vuln_scraper import news_normalizer
from vuln_scraper.config import ScraperSettings
from vuln_scraper.mongo import build_mongo_document, sync_records_to_collection
from vuln_scraper.schema_v2 import validate_v2_document


SETTINGS = ScraperSettings(mongo_config_file=None, mongo_conflict="overwrite")
OBSERVATION = {"scraped_at": "2026-11-23T14:00:00Z", "source": {}}
EXCERPT = "The publisher describes CVE-2026-12345."
BODY = "Example Gateway 1.0 can stop responding. Install the vendor update."


def news_record(provider):
    return {
        "code": "example-gateway",
        "type": provider,
        "title": "Example Gateway security issue",
        "source": {"provider": provider, "detail_url": "https://example.test/security"},
        "details": {provider: {
            "published_at": "2026-11-23T12:00:00Z",
            "summary": EXCERPT,
            "content": BODY,
            "author": "Example Reporter",
            "categories": ["Security"],
            "cve_ids": ["CVE-2026-12345"],
            "severity": "Low",
        }},
    }


@pytest.mark.parametrize("provider", ["the_hacker_news", "bleepingcomputer"])
def test_only_content_goes_to_ai_and_code_controls_the_document(provider, mock_news_model, monkeypatch):
    monkeypatch.setenv("NEWS_NORMALIZER_BASE_URL", "http://local-llama.test/custom/v1/")
    monkeypatch.setenv("NEWS_NORMALIZER_MODEL", "test-model")
    monkeypatch.setenv("NEWS_NORMALIZER_API_KEY", "mock-token")
    fragment = {
        "intro": "A security issue was reported in Example Gateway.",
        "summary": "The affected gateway may become unavailable.",
        "impact": ["The gateway can stop responding."],
        "systems_affected": ["Example Gateway 1.0"],
        "solutions": "Install the vendor update.",
        "table": [{"name": "Example Gateway 1.0", "impacts": "The gateway may become unavailable to users."}],
    }
    record = news_record(provider)
    original = build_mongo_document(record, OBSERVATION)
    collection = FakeMongoCollection()
    mock_news_model.outcomes.append(fragment)

    result = sync_records_to_collection([record], SETTINGS, collection, **OBSERVATION)

    assert result.inserted == 1
    request, = mock_news_model.requests
    assert str(request.url) == "http://local-llama.test/custom/v1/chat/completions"
    assert request.headers["authorization"] == "Bearer mock-token"
    payload = json.loads(request.content)
    assert payload["model"] == "test-model"
    assert json.loads(payload["messages"][1]["content"]) == {
        "title": record["title"], "summary": EXCERPT, "content": BODY,
    }
    assert set(payload["response_format"]["json_schema"]["schema"]["properties"]) == set(fragment)
    document = collection.documents[original["_id"]]
    validate_v2_document(document, provider)
    assert {key: value for key, value in document.items() if key not in {"severity", "details"}} == {
        key: value for key, value in original.items() if key not in {"severity", "details"}
    }
    assert document["severity"] == document["details"]["risk_level"] == "Critical"
    assert document["details"]["source_summary"] == EXCERPT
    assert document["details"]["content"] == BODY
    assert document["details"]["author"] == "Example Reporter"
    assert document["details"]["categories"] == ["Security"]
    assert {field: document["details"][field] for field in fragment} == fragment
    assert "severity" not in document["details"]


def test_normalization_is_reused_until_source_or_version_changes(monkeypatch, mock_news_model):
    provider = "the_hacker_news"
    record = news_record(provider)
    collection = FakeMongoCollection()

    assert sync_records_to_collection([record], SETTINGS, collection, **OBSERVATION).inserted == 1
    assert sync_records_to_collection([record], SETTINGS, collection, **OBSERVATION).unchanged == 1
    assert len(mock_news_model.requests) == 1

    record["details"][provider]["content"] += " The corrected update is now available."
    assert sync_records_to_collection([record], SETTINGS, collection, **OBSERVATION).overwritten == 1
    assert len(mock_news_model.requests) == 2

    monkeypatch.setattr(news_normalizer, "VERSION", news_normalizer.VERSION + 1)
    assert sync_records_to_collection([record], SETTINGS, collection, **OBSERVATION).overwritten == 1
    assert len(mock_news_model.requests) == 3


@pytest.mark.parametrize("outcome", [
    "{",
    {"summary": "Article", "source": {"provider": "hkcert"}},
    {"summary": "Article", "impact": "Invalid type"},
    {"summary": "Article", "table": [{"name": "Unmentioned Product"}]},
    {"summary": "Article", "systems_affected": ["All versions of Example Gateway 1.0"]},
    {"summary": "Article introduces CVE-2026-99999."},
    httpx.Response(503, text="Internal model error"),
    httpx.ReadTimeout("Timed out"),
])
def test_invalid_or_unavailable_model_keeps_the_previous_document(outcome, mock_news_model):
    provider = "bleepingcomputer"
    record = news_record(provider)
    previous = build_mongo_document(record, OBSERVATION)
    collection = FakeMongoCollection({previous["_id"]: previous})
    mock_news_model.outcomes.append(outcome)

    result = sync_records_to_collection([record], SETTINGS, collection, **OBSERVATION)

    assert result.inserted == result.overwritten == 0
    assert result.errors[0]["phase"] == "news-normalization"
    assert collection.documents == {previous["_id"]: previous}
