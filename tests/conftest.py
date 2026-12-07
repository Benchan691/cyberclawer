import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from vuln_scraper import news_normalizer


@dataclass
class MockNewsModel:
    requests: list[httpx.Request] = field(default_factory=list)
    outcomes: deque[Any] = field(default_factory=deque)

    def respond(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        outcome = self.outcomes.popleft() if self.outcomes else {"summary": "Normalized security news."}
        if isinstance(outcome, Exception):
            raise outcome
        if isinstance(outcome, httpx.Response):
            return outcome
        content = outcome if isinstance(outcome, str) else json.dumps(outcome)
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": content}}]})


@pytest.fixture
def mock_news_model(monkeypatch):
    model = MockNewsModel()
    monkeypatch.setattr(news_normalizer, "_model_client", lambda timeout: httpx.Client(
        transport=httpx.MockTransport(model.respond), timeout=timeout,
    ))
    return model
