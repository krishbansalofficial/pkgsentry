"""Poller parsing/normalization on recorded-shape fixtures (no network)."""

import asyncio

import httpx
import pytest
import respx

from pkgsentry_worker import http as h
from pkgsentry_worker import npm, pypi

RSS = """<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>
<item><title>foo 1.2.3</title><link>https://pypi.org/project/foo/1.2.3/</link><pubDate>Sun, 29 Nov 2026 04:37:54 GMT</pubDate></item>
<item><title>bar added</title><link>https://pypi.org/project/bar/</link><pubDate>Sun, 29 Nov 2026 04:38:00 GMT</pubDate></item>
</channel></rss>"""


def test_parse_rss_updates_and_packages():
    items = pypi.parse_rss(RSS)
    assert [(n, v) for n, v, _ in items] == [("foo", "1.2.3"), ("bar", None)]
    assert items[0][2].year == 2026


def test_rss_rejects_entity_expansion():
    bomb = '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><rss><channel><item><link>&b;</link></item></channel></rss>'
    with pytest.raises(Exception):  # noqa: B017  # defusedxml raises its own EntitiesForbidden
        pypi.parse_rss(bomb)


PACKUMENT = {
    "name": "demo",
    "time": {
        "created": "2026-01-01T00:00:00Z",
        "1.0.0": "2026-01-01T00:00:00Z",
        "1.0.1": "2026-11-29T04:00:00Z",
    },
    "versions": {
        "1.0.0": {
            "maintainers": [{"name": "alice"}],
            "dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz", "shasum": "ab"},
        },
        "1.0.1": {
            "maintainers": [{"name": "mallory"}],
            "_npmUser": {"name": "mallory"},
            "scripts": {"postinstall": "node x.js"},
            "dependencies": {"a": "1"},
            "repository": {"url": "git+https://github.com/alice/demo.git"},
            "dist": {
                "tarball": "https://registry.npmjs.org/demo/-/demo-1.0.1.tgz",
                "integrity": "sha512-AAAA",
            },
        },
    },
}


def test_npm_normalize():
    m = npm.normalize(PACKUMENT, "1.0.1")
    assert (
        m["prev_maintainers"] == ["alice"] and m["maintainers"] == ["mallory"] and m["publisher"] == "mallory"
    )
    assert m["version_index"] == 1 and m["n_versions"] == 2 and m["scripts"] == {"postinstall": "node x.js"}
    assert m["hash"].startswith("sha512:") and m["tarball_url"].endswith("demo-1.0.1.tgz")
    assert m["dependencies"] == ["a"]


def test_pypi_normalize_prefers_sdist():
    project = {
        "info": {
            "name": "foo",
            "version": "1.0",
            "summary": "s",
            "project_urls": {"Source": "https://github.com/o/foo"},
            "requires_dist": ["requests>=2", "rich[jupyter] ; extra == 'x'"],
        },
        "releases": {
            "0.9": [{"upload_time_iso_8601": "2025-01-01T00:00:00Z"}],
            "1.0": [{"upload_time_iso_8601": "2026-01-01T00:00:00Z"}],
        },
    }
    vdoc = {
        "info": project["info"],
        "urls": [
            {
                "packagetype": "bdist_wheel",
                "url": "https://files.pythonhosted.org/w.whl",
                "digests": {"sha256": "1"},
            },
            {
                "packagetype": "sdist",
                "url": "https://files.pythonhosted.org/s.tar.gz",
                "digests": {"sha256": "2"},
                "size": 10,
            },
        ],
    }
    m = pypi.normalize(project, vdoc)
    assert m["tarball_url"].endswith("s.tar.gz") and m["hash"] == "sha256:2"
    assert m["dependencies"] == ["requests", "rich"] and m["repository"] == "https://github.com/o/foo"
    assert m["version_index"] == 1 and m["prev_version_time"].startswith("2025")


@respx.mock
def test_backoff_on_429_then_success(monkeypatch):
    async def fast_sleep(_):
        return None

    monkeypatch.setattr(h.asyncio, "sleep", fast_sleep)
    route = respx.get("https://registry.npmjs.org/x").mock(
        side_effect=[
            httpx.Response(429, headers={"retry-after": "1"}),
            httpx.Response(503),
            httpx.Response(200, json={"ok": 1}),
        ]
    )

    async def go():
        async with httpx.AsyncClient() as c:
            return await h.get_json(c, "https://registry.npmjs.org/x")

    assert asyncio.run(go()) == {"ok": 1} and route.call_count == 3


@respx.mock
def test_404_returns_none():
    respx.get("https://registry.npmjs.org/gone").mock(return_value=httpx.Response(404))

    async def go():
        async with httpx.AsyncClient() as c:
            return await h.get_json(c, "https://registry.npmjs.org/gone")

    assert asyncio.run(go()) is None
