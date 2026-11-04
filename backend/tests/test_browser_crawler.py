from app.scanner.browser_crawler import merge_discovery, summarize_requests

HOST = "app.example.com"


def test_only_fetch_and_xhr_are_kept_and_queries_stripped():
    calls = [
        ("https://app.example.com/api/items?token=SECRET", "GET", "fetch"),
        ("https://app.example.com/app.js", "GET", "script"),
        ("https://abc.supabase.co/rest/v1/posts?select=*", "GET", "xhr"),
    ]
    out = summarize_requests(calls, HOST)
    assert [c["url"] for c in out] == [
        "https://app.example.com/api/items",
        "https://abc.supabase.co/rest/v1/posts",
    ]
    assert "SECRET" not in str(out)


def test_duplicates_are_merged():
    calls = [("https://app.example.com/api/x", "GET", "fetch")] * 3
    assert len(summarize_requests(calls, HOST)) == 1


def test_merge_adds_same_origin_paths_to_endpoints():
    static = {"pages": ["https://app.example.com/"], "endpoints": [], "forms": [], "scripts": []}
    rendered = {
        "pages": ["https://app.example.com/", "https://app.example.com/about"],
        "api_calls": [
            {"url": "https://app.example.com/api/items", "method": "GET", "same_origin": True}
        ],
    }
    out = merge_discovery(static, rendered)
    assert len(out["pages"]) == 2
    assert "/api/items" in out["endpoints"]