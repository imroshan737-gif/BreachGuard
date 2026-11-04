from urllib.parse import urldefrag, urlparse

from app.core.validation import TargetError, validate_target

MAX_PAGES = 8
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
BLOCKED_TYPES = {"image", "media", "font"}


def summarize_requests(calls, host: str) -> list[dict]:
    """calls: iterable of (url, method, resource_type). Keeps fetch/xhr only
    and strips query strings so tokens in URLs are never stored."""
    seen: dict = {}
    for url, method, rtype in calls:
        if rtype not in ("fetch", "xhr"):
            continue
        u = urlparse(url)
        if u.scheme not in ("http", "https"):
            continue
        clean = f"{u.scheme}://{u.netloc}{u.path}"
        key = (method, clean)
        if key not in seen:
            seen[key] = {
                "url": clean,
                "method": method,
                "same_origin": u.netloc == host,
            }
    return sorted(seen.values(), key=lambda c: (not c["same_origin"], c["url"]))


def merge_discovery(static: dict, rendered: dict) -> dict:
    pages = list(dict.fromkeys(static.get("pages", []) + rendered.get("pages", [])))
    endpoints = set(static.get("endpoints", []))
    api_calls = rendered.get("api_calls", [])
    for c in api_calls:
        if c["same_origin"]:
            endpoints.add(urlparse(c["url"]).path)
    return {
        **static,
        "pages": pages,
        "endpoints": sorted(endpoints)[:100],
        "api_calls": api_calls[:100],
    }


def browser_crawl(start_url: str) -> dict:
    from playwright.sync_api import sync_playwright  # imported lazily

    host = urlparse(start_url).netloc
    calls: list = []
    pages: list[str] = []
    host_ok: dict[str, bool] = {}

    def handle(route, request):
        if request.method not in SAFE_METHODS or request.resource_type in BLOCKED_TYPES:
            return route.abort()
        netloc = urlparse(request.url).netloc
        if netloc not in host_ok:
            try:
                validate_target(request.url)
                host_ok[netloc] = True
            except TargetError:
                host_ok[netloc] = False
        if not host_ok[netloc]:
            return route.abort()
        calls.append((request.url, request.method, request.resource_type))
        return route.continue_()

    start = urldefrag(start_url)[0]
    queue = [start]
    seen = {start}

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(accept_downloads=False)
            context.route("**/*", handle)

            while queue and len(pages) < MAX_PAGES:
                url = queue.pop(0)
                page = context.new_page()
                try:
                    page.goto(url, wait_until="load", timeout=15000)
                    try:
                        page.wait_for_load_state("networkidle", timeout=5000)
                    except Exception:
                        pass
                    page.wait_for_timeout(500)

                    if urlparse(page.url).netloc != host:
                        continue
                    pages.append(urldefrag(page.url)[0])

                    hrefs = page.eval_on_selector_all(
                        "a[href]", "els => els.map(e => e.href)"
                    )
                    for h in hrefs:
                        h = urldefrag(h)[0]
                        if urlparse(h).netloc == host and h not in seen:
                            seen.add(h)
                            queue.append(h)
                except Exception:
                    continue
                finally:
                    page.close()
        finally:
            browser.close()

    return {"pages": pages, "api_calls": summarize_requests(calls, host)}