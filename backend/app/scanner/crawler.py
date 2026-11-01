import re
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlparse

import httpx

from app.core.validation import TargetError, validate_target

MAX_PAGES = 25
MAX_DEPTH = 2
MAX_JS_FILES = 10
MAX_BYTES = 1_000_000

API_RE = re.compile(
    r"""["'`](/(?:api|rest|graphql|trpc|v\d)[A-Za-z0-9_\-./]*)["'`]"""
)


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {
                "action": a.get("action") or "",
                "method": (a.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            # only the field name and type are kept, never the value
            self._form["inputs"].append(
                {"name": a.get("name") or "", "type": a.get("type") or tag}
            )

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def parse_page(html: str, base_url: str) -> dict:
    p = _PageParser()
    try:
        p.feed(html)
    except Exception:
        pass
    return {
        "links": [urljoin(base_url, x) for x in p.links],
        "scripts": [urljoin(base_url, x) for x in p.scripts],
        "forms": [
            {
                "action": urljoin(base_url, f["action"]),
                "method": f["method"],
                "inputs": f["inputs"],
            }
            for f in p.forms
        ],
    }


def extract_api_paths(text: str) -> set[str]:
    return set(API_RE.findall(text))


def _norm(url: str) -> str:
    return urldefrag(url)[0]


def _same_origin(url: str, host: str) -> bool:
    u = urlparse(url)
    return u.scheme in ("http", "https") and u.netloc == host


def crawl(start_url: str) -> dict:
    host = urlparse(start_url).netloc
    start = _norm(start_url)
    seen = {start}
    queue = [(start, 0)]
    pages: list[str] = []
    forms: list[dict] = []
    scripts: set[str] = set()
    endpoints: set[str] = set()

    with httpx.Client(timeout=10, follow_redirects=False) as client:
        while queue and len(pages) < MAX_PAGES:
            url, depth = queue.pop(0)
            try:
                validate_target(url)
                r = client.get(url)
            except (TargetError, httpx.HTTPError):
                continue

            if r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("location")
                if loc:
                    nxt = _norm(urljoin(url, loc))
                    if _same_origin(nxt, host) and nxt not in seen:
                        seen.add(nxt)
                        queue.append((nxt, depth))
                continue

            if r.status_code != 200 or "text/html" not in r.headers.get("content-type", ""):
                continue

            pages.append(url)
            found = parse_page(r.text[:MAX_BYTES], url)
            endpoints |= extract_api_paths(r.text[:MAX_BYTES])

            for f in found["forms"]:
                if len(forms) < 50:
                    forms.append({"page": url, **f})
            for s in found["scripts"]:
                if _same_origin(s, host):
                    scripts.add(_norm(s))
            if depth < MAX_DEPTH:
                for link in found["links"]:
                    link = _norm(link)
                    if _same_origin(link, host) and link not in seen:
                        seen.add(link)
                        queue.append((link, depth + 1))

        for s in sorted(scripts)[:MAX_JS_FILES]:
            try:
                validate_target(s)
                r = client.get(s)
            except (TargetError, httpx.HTTPError):
                continue
            if r.status_code == 200:
                endpoints |= extract_api_paths(r.text[:3_000_000])

    return {
        "pages": pages,
        "forms": forms,
        "endpoints": sorted(endpoints)[:100],
        "scripts": sorted(scripts),
    }