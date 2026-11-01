from app.scanner.crawler import extract_api_paths, parse_page

HTML = """
<html><body>
<a href="/about">About</a>
<a href="https://other.com/x">Out</a>
<script src="/app.js"></script>
<form action="/login" method="POST">
  <input name="email" type="email" value="secret@x.com">
  <input name="password" type="password">
</form>
</body></html>
"""


def test_parse_page_finds_links_scripts_forms():
    r = parse_page(HTML, "https://example.com/")
    assert "https://example.com/about" in r["links"]
    assert r["scripts"] == ["https://example.com/app.js"]
    form = r["forms"][0]
    assert form["action"] == "https://example.com/login"
    assert form["method"] == "post"
    assert [i["name"] for i in form["inputs"]] == ["email", "password"]


def test_form_values_are_never_stored():
    r = parse_page(HTML, "https://example.com/")
    assert "secret@x.com" not in str(r)


def test_extract_api_paths():
    js = 'fetch("/api/users"); x = "/not-api"; y = `/rest/v1/profiles`'
    assert extract_api_paths(js) == {"/api/users", "/rest/v1/profiles"}