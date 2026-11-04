from app.scanner.stack import checklist_items, detect_from


def test_detects_lovable_supabase_vite_vercel():
    html = (
        '<meta property="og:image" content="https://lovable.dev/og.png">'
        '<script type="module" crossorigin src="/assets/index-BU_RQzAi.js"></script>'
    )
    js = 'createClient("https://abcdefghijklmnopqrst.supabase.co")'
    stack = detect_from(html, js, {"Server": "Vercel"})
    assert stack == ["Lovable", "Supabase", "Vite", "Vercel"]


def test_plain_site_detects_nothing():
    assert detect_from("<html></html>", "", {}) == []


def test_checklist_only_for_known_stacks():
    assert checklist_items(["Vercel"]) == []
    assert any("Row Level Security" in i for i in checklist_items(["Supabase"]))