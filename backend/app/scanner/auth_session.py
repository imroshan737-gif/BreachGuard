from app.core.validation import validate_target

DEFAULT_USER_SELECTORS = (
    'input[type="email"], input[name="email"], input[name="username"], '
    'input[id="email"], input[id="username"]'
)
DEFAULT_PASS_SELECTORS = 'input[type="password"]'


def capture_session(
    login_url: str,
    email: str,
    password: str,
    submit_text: str | None = None,
) -> dict:
    """Logs in with a real browser and returns the resulting cookies/storage
    (Playwright's storage_state). Raises on failure; caught by the caller."""
    from playwright.sync_api import sync_playwright

    validate_target(login_url)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context()
            page = context.new_page()
            page.goto(login_url, wait_until="load", timeout=15000)

            page.locator(DEFAULT_USER_SELECTORS).first.fill(email, timeout=8000)
            page.locator(DEFAULT_PASS_SELECTORS).first.fill(password, timeout=8000)

            if submit_text:
                page.get_by_text(submit_text, exact=False).first.click(timeout=8000)
            else:
                page.keyboard.press("Enter")

            try:
                page.wait_for_load_state("networkidle", timeout=8000)
            except Exception:
                pass
            page.wait_for_timeout(1000)

            return context.storage_state()
        finally:
            browser.close()