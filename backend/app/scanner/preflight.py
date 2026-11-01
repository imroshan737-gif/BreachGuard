import httpx


def classify_response(status: int, headers: dict) -> tuple[str, str]:
    """Returns ("ok" | "warn" | "fail", message)."""
    h = {k.lower(): v for k, v in headers.items()}

    if "x-vercel-error" in h:
        return "fail", (
            f"No site is deployed at this address (host error: "
            f"{h['x-vercel-error']}). Check the URL for typos."
        )
    if status in (404, 410):
        return "fail", (
            f"The homepage returned HTTP {status} (not found). "
            "Check that the URL is correct."
        )
    if status >= 500:
        return "fail", (
            f"The site returned a server error (HTTP {status}), "
            "so it could not be scanned reliably."
        )
    if status in (401, 403):
        return "warn", (
            f"The homepage returned HTTP {status} (access restricted). "
            "Only what is publicly visible was tested."
        )
    if 300 <= status < 400:
        where = h.get("location", "another address")
        return "warn", (
            f"The URL redirects to {where}. Results describe the redirect "
            "response, not the final page. Scan the final URL directly."
        )
    if status >= 400:
        return "warn", f"The homepage returned HTTP {status}. Results may be incomplete."
    return "ok", ""


def check_reachable(url: str) -> tuple[str, str]:
    try:
        with httpx.Client(timeout=10, follow_redirects=False) as client:
            r = client.get(url)
    except httpx.HTTPError as e:
        return "fail", f"Could not connect to the site ({type(e).__name__})."
    return classify_response(r.status_code, dict(r.headers))