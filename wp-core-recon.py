#!/usr/bin/env python3


"""
Async WordPress Passive Enumerator (Unauthenticated)

Features:
- Async (httpx + asyncio)
- Rate-limit handling with exponential backoff
- Public user enumeration (where allowed)
- Passive plugin & theme fingerprinting
- Passive CSS/JS asset fingerprinting (version + hash)
- WordPress core version identification

Linter: ruff check wp-core-recon.py --extend-select F,B,UP
"""


from __future__ import annotations
import asyncio
import hashlib
import re
import sys
from typing import Any
from urllib.parse import urljoin, urlparse, parse_qs
import httpx


USER_AGENT = "WP-Async-Passive-Enumerator/2.2"
TIMEOUT = 10.0
MAX_RETRIES = 5
BACKOFF_BASE = 1.5


class WordPressAsyncClient:
    """Async, read-only WordPress REST client."""

    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/") + "/"
        self.api_root = urljoin(self.base_url, "wp-json/")
        self.client = httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            timeout=TIMEOUT,
            follow_redirects=True,
        )

    async def close(self) -> None:
        await self.client.aclose()

    async def _get(self, url: str) -> httpx.Response:
        """GET with retry + exponential backoff."""
        delay = BACKOFF_BASE

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                response = await self.client.get(url)
                if response.status_code < 500:
                    return response
            except httpx.RequestError:
                pass

            if attempt < MAX_RETRIES:
                await asyncio.sleep(delay)
                delay *= BACKOFF_BASE

        raise RuntimeError(f"Failed to fetch {url}")

    async def enumerate_users(self) -> list[dict[str, Any]]:
        """Enumerate publicly exposed users."""
        users: list[dict[str, Any]] = []
        page = 1

        while True:
            url = urljoin(self.api_root, f"wp/v2/users?per_page=100&page={page}")
            resp = await self._get(url)

            if resp.status_code in (401, 403):
                raise PermissionError("User enumeration restricted.")

            if resp.status_code != 200:
                raise RuntimeError(f"Unexpected HTTP {resp.status_code}")

            batch = resp.json()

            if not batch:
                break

            users.extend(batch)
            page += 1

        return users

    async def fetch_rest_index(self) -> dict[str, Any]:
        """Fetch REST API index."""
        resp = await self._get(self.api_root)

        if resp.status_code != 200:
            raise RuntimeError("REST index unavailable.")

        return resp.json()

    async def fetch_homepage(self) -> str:
        """Fetch homepage HTML."""
        resp = await self._get(self.base_url)

        if resp.status_code != 200:
            raise RuntimeError("Homepage unavailable.")

        return resp.text

    async def fingerprint_headers(self) -> dict[str, str]:
        """Collect identifying HTTP headers."""
        resp = await self.client.head(self.base_url)
        interesting = {
            k: v
            for k, v in resp.headers.items()
            if k.lower()
            in {"server", "x-powered-by", "x-generator", "x-pingback", "link"}
        }

        return interesting

    async def fingerprint_plugins_themes(self) -> dict[str, set[str]]:
        """Infer plugins/themes from REST namespaces and metadata."""
        index = await self.fetch_rest_index()
        namespaces = index.get("namespaces", [])

        plugins: set[str] = set()
        themes: set[str] = set()

        for ns in namespaces:
            if not ns.startswith("wp/"):
                plugins.add(ns.split("/")[0])

        generator = index.get("generator")

        if generator:
            themes.add(generator)

        return {
            "plugins_inferred": plugins,
            "themes_inferred": themes,
        }

    async def identify_core_version(self) -> str | None:
        """
        Identify WordPress core version using REST generator or asset versions.
        """
        index = await self.fetch_rest_index()
        generator = index.get("generator")

        if generator and "WordPress" in generator:
            return generator.replace("WordPress", "").strip()

        return None

    async def fingerprint_assets(self) -> list[dict[str, str]]:
        """
        Passive CSS/JS fingerprinting:
        - Extract asset URLs
        - Capture version query params
        - Compute SHA-256 hash
        """
        html = await self.fetch_homepage()

        asset_urls = set(
            re.findall(r'(https?://[^"\']+\.(?:css|js)[^"\']*)', html)
        )

        results: list[dict[str, str]] = []

        async def fetch_asset(url: str) -> None:
            try:
                resp = await self._get(url)
                if resp.status_code != 200:
                    return

                parsed = urlparse(url)
                version = parse_qs(parsed.query).get("ver", [""])[0]
                sha256 = hashlib.sha256(resp.content).hexdigest()

                results.append(
                    {
                        "url": url,
                        "type": parsed.path.split(".")[-1],
                        "version": version,
                        "sha256": sha256,
                    }
                )
            except Exception:
                return

        await asyncio.gather(*(fetch_asset(u) for u in asset_urls))

        return results


async def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} https://example.com/")
        sys.exit(1)

    target = sys.argv[1]
    client = WordPressAsyncClient(target)

    print(f"[+] Target: {target}")
    print("[+] Mode: Async, unauthenticated, passive\n")

    try:
        users = await client.enumerate_users()
        print(f"[+] Users exposed: {len(users)}")

        for u in users:
            print(f"  - {u.get('slug')} ({u.get('name')})")
    except Exception as exc:
        print(f"[-] Users: {exc}")

    headers = await client.fingerprint_headers()
    print("\n[+] HTTP Headers:")

    for k, v in headers.items():
        print(f"  - {k}: {v}")

    plugins_themes = await client.fingerprint_plugins_themes()
    print("\n[+] Inferred Plugins:")

    if len(plugins_themes["plugins_inferred"]) > 0:
        for p in sorted(plugins_themes["plugins_inferred"]):
            print(f"  - {p}")
    else:
        print("  - None")

    print("\n[+] Inferred Themes:")

    if len(plugins_themes["themes_inferred"]) > 0:
        for t in sorted(plugins_themes["themes_inferred"]):
            print(f"  - {t}")
    else:
        print("  - None")

    core_version = await client.identify_core_version()
    print("\n[+] WordPress Core Version:")
    print(f"  - {core_version or 'Not disclosed'}")

    assets = await client.fingerprint_assets()
    print(f"\n[+] Asset Fingerprints ({len(assets)}):")

    for a in assets:
        print(
            f"  - {a['type'].upper()} | ver={a['version'] or 'n/a'} | "
            f"SHA256 = {a['sha256']}"
        )

    await client.close()


if __name__ == "__main__":
    asyncio.run(main())

# end of script
