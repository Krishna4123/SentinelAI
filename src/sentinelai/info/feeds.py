"""Allowlisted HTTPS RSS/Atom feed registry, preferences, and bounded fetcher."""

import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sentinelai.ai.context import redact_secrets

__all__ = [
    "DEFAULT_ALLOWED_DOMAINS",
    "DEFAULT_FEEDS",
    "DEFAULT_TIMEOUT_SECS",
    "MAX_FEED_BYTES",
    "MAX_REDIRECTS",
    "NEWS_CATEGORIES",
    "BriefingPreferences",
    "FeedFetchResult",
    "FeedSource",
    "FeedValidationError",
    "NewsCategory",
    "fetch_feed",
    "validate_feed_url",
]

NewsCategory = Literal["technology", "ai", "business", "india", "world"]

NEWS_CATEGORIES: tuple[NewsCategory, ...] = (
    "technology",
    "ai",
    "business",
    "india",
    "world",
)

_VALID_CATEGORIES: frozenset[str] = frozenset(NEWS_CATEGORIES)

DEFAULT_TIMEOUT_SECS: float = 10.0
MAX_FEED_BYTES: int = 2 * 1024 * 1024
MAX_REDIRECTS: int = 3

_DEFAULT_URLOPEN = urllib.request.urlopen


class FeedValidationError(ValueError):
    """Raised when a feed URL or configuration violates allowlist policy."""


def _validate_https_no_credentials(url: str) -> urllib.parse.SplitResult:
    """Validate that `url` is a clean HTTPS URL with a host and no credentials."""
    if not isinstance(url, str) or not url.strip():
        raise FeedValidationError("Feed URL must be a non-empty string.")
    if url != url.strip() or any(
        ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in url
    ):
        raise FeedValidationError(
            "Feed URL must not contain whitespace or control characters."
        )
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise FeedValidationError(
            f"Feed URL must use https://, got scheme {parsed.scheme!r}."
        )
    if parsed.username is not None or parsed.password is not None:
        raise FeedValidationError("Feed URL must not embed credentials.")
    if not parsed.hostname:
        raise FeedValidationError("Feed URL must include a valid hostname.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise FeedValidationError(f"Feed URL has invalid port: {exc}") from exc
    return parsed


def validate_feed_url(
    url: str,
    allowed_domains: frozenset[str] | set[str] | None = None,
) -> str:
    """Validate an HTTPS feed URL against an explicit domain allowlist."""
    parsed = _validate_https_no_credentials(url)
    domains = (
        DEFAULT_ALLOWED_DOMAINS
        if allowed_domains is None
        else {
            d.strip().lower()
            for d in allowed_domains
            if isinstance(d, str) and d.strip()
        }
    )
    hostname = (parsed.hostname or "").lower()
    if hostname not in domains:
        raise FeedValidationError(
            f"Feed domain {hostname!r} is not in the configured HTTPS allowlist."
        )
    return url


@dataclass(frozen=True)
class FeedSource:
    """Metadata describing an allowlisted public RSS or Atom feed."""

    feed_id: str
    name: str
    category: NewsCategory
    url: str

    def __post_init__(self) -> None:
        if not isinstance(self.feed_id, str) or not self.feed_id.strip():
            raise FeedValidationError("FeedSource.feed_id must be a non-empty string.")
        if not isinstance(self.name, str) or not self.name.strip():
            raise FeedValidationError("FeedSource.name must be a non-empty string.")
        if self.category not in _VALID_CATEGORIES:
            raise FeedValidationError(
                f"FeedSource.category must be one of {NEWS_CATEGORIES}, got {self.category!r}"
            )
        _validate_https_no_credentials(self.url)


DEFAULT_FEEDS: tuple[FeedSource, ...] = (
    # technology
    FeedSource(
        feed_id="bbc-technology",
        name="BBC Technology",
        category="technology",
        url="https://feeds.bbci.co.uk/news/technology/rss.xml",
    ),
    FeedSource(
        feed_id="ars-technica",
        name="Ars Technica",
        category="technology",
        url="https://feeds.arstechnica.com/arstechnica/technology-lab",
    ),
    FeedSource(
        feed_id="hacker-news",
        name="Hacker News",
        category="technology",
        url="https://hnrss.org/frontpage",
    ),
    # ai
    FeedSource(
        feed_id="mit-tech-review-ai",
        name="MIT Technology Review AI",
        category="ai",
        url="https://www.technologyreview.com/topic/artificial-intelligence/feed",
    ),
    FeedSource(
        feed_id="huggingface-blog",
        name="Hugging Face Blog",
        category="ai",
        url="https://huggingface.co/blog/feed.xml",
    ),
    FeedSource(
        feed_id="simon-willison",
        name="Simon Willison Weblog",
        category="ai",
        url="https://simonwillison.net/atom/everything/",
    ),
    # business
    FeedSource(
        feed_id="bbc-business",
        name="BBC Business",
        category="business",
        url="https://feeds.bbci.co.uk/news/business/rss.xml",
    ),
    FeedSource(
        feed_id="cnbc-business",
        name="CNBC Business",
        category="business",
        url="https://www.cnbc.com/id/10001147/device/rss/rss.html",
    ),
    # india
    FeedSource(
        feed_id="the-hindu-national",
        name="The Hindu National",
        category="india",
        url="https://www.thehindu.com/news/national/feeder/default.rss",
    ),
    FeedSource(
        feed_id="livemint-news",
        name="Livemint",
        category="india",
        url="https://www.livemint.com/rss/news",
    ),
    FeedSource(
        feed_id="bbc-india",
        name="BBC India",
        category="india",
        url="https://feeds.bbci.co.uk/news/world/asia/india/rss.xml",
    ),
    # world
    FeedSource(
        feed_id="bbc-world",
        name="BBC World",
        category="world",
        url="https://feeds.bbci.co.uk/news/world/rss.xml",
    ),
    FeedSource(
        feed_id="npr-world",
        name="NPR World",
        category="world",
        url="https://feeds.npr.org/1004/rss.xml",
    ),
    FeedSource(
        feed_id="guardian-world",
        name="The Guardian World",
        category="world",
        url="https://www.theguardian.com/world/rss",
    ),
)

DEFAULT_ALLOWED_DOMAINS: frozenset[str] = frozenset(
    (urllib.parse.urlsplit(feed.url).hostname or "").lower() for feed in DEFAULT_FEEDS
)


@dataclass(frozen=True)
class BriefingPreferences:
    """User preferences governing feed selection, caching, and offline mode."""

    enabled_categories: tuple[NewsCategory, ...] = NEWS_CATEGORIES
    max_stories: int = 15
    cache_ttl_minutes: int = 30
    offline_only: bool = False
    custom_feeds: tuple[FeedSource, ...] = ()
    allowed_domains: frozenset[str] = DEFAULT_ALLOWED_DOMAINS
    include_default_feeds: bool = True

    def __post_init__(self) -> None:
        deduped_cats: list[NewsCategory] = []
        for cat in self.enabled_categories:
            if cat not in _VALID_CATEGORIES:
                raise FeedValidationError(
                    f"Unsupported news category {cat!r}; expected one of {NEWS_CATEGORIES}"
                )
            if cat not in deduped_cats:
                deduped_cats.append(cat)
        if not deduped_cats:
            raise FeedValidationError(
                "BriefingPreferences.enabled_categories must contain at least one category."
            )
        object.__setattr__(self, "enabled_categories", tuple(deduped_cats))

        if isinstance(self.max_stories, bool) or not isinstance(self.max_stories, int):
            raise TypeError("max_stories must be an int.")
        if self.max_stories < 1 or self.max_stories > 200:
            raise ValueError(
                f"max_stories must be between 1 and 200, got {self.max_stories}"
            )

        if isinstance(self.cache_ttl_minutes, bool) or not isinstance(
            self.cache_ttl_minutes, int
        ):
            raise TypeError("cache_ttl_minutes must be an int.")
        if self.cache_ttl_minutes < 0:
            raise ValueError(
                f"cache_ttl_minutes must be non-negative, got {self.cache_ttl_minutes}"
            )

        if not isinstance(self.offline_only, bool):
            raise TypeError("offline_only must be a bool.")
        if not isinstance(self.include_default_feeds, bool):
            raise TypeError("include_default_feeds must be a bool.")

        normalized_domains = frozenset(
            d.strip().lower()
            for d in self.allowed_domains
            if isinstance(d, str) and d.strip()
        )
        if not normalized_domains and (self.include_default_feeds or self.custom_feeds):
            raise FeedValidationError("allowed_domains must not be empty.")
        object.__setattr__(self, "allowed_domains", normalized_domains)

        custom_tuple = tuple(self.custom_feeds)
        for feed in custom_tuple:
            if not isinstance(feed, FeedSource):
                raise TypeError("custom_feeds entries must be FeedSource instances.")
            validate_feed_url(feed.url, normalized_domains)
        object.__setattr__(self, "custom_feeds", custom_tuple)

    def selected_feeds(self) -> tuple[FeedSource, ...]:
        """Return enabled feeds filtered by `enabled_categories`."""
        enabled = set(self.enabled_categories)
        sources: list[FeedSource] = []
        if self.include_default_feeds:
            sources.extend(f for f in DEFAULT_FEEDS if f.category in enabled)
        sources.extend(f for f in self.custom_feeds if f.category in enabled)
        return tuple(sources)


@dataclass(frozen=True)
class FeedFetchResult:
    """Structured outcome from fetching one RSS/Atom feed."""

    feed: FeedSource
    ok: bool
    raw_xml: bytes | None = None
    content_type: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    fetched_utc: str = ""


class _RedirectPolicyError(urllib.error.URLError):
    """Raised internally when a redirect violates allowlist or hop limits."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.policy_code = code
        self.policy_reason = reason


class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTP redirect handler enforcing HTTPS, allowlisted domains, and hop caps."""

    def __init__(
        self,
        allowed_domains: frozenset[str],
        *,
        max_redirects: int = MAX_REDIRECTS,
    ) -> None:
        self._allowed_domains = allowed_domains
        self._max_redirects = max_redirects
        self._redirects_seen = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        self._redirects_seen += 1
        if self._redirects_seen > self._max_redirects:
            raise _RedirectPolicyError(
                "redirect_blocked",
                f"Exceeded maximum redirect count ({self._max_redirects}).",
            )
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        try:
            validate_feed_url(resolved, self._allowed_domains)
        except FeedValidationError as exc:
            raise _RedirectPolicyError("redirect_blocked", str(exc)) from exc
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_bounded_response(resp: Any, max_bytes: int) -> tuple[bytes, str | None]:
    """Read up to `max_bytes` from an HTTP response or fail if exceeded."""
    headers = getattr(resp, "headers", None)
    content_type: str | None = None
    if headers is not None and hasattr(headers, "get"):
        raw_ct = headers.get("Content-Type")
        if isinstance(raw_ct, str) and raw_ct.strip():
            content_type = raw_ct.strip()
        raw_len = headers.get("Content-Length")
        if (
            isinstance(raw_len, str)
            and raw_len.strip().isdigit()
            and int(raw_len.strip()) > max_bytes
        ):
            raise _RedirectPolicyError(
                "size_limit_exceeded",
                f"Feed Content-Length exceeds {max_bytes} byte cap.",
            )

    raw = resp.read(max_bytes + 1)
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("Feed transport returned non-bytes payload.")
    data = bytes(raw)
    if len(data) > max_bytes:
        raise _RedirectPolicyError(
            "size_limit_exceeded",
            f"Feed response exceeded {max_bytes} byte cap.",
        )
    return data, content_type


def fetch_feed(
    feed: FeedSource,
    *,
    allowed_domains: frozenset[str] = DEFAULT_ALLOWED_DOMAINS,
    timeout_secs: float = DEFAULT_TIMEOUT_SECS,
    max_bytes: int = MAX_FEED_BYTES,
    offline_only: bool = False,
    transport: Callable[[urllib.request.Request, float], Any] | None = None,
) -> FeedFetchResult:
    """Fetch a single allowlisted HTTPS feed with bounded size, timeout, and redirect checks."""
    fetched_utc = _utc_now_iso()

    if offline_only:
        return FeedFetchResult(
            feed=feed,
            ok=False,
            error_code="offline",
            error_message="Offline mode is enabled; network fetch skipped.",
            fetched_utc=fetched_utc,
        )

    if timeout_secs <= 0:
        raise ValueError(f"timeout_secs must be positive, got {timeout_secs}")
    if max_bytes <= 0:
        raise ValueError(f"max_bytes must be positive, got {max_bytes}")

    normalized_domains = frozenset(
        d.strip().lower() for d in allowed_domains if isinstance(d, str) and d.strip()
    )

    try:
        validated_url = validate_feed_url(feed.url, normalized_domains)
    except FeedValidationError as exc:
        return FeedFetchResult(
            feed=feed,
            ok=False,
            error_code="disallowed_url",
            error_message=str(exc),
            fetched_utc=fetched_utc,
        )

    req = urllib.request.Request(
        validated_url,
        headers={
            "User-Agent": "SentinelAI-NewsReader/0.1",
            "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml",
        },
        method="GET",
    )

    try:
        if transport is not None:
            ctx = transport(req, timeout_secs)
        elif urllib.request.urlopen is not _DEFAULT_URLOPEN:
            ctx = urllib.request.urlopen(req, timeout=timeout_secs)
        else:
            opener = urllib.request.build_opener(
                _AllowlistRedirectHandler(normalized_domains)
            )
            ctx = opener.open(req, timeout=timeout_secs)

        with ctx as resp:
            geturl = getattr(resp, "geturl", None)
            if callable(geturl):
                final_url = geturl()
                if isinstance(final_url, str) and final_url:
                    validate_feed_url(final_url, normalized_domains)
            raw_xml, content_type = _read_bounded_response(resp, max_bytes)
    except _RedirectPolicyError as exc:
        return FeedFetchResult(
            feed=feed,
            ok=False,
            error_code=exc.policy_code,
            error_message=redact_secrets(exc.policy_reason),
            fetched_utc=fetched_utc,
        )
    except FeedValidationError as exc:
        return FeedFetchResult(
            feed=feed,
            ok=False,
            error_code="redirect_blocked",
            error_message=redact_secrets(str(exc)),
            fetched_utc=fetched_utc,
        )
    except urllib.error.HTTPError as exc:
        return FeedFetchResult(
            feed=feed,
            ok=False,
            error_code="http_error",
            error_message=redact_secrets(f"HTTP {exc.code}: {exc.reason}"),
            fetched_utc=fetched_utc,
        )
    except TimeoutError as exc:
        return FeedFetchResult(
            feed=feed,
            ok=False,
            error_code="timeout",
            error_message=redact_secrets(f"Feed request timed out: {exc}"),
            fetched_utc=fetched_utc,
        )
    except (urllib.error.URLError, OSError, TypeError, ValueError) as exc:
        return FeedFetchResult(
            feed=feed,
            ok=False,
            error_code="network_error",
            error_message=redact_secrets(f"Feed network error: {exc}"),
            fetched_utc=fetched_utc,
        )

    return FeedFetchResult(
        feed=feed,
        ok=True,
        raw_xml=raw_xml,
        content_type=content_type,
        fetched_utc=fetched_utc,
    )
