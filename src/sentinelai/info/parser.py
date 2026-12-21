"""Safe RSS 2.0 / Atom XML parsing, HTML sanitization, deduplication, and untrusted fencing."""

import difflib
import email.utils
import hashlib
import html
import re
import urllib.parse
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any

import defusedxml.ElementTree as SafeET
from defusedxml import DefusedXmlException

from sentinelai.ai.context import redact_secrets
from sentinelai.info.feeds import NEWS_CATEGORIES, NewsCategory

__all__ = [
    "FeedParseError",
    "NewsItem",
    "UnsafeLinkError",
    "canonicalize_url",
    "deduplicate_items",
    "format_items_for_untrusted_prompt",
    "normalize_title",
    "parse_feed_xml",
    "strip_html_to_text",
    "validate_display_url",
]

_VALID_CATEGORIES: frozenset[str] = frozenset(NEWS_CATEGORIES)
_TRACKING_PARAM_EXACT: frozenset[str] = frozenset(
    {"fbclid", "gclid", "mc_cid", "mc_eid", "ref", "ref_src", "igshid"}
)
_BLOCK_TAGS: frozenset[str] = frozenset(
    {"p", "br", "div", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6"}
)
_SKIP_TEXT_TAGS: frozenset[str] = frozenset(
    {"script", "style", "noscript", "iframe", "object", "embed", "svg"}
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PUNCT_RE = re.compile(r"[^a-z0-9\s]+")


class FeedParseError(ValueError):
    """Raised when an XML feed is malformed, unsupported, or rejected by defusedxml."""


class UnsafeLinkError(ValueError):
    """Raised when an article link uses an unsafe or non-HTTP(S) URI scheme."""


class _PlainTextHTMLParser(HTMLParser):
    """Minimal HTML-to-plain-text parser that drops scripts, styles, and tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._chunks: list[str] = []
        self._skip_depth: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        del attrs
        lower = tag.lower()
        if lower in _SKIP_TEXT_TAGS:
            self._skip_depth += 1
        elif self._skip_depth == 0 and lower in _BLOCK_TAGS:
            self._chunks.append(" ")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in _SKIP_TEXT_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
        elif self._skip_depth == 0 and lower in _BLOCK_TAGS:
            self._chunks.append(" ")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        del attrs
        if self._skip_depth == 0 and tag.lower() in _BLOCK_TAGS:
            self._chunks.append(" ")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def handle_entityref(self, name: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(html.unescape(f"&{name};"))

    def handle_charref(self, name: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(html.unescape(f"&#{name};"))

    def get_text(self) -> str:
        return "".join(self._chunks)


def strip_html_to_text(raw_html: str, *, max_length: int = 500) -> str:
    """Strip HTML tags/scripts cleanly into plain, single-line summary text."""
    if not isinstance(raw_html, str):
        raise TypeError(f"raw_html must be a str, got {type(raw_html).__name__}")
    if max_length < 1:
        raise ValueError(f"max_length must be positive, got {max_length}")

    unescaped = html.unescape(raw_html)
    parser = _PlainTextHTMLParser()
    parser.feed(unescaped)
    parser.close()

    cleaned = _CONTROL_CHARS_RE.sub(" ", parser.get_text())
    collapsed = " ".join(cleaned.split())
    if len(collapsed) <= max_length:
        return collapsed
    if max_length <= 3:
        return collapsed[:max_length]
    return collapsed[: max_length - 3].rstrip() + "..."


def validate_display_url(url: str) -> str:
    """Validate an article URL for safe display, allowing only http:// or https://."""
    if not isinstance(url, str):
        raise UnsafeLinkError(f"Link must be a str, got {type(url).__name__}")
    cleaned = url.strip()
    if not cleaned:
        raise UnsafeLinkError("Link must not be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise UnsafeLinkError("Link must not contain whitespace or control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise UnsafeLinkError(
            f"Rejected unsafe or unsupported link scheme {scheme!r}; only http/https allowed."
        )
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeLinkError("Link must not contain embedded credentials.")
    if not parsed.hostname:
        raise UnsafeLinkError("Link must contain a valid hostname.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise UnsafeLinkError(f"Link has invalid port: {exc}") from exc
    return cleaned


def canonicalize_url(url: str) -> str:
    """Normalize an HTTP(S) URL for cross-feed deduplication."""
    if not isinstance(url, str) or not url.strip():
        return ""
    try:
        validated = validate_display_url(url)
    except UnsafeLinkError:
        return ""

    parsed = urllib.parse.urlsplit(validated)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    port = parsed.port
    netloc = hostname
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = f"{hostname}:{port}"

    path = parsed.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")

    kept_params: list[tuple[str, str]] = []
    for key, val in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False):
        lower_key = key.lower()
        if lower_key.startswith("utm_") or lower_key in _TRACKING_PARAM_EXACT:
            continue
        kept_params.append((key, val))
    kept_params.sort()
    query = urllib.parse.urlencode(kept_params)
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def normalize_title(title: str) -> str:
    """Normalize a headline for duplicate detection."""
    if not isinstance(title, str):
        return ""
    lowered = _PUNCT_RE.sub(" ", title.lower())
    return " ".join(lowered.split())


def _compute_content_hash(link: str, title: str, summary: str) -> str:
    canonical = canonicalize_url(link) or link.strip()
    payload = f"{canonical}\n{normalize_title(title)}\n{summary.strip()}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class NewsItem:
    """One parsed, untrusted external news story."""

    title: str
    summary: str
    source_name: str
    category: NewsCategory
    published_utc: str
    link: str
    content_hash: str
    untrusted_external_content: bool = True
    link_rejected: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("NewsItem.title must be a non-empty string.")
        if not isinstance(self.summary, str):
            raise TypeError("NewsItem.summary must be a string.")
        if not isinstance(self.source_name, str) or not self.source_name.strip():
            raise ValueError("NewsItem.source_name must be a non-empty string.")
        if self.category not in _VALID_CATEGORIES:
            raise ValueError(f"Unsupported category {self.category!r}")
        if not isinstance(self.published_utc, str):
            raise TypeError("NewsItem.published_utc must be a string.")
        if not isinstance(self.link, str):
            raise TypeError("NewsItem.link must be a string.")
        if self.link:
            validate_display_url(self.link)
        if not isinstance(self.content_hash, str) or not self.content_hash.strip():
            raise ValueError("NewsItem.content_hash must be a non-empty string.")
        if self.untrusted_external_content is not True:
            raise ValueError("NewsItem.untrusted_external_content must always be True.")
        if not isinstance(self.link_rejected, bool):
            raise TypeError("NewsItem.link_rejected must be a bool.")

    def to_dict(self) -> dict[str, Any]:
        """Serialize this news item to a JSON-compatible dictionary."""
        return {
            "title": self.title,
            "summary": self.summary,
            "source_name": self.source_name,
            "category": self.category,
            "published_utc": self.published_utc,
            "link": self.link,
            "content_hash": self.content_hash,
            "untrusted_external_content": True,
            "link_rejected": self.link_rejected,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NewsItem":
        """Deserialize and re-validate a `NewsItem` from untrusted JSON."""
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict, got {type(data).__name__}")
        raw_link = data.get("link", "")
        link = ""
        link_rejected = bool(data.get("link_rejected", False))
        if isinstance(raw_link, str) and raw_link.strip():
            try:
                link = validate_display_url(raw_link)
            except UnsafeLinkError:
                link = ""
                link_rejected = True
        elif raw_link not in ("", None):
            link = ""
            link_rejected = True

        return cls(
            title=str(data["title"]),
            summary=str(data.get("summary", "")),
            source_name=str(data["source_name"]),
            category=data["category"],
            published_utc=str(data.get("published_utc", "")),
            link=link,
            content_hash=str(data["content_hash"]),
            untrusted_external_content=True,
            link_rejected=link_rejected,
        )


def _local_name(tag: str) -> str:
    """Return the local XML element name without namespace URI."""
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def _extract_markup_excluding_unsafe_tags(elem: ET.Element) -> str:
    """Extract text/markup from an XML element while stripping script/style subtrees."""
    parts: list[str] = []
    if elem.text:
        parts.append(elem.text)
    for child in elem:
        tag_name = _local_name(child.tag)
        if tag_name not in _SKIP_TEXT_TAGS:
            if tag_name in _BLOCK_TAGS:
                parts.append(" ")
            parts.append(_extract_markup_excluding_unsafe_tags(child))
            if tag_name in _BLOCK_TAGS:
                parts.append(" ")
        if child.tail:
            parts.append(child.tail)
    return "".join(parts)


def _child_text(elem: ET.Element, names: tuple[str, ...]) -> str:
    """Return the first matching direct child's sanitized text/markup content."""
    wanted = {n.lower() for n in names}
    for child in elem:
        if _local_name(child.tag) in wanted:
            text = _extract_markup_excluding_unsafe_tags(child).strip()
            if text:
                return text
    return ""


def _parse_timestamp_utc(raw_date: str) -> str:
    """Normalize RFC 2822 or ISO-8601 date strings into UTC ISO-8601."""
    cleaned = raw_date.strip()
    if not cleaned:
        return ""
    try:
        iso_candidate = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass

    try:
        dt = email.utils.parsedate_to_datetime(cleaned)
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        pass

    return ""


def _extract_atom_link(entry: ET.Element) -> str:
    """Extract the primary link href from an Atom <entry> element."""
    fallback = ""
    for child in entry:
        if _local_name(child.tag) != "link":
            continue
        href = (child.attrib.get("href") or "").strip()
        if not href:
            href = "".join(child.itertext()).strip()
        if not href:
            continue
        rel = (child.attrib.get("rel") or "alternate").strip().lower()
        if rel == "alternate":
            return href
        if not fallback:
            fallback = href
    return fallback


def _safe_link_or_reject(raw_link: str) -> tuple[str, bool]:
    """Validate display URL; reject unsafe schemes such as javascript:/data:."""
    if not raw_link or not raw_link.strip():
        return "", False
    try:
        return validate_display_url(raw_link), False
    except UnsafeLinkError:
        return "", True


def parse_feed_xml(
    raw_xml: bytes | str,
    *,
    source_name: str,
    category: NewsCategory,
    max_items: int = 100,
) -> list[NewsItem]:
    """Safely parse RSS 2.0 or Atom XML via `defusedxml` into `NewsItem` records."""
    if not isinstance(source_name, str) or not source_name.strip():
        raise ValueError("source_name must be a non-empty string.")
    if category not in _VALID_CATEGORIES:
        raise ValueError(f"Unsupported category {category!r}")
    if max_items < 1:
        raise ValueError(f"max_items must be positive, got {max_items}")

    try:
        root = SafeET.fromstring(raw_xml)
    except DefusedXmlException as exc:
        raise FeedParseError(
            f"XML blocked by defusedxml security policy: {exc}"
        ) from exc
    except ET.ParseError as exc:
        raise FeedParseError(f"Malformed XML feed: {exc}") from exc

    root_name = _local_name(root.tag)
    entries: list[tuple[str, str, str, str]] = []

    if root_name in {"rss", "rdf"}:
        channel_items = [el for el in root.iter() if _local_name(el.tag) == "item"]
        for item_el in channel_items[:max_items]:
            raw_title = _child_text(item_el, ("title",))
            raw_desc = _child_text(item_el, ("description", "encoded", "summary"))
            raw_link = _child_text(item_el, ("link",))
            raw_date = _child_text(item_el, ("pubdate", "date", "published", "updated"))
            entries.append((raw_title, raw_desc, raw_link, raw_date))
    elif root_name == "feed":
        atom_entries = [el for el in root if _local_name(el.tag) == "entry"]
        for entry_el in atom_entries[:max_items]:
            raw_title = _child_text(entry_el, ("title",))
            raw_desc = _child_text(entry_el, ("summary", "content"))
            raw_link = _extract_atom_link(entry_el)
            raw_date = _child_text(entry_el, ("published", "updated"))
            entries.append((raw_title, raw_desc, raw_link, raw_date))
    else:
        raise FeedParseError(f"Unsupported feed root element <{root_name}>.")

    parsed_items: list[NewsItem] = []
    for raw_title, raw_desc, raw_link, raw_date in entries:
        title = strip_html_to_text(raw_title, max_length=240)
        if not title:
            continue
        summary = strip_html_to_text(raw_desc, max_length=500)
        link, link_rejected = _safe_link_or_reject(raw_link)
        published_utc = _parse_timestamp_utc(raw_date)
        content_hash = _compute_content_hash(link, title, summary)
        parsed_items.append(
            NewsItem(
                title=title,
                summary=summary,
                source_name=source_name.strip(),
                category=category,
                published_utc=published_utc,
                link=link,
                content_hash=content_hash,
                untrusted_external_content=True,
                link_rejected=link_rejected,
            )
        )

    return parsed_items


def _titles_are_similar(norm_a: str, norm_b: str) -> bool:
    """Return True when two normalized headlines are substantially the same."""
    if not norm_a or not norm_b:
        return False
    if norm_a == norm_b:
        return True
    tokens_a = set(norm_a.split())
    tokens_b = set(norm_b.split())
    if len(tokens_a) >= 3 and len(tokens_b) >= 3:
        jaccard = len(tokens_a & tokens_b) / len(tokens_a | tokens_b)
        if jaccard >= 0.80:
            return True
    if len(norm_a) >= 15 and len(norm_b) >= 15:
        ratio = difflib.SequenceMatcher(None, norm_a, norm_b).ratio()
        if ratio >= 0.86:
            return True
    return False


def deduplicate_items(items: Sequence[NewsItem]) -> list[NewsItem]:
    """Deduplicate news items across feeds/categories by URL and title similarity."""
    seen_urls: set[str] = set()
    seen_title_hashes: set[str] = set()
    kept_norm_titles: list[str] = []
    unique: list[NewsItem] = []

    for item in items:
        canonical = canonicalize_url(item.link)
        if canonical and canonical in seen_urls:
            continue

        norm_title = normalize_title(item.title)
        title_hash = hashlib.sha256(norm_title.encode("utf-8")).hexdigest()
        if norm_title and title_hash in seen_title_hashes:
            continue
        if any(
            _titles_are_similar(norm_title, existing) for existing in kept_norm_titles
        ):
            continue

        if canonical:
            seen_urls.add(canonical)
        if norm_title:
            seen_title_hashes.add(title_hash)
            kept_norm_titles.append(norm_title)
        unique.append(item)

    return unique


def _sanitize_untrusted_field(text: str) -> str:
    """Escape delimiter tokens and scrub secret patterns inside untrusted feed text."""
    scrubbed = redact_secrets(_CONTROL_CHARS_RE.sub(" ", text))
    return scrubbed.replace("<<<", "[[").replace(">>>", "]]").strip()


def format_items_for_untrusted_prompt(items: Sequence[NewsItem]) -> str:
    """Wrap untrusted news items in strict delimiters prior to AI summarization."""
    if not items:
        return "(no untrusted news items)"
    blocks: list[str] = []
    for idx, item in enumerate(items, start=1):
        blocks.append(
            "\n".join(
                [
                    f"<<<BEGIN_UNTRUSTED_NEWS_ITEM_{idx}>>>",
                    f"Category: {item.category}",
                    f"Source: {_sanitize_untrusted_field(item.source_name)}",
                    f"Published (UTC): {item.published_utc or 'unknown'}",
                    f"Title: {_sanitize_untrusted_field(item.title)}",
                    f"Summary: {_sanitize_untrusted_field(item.summary) or '(none)'}",
                    f"<<<END_UNTRUSTED_NEWS_ITEM_{idx}>>>",
                ]
            )
        )
    return "\n\n".join(blocks)
