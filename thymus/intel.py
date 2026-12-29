# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Bounded public advisory metadata intake. Never interprets articles as instructions."""
import json
import re
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET
from .model import Control, digest

SOURCES = {
    "cisa-kev": ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "kev"),
    "microsoft-security": ("https://www.microsoft.com/en-us/security/blog/feed/", "rss"),
    "google-threat-intel": ("https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v", "rss"),
    "cisco-talos": ("https://blog.talosintelligence.com/rss/", "rss"),
    "unit42": ("https://unit42.paloaltonetworks.com/feed/", "rss"),
}
MAX_BYTES = 8_000_000
MAX_ITEMS = 5000
KEYWORDS = {
    Control.AUTH: ("authentication", "unauthenticated", "identity verification"),
    Control.TENANT: ("tenant isolation", "cross-tenant", "cross tenant"),
    Control.RELEASE: ("authorization", "access control", "privilege escalation"),
    Control.AUDIT: ("audit log", "audit trail", "logging bypass"),
}

def candidates(title):
    title = title.casefold()
    return sorted(c.value for c, words in KEYWORDS.items() if any(w in title for w in words))

def record(source, identifier, title, published, link):
    title = str(title)[:500]
    parsed = urllib.parse.urlsplit(str(link))
    link = str(link)[:1000] if parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password else ""
    data = {"source": source, "id": str(identifier)[:250], "title": title,
            "published": str(published)[:100], "link": link, "candidate_controls": candidates(title)}
    data["fingerprint"] = digest(data)
    return data

def parse(source, kind, raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("source size limit exceeded")
    rows = []
    if kind == "kev":
        data = json.loads(raw)
        entries = data["vulnerabilities"]
        if not isinstance(entries, list) or len(entries) > MAX_ITEMS:
            raise ValueError("invalid KEV collection")
        for e in entries:
            cve = e["cveID"]
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                raise ValueError("invalid CVE ID")
            rows.append(record(source, cve, e["vulnerabilityName"], e["dateAdded"],
                               "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"))
    elif kind == "rss":
        # Reject DTD/entity declarations before parsing, and bound the response.
        if b"\x00" in raw or re.search(br"<!\s*(?:DOCTYPE|ENTITY)", raw, re.I):
            raise ValueError("unsupported XML encoding or declaration")
        root = ET.fromstring(raw)
        if root.tag.split("}")[-1] not in ("rss", "feed", "RDF"):
            raise ValueError("not a recognized feed")
        entries = [e for e in root.iter() if e.tag.split("}")[-1] in ("item", "entry")]
        if len(entries) > MAX_ITEMS:
            raise ValueError("feed item limit exceeded")
        for e in entries:
            fields = {child.tag.split("}")[-1]: child for child in e}
            def value(*keys):
                for key in keys:
                    if key in fields:
                        node = fields[key]
                        return node.attrib.get("href", "") or "".join(node.itertext())
                return ""
            title, link = value("title"), value("link")
            identifier = value("guid", "id") or link or digest(title)
            if title:
                rows.append(record(source, identifier, title, value("pubDate", "updated", "published"), link))
    else:
        raise ValueError("unknown source format")
    return rows

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("redirect rejected; update reviewed source URL instead")

def fetch(source):
    url, kind = SOURCES[source]
    opener = urllib.request.build_opener(NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "OPEN-THYMUS/0.2 defensive advisory metadata"})
    with opener.open(request, timeout=15) as response:
        raw = response.read(MAX_BYTES + 1)
    return parse(source, kind, raw)

def poll(fixtures=None, fetcher=fetch):
    """Return independent source status; failed sources are never interpreted as clean."""
    rows, status = [], {}
    names = sorted(fixtures) if fixtures is not None else sorted(SOURCES)
    for name in names:
        try:
            if name not in SOURCES:
                raise ValueError("unapproved source")
            items = parse(name, SOURCES[name][1], fixtures[name]) if fixtures is not None else fetcher(name)
            rows.extend(items)
            status[name] = {"status": "OK", "items": len(items), "mode": "fixture" if fixtures is not None else "live"}
        except Exception as exc:
            status[name] = {"status": "UNAVAILABLE", "error_type": type(exc).__name__, "mode": "fixture" if fixtures is not None else "live"}
    return rows, status
