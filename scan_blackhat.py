#!/usr/bin/env python3
"""
Black hat SEO scanner - generic
Usage: python scan_blackhat.py https://www.example.com
Dependencies: pip install requests beautifulsoup4
"""

import sys
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
import time
import re
import xml.etree.ElementTree as ET

# ─────────────────────────────────────────────
# Config
# ─────────────────────────────────────────────

if len(sys.argv) < 2:
    print("Usage: python scan_blackhat.py https://www.example.com")
    sys.exit(1)

BASE_URL = sys.argv[1].rstrip("/")
parsed_base = urlparse(BASE_URL)
BASE_DOMAIN = parsed_base.netloc  # e.g. www.example.com

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8",
}

# Always-legitimate domains (social networks, common services)
GLOBAL_WHITELIST = {
    "www.linkedin.com", "linkedin.com",
    "www.facebook.com", "facebook.com",
    "www.instagram.com", "instagram.com",
    "www.youtube.com", "youtube.com",
    "www.twitter.com", "twitter.com", "x.com",
    "s.w.org",  # WordPress emoji CDN
    "fonts.googleapis.com",
    "fonts.gstatic.com",
}

# Suspicious keywords in external domains
SUSPICIOUS_KEYWORDS = [
    "bet", "casino", "poker", "slot", "gambl", "wager",
    "lottery", "viagra", "cialis", "pharma",
    "porn", "xxx", "adult", "sex",
    "spy", "hack", "crack", "keygen",
]

findings = []
visited = set()
seen_findings = set()


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def is_internal(url):
    netloc = urlparse(url).netloc
    # Accept exact domain and all subdomains
    return netloc == BASE_DOMAIN or netloc.endswith("." + BASE_DOMAIN) or netloc == ""


def is_whitelisted(href):
    domain = urlparse(href).netloc
    # Site's own domain
    if is_internal(href):
        return True
    # Global whitelist
    if domain in GLOBAL_WHITELIST:
        return True
    return False


def is_suspicious_domain(href):
    href_lower = href.lower()
    return any(kw in href_lower for kw in SUSPICIOUS_KEYWORDS)


def is_truly_hidden(style):
    """
    Returns (True, reason) only for techniques genuinely used
    to hide content from visitors.
    """
    s = style.lower()

    if re.search(r"display\s*:\s*none", s):
        return True, "display:none"

    if re.search(r"visibility\s*:\s*hidden", s):
        return True, "visibility:hidden"

    # height < 5px AND overflow:hidden
    m_h = re.search(r"height\s*:\s*([0-9]*\.?[0-9]+)\s*px", s)
    has_overflow_hidden = bool(re.search(r"overflow\s*:\s*hidden", s))
    if m_h and float(m_h.group(1)) < 5 and has_overflow_hidden:
        return True, f"height:{m_h.group(1)}px + overflow:hidden"

    # Position absolute far off-screen (> 5000px)
    m_left = re.search(r"left\s*:\s*-([0-9]+)", s)
    if m_left and int(m_left.group(1)) > 5000 and "absolute" in s:
        return True, f"position:absolute + left:-{m_left.group(1)}px"

    m_top = re.search(r"top\s*:\s*-([0-9]+)", s)
    if m_top and int(m_top.group(1)) > 5000 and "absolute" in s:
        return True, f"position:absolute + top:-{m_top.group(1)}px"

    return False, None


def get_ancestor_styles(tag, depth=5):
    styles = []
    current = tag
    for _ in range(depth):
        if not hasattr(current, "get"):
            break
        s = current.get("style", "")
        if s:
            styles.append(s)
        current = current.parent
    return " ; ".join(styles)


# ─────────────────────────────────────────────
# Sitemap
# ─────────────────────────────────────────────

def get_urls_from_sitemap():
    urls = []
    candidates = [
        f"{BASE_URL}/sitemap.xml",
        f"{BASE_URL}/sitemap_index.xml",
        f"{BASE_URL}/wp-sitemap.xml",
        f"{BASE_URL}/sitemap-index.xml",
    ]
    for sitemap_url in candidates:
        try:
            r = requests.get(sitemap_url, headers=HEADERS, timeout=10)
            if r.status_code != 200:
                continue
            print(f"  Sitemap found: {sitemap_url}")
            root = ET.fromstring(r.content)
            ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
            # Sitemap index
            for sitemap in root.findall("sm:sitemap", ns):
                loc = sitemap.find("sm:loc", ns)
                if loc is not None:
                    urls.extend(get_single_sitemap(loc.text))
            # Direct sitemap
            for url_el in root.findall("sm:url", ns):
                loc = url_el.find("sm:loc", ns)
                if loc is not None:
                    urls.append(loc.text)
        except Exception as e:
            print(f"  Sitemap unreachable ({sitemap_url}): {e}")
    return list(set(urls))


def get_single_sitemap(sitemap_url):
    urls = []
    try:
        r = requests.get(sitemap_url, headers=HEADERS, timeout=10)
        if r.status_code != 200:
            return urls
        root = ET.fromstring(r.content)
        ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        for url_el in root.findall("sm:url", ns):
            loc = url_el.find("sm:loc", ns)
            if loc is not None:
                urls.append(loc.text)
    except Exception:
        pass
    return urls


# ─────────────────────────────────────────────
# Recursive crawl
# ─────────────────────────────────────────────

SKIP_EXTENSIONS = {".jpg", ".jpeg", ".png", ".gif", ".pdf", ".zip",
                   ".css", ".js", ".xml", ".svg", ".webp", ".ico", ".mp4"}

def crawl(seed_urls):
    to_visit = list(seed_urls)
    found = set(seed_urls)
    while to_visit:
        url = to_visit.pop(0)
        if url in visited:
            continue
        try:
            r = requests.get(url, headers=HEADERS, timeout=10, allow_redirects=True)
            if r.status_code != 200 or "text/html" not in r.headers.get("Content-Type", ""):
                visited.add(url)
                continue
            soup = BeautifulSoup(r.text, "html.parser")
            visited.add(url)
            for a in soup.find_all("a", href=True):
                full = urljoin(url, a["href"])
                if not is_internal(full):
                    continue
                parsed = urlparse(full)
                if any(parsed.path.endswith(ext) for ext in SKIP_EXTENSIONS):
                    continue
                clean = parsed._replace(fragment="").geturl()
                if clean not in found:
                    found.add(clean)
                    to_visit.append(clean)
            time.sleep(0.3)
        except Exception:
            visited.add(url)
    return found


# ─────────────────────────────────────────────
# Page analysis
# ─────────────────────────────────────────────

def analyze_page(url):
    page_findings = []
    try:
        r = requests.get(url, headers=HEADERS, timeout=10, allow_redirects=True)
        if r.status_code != 200:
            return page_findings
        if "text/html" not in r.headers.get("Content-Type", ""):
            return page_findings

        soup = BeautifulSoup(r.text, "html.parser")

        for a in soup.find_all("a", href=True):
            href = a.get("href", "")
            if not href.startswith("http"):
                continue

            key = (url, href)
            if key in seen_findings:
                continue

            if is_whitelisted(href):
                continue

            text = a.get_text(strip=True)
            combined_style = get_ancestor_styles(a)
            is_hidden, hide_reason = is_truly_hidden(combined_style)
            is_suspicious = is_suspicious_domain(href)

            if is_hidden and is_suspicious:
                seen_findings.add(key)
                page_findings.append({
                    "severity": "🔴 CRITICAL",
                    "type": "Hidden link + suspicious domain",
                    "page": url,
                    "href": href,
                    "text": text,
                    "reason": hide_reason,
                })
            elif is_hidden:
                seen_findings.add(key)
                page_findings.append({
                    "severity": "🟠 WARNING",
                    "type": "Hidden link (unknown domain)",
                    "page": url,
                    "href": href,
                    "text": text,
                    "reason": hide_reason,
                })
            elif is_suspicious:
                seen_findings.add(key)
                page_findings.append({
                    "severity": "🟡 SUSPECT",
                    "type": "Visible link + suspicious domain",
                    "page": url,
                    "href": href,
                    "text": text,
                    "reason": "suspicious domain (visible)",
                })

    except Exception as e:
        print(f"  Error on {url}: {e}")

    return page_findings


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

print("=" * 60)
print(f"  BLACK HAT SEO SCANNER")
print(f"  Target: {BASE_URL}")
print("=" * 60)

print("\n[1/3] Fetching sitemap...")
sitemap_urls = get_urls_from_sitemap()
print(f"  {len(sitemap_urls)} URLs found in sitemap")

print("\n[2/3] Recursive crawl...")
seed = set(sitemap_urls) | {BASE_URL + "/"}
all_urls = crawl(seed)
print(f"  {len(all_urls)} pages discovered in total")

print("\n[3/3] Analyzing pages...")
all_urls_sorted = sorted(all_urls)
for i, url in enumerate(all_urls_sorted, 1):
    print(f"  [{i}/{len(all_urls_sorted)}] {url}")
    page_findings = analyze_page(url)
    if page_findings:
        for f in page_findings:
            print(f"    {f['severity']} -> {f['href'][:70]}")
    findings.extend(page_findings)
    time.sleep(0.3)

# ─── Final report ───
print("\n" + "=" * 60)
print(f"  RESULT: {len(findings)} issue(s) found across {len(all_urls_sorted)} pages")
print("=" * 60)

critiques  = [f for f in findings if "CRITICAL" in f["severity"]]
attentions = [f for f in findings if "WARNING"  in f["severity"]]
suspects   = [f for f in findings if "SUSPECT"  in f["severity"]]

if critiques:
    print(f"\n🔴 CRITICAL ({len(critiques)}) - hidden links + suspicious domain:")
    for f in critiques:
        print(f"  Page   : {f['page']}")
        print(f"  Link   : {f['href']}")
        print(f"  Text   : {f['text']}")
        print(f"  Reason : {f['reason']}")
        print()

if attentions:
    print(f"\n🟠 WARNING ({len(attentions)}) - hidden links (unknown domain):")
    for f in attentions:
        print(f"  Page   : {f['page']}")
        print(f"  Link   : {f['href']}")
        print(f"  Text   : {f['text']}")
        print(f"  Reason : {f['reason']}")
        print()

if suspects:
    print(f"\n🟡 SUSPECT ({len(suspects)}) - visible links to suspicious domain:")
    for f in suspects:
        print(f"  Page   : {f['page']}")
        print(f"  Link   : {f['href']}")
        print()

if not findings:
    print("\n✅ No issues detected.")
