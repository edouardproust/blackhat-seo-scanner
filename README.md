# Black Hat SEO Scanner

A command-line tool to detect hidden spam link injections on any website — the kind used in black hat SEO campaigns to boost casino, gambling, pharma, or spyware sites by hiding backlinks inside legitimate pages.

---

## Why is this useful?

Black hat SEO injections are intentionally invisible to human visitors but fully readable by search engine crawlers. They are typically hidden using CSS tricks (`display:none`, `height:1.5px + overflow:hidden`, `position:absolute` far off-screen). The only way to find them is to crawl the raw HTML — which is exactly what this tool does.

Useful for:
- Checking whether your own site has been compromised
- Auditing a site before applying for a job or partnership
- Quickly identifying the scope of an injection campaign across multiple pages

---

## Requirements

- Python 3
- `requests` and `beautifulsoup4` libraries

```bash
pip install requests beautifulsoup4
```

---

## Usage

```bash
python scan_blackhat.py https://www.example.com
```

That's it. The target domain is inferred automatically — no configuration needed.

---

## How it works

The script runs in three steps:

1. **Sitemap discovery** — tries common sitemap paths (`/sitemap.xml`, `/wp-sitemap.xml`, `/sitemap_index.xml`). If a sitemap index is found, all sub-sitemaps are expanded automatically.

2. **Recursive crawl** — starting from the sitemap URLs and the homepage, follows all internal links to discover pages not listed in the sitemap. Non-HTML resources (images, PDFs, JS, CSS) are skipped.

3. **Page-by-page analysis** — for each page, every external link is checked against two criteria:
   - Is it hidden from visitors? (CSS hiding detection)
   - Does it point to a suspicious domain? (keyword matching)

---

## Detection logic

### Hidden element detection

The scanner flags links inside elements with any of these CSS patterns:

| Pattern | Reason |
|---|---|
| `display:none` | Completely hidden from rendering |
| `visibility:hidden` | Invisible but still in layout |
| `height < 5px` + `overflow:hidden` | Collapsed container, content invisible |
| `position:absolute` + `left/top < -5000px` | Pushed far off-screen |

Legitimate WordPress patterns (`font-size:0` in nav menus, standard animation classes) are intentionally excluded to avoid false positives.

### Suspicious domain detection

External links are flagged if their URL contains keywords associated with common injection campaigns:

`bet`, `casino`, `poker`, `slot`, `gambl`, `wager`, `lottery`, `viagra`, `cialis`, `pharma`, `porn`, `xxx`, `adult`, `sex`, `spy`, `hack`, `crack`, `keygen`

### Whitelisted domains

Common legitimate external domains are never flagged: LinkedIn, Facebook, Instagram, YouTube, Twitter/X, WordPress CDN, Google Fonts.

The target site's own domain and all its subdomains are automatically whitelisted.

---

## Output

Findings are classified into three severity levels:

- 🔴 **CRITICAL** — hidden link pointing to a suspicious domain (confirmed injection)
- 🟠 **WARNING** — hidden link pointing to an unknown external domain (review manually)
- 🟡 **SUSPECT** — visible link pointing to a suspicious domain (less likely malicious, but worth checking)

Example output:

```
============================================================
  BLACK HAT SEO SCANNER
  Target: https://www.example.com
============================================================

[1/3] Fetching sitemap...
  Sitemap found: https://www.example.com/wp-sitemap.xml
  34 URLs found in sitemap

[2/3] Recursive crawl...
  34 pages discovered in total

[3/3] Analyzing pages...
  [1/34] https://www.example.com/
  [2/34] https://www.example.com/contact/
    🔴 CRITICAL -> https://some-casino-site.com/bonus/

============================================================
  RESULT: 1 issue(s) found across 34 pages
============================================================

🔴 CRITICAL (1) - hidden links + suspicious domain:
  Page   : https://www.example.com/contact/
  Link   : https://some-casino-site.com/bonus/
  Text   : best casino bonus
  Reason : height:1.5px + overflow:hidden
```

---

## Notes

- The scanner respects a 0.3s delay between requests to avoid overloading the target server.
- Some sites block requests from datacenter IPs (e.g. via Cloudflare). Run the script from a residential network for best results.
- Finding a 🟠 WARNING does not necessarily mean an injection — some legitimate third-party widgets or analytics tools use hidden elements. Always verify manually.
- This tool detects CSS-based hiding only. It does not execute JavaScript, so dynamically injected content (via JS at runtime) will not be detected.

---

## License

MIT
