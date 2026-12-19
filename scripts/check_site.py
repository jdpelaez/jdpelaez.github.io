#!/usr/bin/env python3
"""Offline consistency checks for the academic site and conference archive."""
import csv
import json
import re
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://jdpelaez.github.io"
ERRORS = []

def check(condition, message):
    if not condition:
        ERRORS.append(message)

def read(path):
    return (ROOT / path).read_text(encoding="utf-8")

def load(path):
    return json.loads(read(path))

class Page(HTMLParser):
    def __init__(self, path):
        super().__init__(convert_charrefs=True)
        self.path = path
        self.ids = []
        self.links = []
        self.canonicals = []
        self.description = False
        self.viewport = False
        self.title = False
        self.lang = ""
        self.images_without_alt = 0
        self.feed(read(path))
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.append(a["id"])
        if tag == "html":
            self.lang = a.get("lang", "")
        if tag == "title":
            self.title = True
        if tag == "meta":
            self.description |= a.get("name") == "description" and bool(a.get("content"))
            self.viewport |= a.get("name") == "viewport"
        if tag == "link" and a.get("rel") == "canonical":
            self.canonicals.append(a.get("href"))
        if tag == "img" and "alt" not in a:
            self.images_without_alt += 1
        for attribute in ("href", "src"):
            if a.get(attribute):
                self.links.append(a[attribute])

records = load("conference-archive.json")
stats = load("conference-statistics.json")
keys = [(r["date"], r["event"], r["session"]) for r in records]
check(len(keys) == len(set(keys)), "Duplicate exact conference key")
check(all(r.get("sources") and all(len(s) == 2 and urlsplit(s[1]).scheme in ("https", "http") for s in r["sources"]) for r in records), "Missing or malformed public source")
check(all(not re.search(r"erasmus|cyberops", r["event"], re.I) for r in records), "Excluded activity in archive")
check([r["date"].split("/")[0] for r in records] == sorted((r["date"].split("/")[0] for r in records), reverse=True), "Archive date order")
selected = [r for r in records if r["selected"]]
check(len(selected) == 10, "Expected exactly ten highlighted contributions")
check(any(r["date"] == "2007-11-23" and r["event"].startswith("I ENISE") and "Elisa Vivancos" in r["people"] for r in selected), "I ENISE missing from highlights")
event_count = len({r["event"] for r in records})
check(stats["contributions"] == len(records), "Statistics contribution count")
check(stats["distinct_event_series_and_editions"] == event_count, "Statistics event count")
check(stats["selected"] == len(selected), "Statistics selected count")
for name, field in (("by_year", "year"), ("by_type", "type"), ("by_topic", "topic"), ("by_evidence", "evidence"), ("by_country", "country")):
    check(stats[name] == dict(Counter(r[field] for r in records)), "Statistics mismatch: " + name)
with (ROOT / "conference-archive.csv").open(encoding="utf-8-sig", newline="") as stream:
    rows = list(csv.DictReader(stream))
check(len(rows) == len(records), "CSV row count")
for i, (row, record) in enumerate(zip(rows, records), 1):
    for field in ("date","year","event","session","city","country","organizer","type","role","topic","evidence","people","summary"):
        check(row.get(field) == str(record.get(field) or ""), f"CSV row {i}: {field}")
    check(row.get("selected") == str(record["selected"]), f"CSV row {i}: selected")
    check(row.get("sources") == " | ".join(" — ".join(s) for s in record["sources"]), f"CSV row {i}: sources")
headings = re.findall(r"^## (.+)$", read("conference-archive.md"), re.M)
check(headings == [r["date"] + " · " + r["event"] for r in records], "Markdown order or headings")
talks = read("talks.html")
check(len(re.findall(r"<details\b", talks)) == len(records), "HTML archive count")
check(f"{len(records)} contributions across {event_count} events or editions" in talks, "HTML archive summary")
highlight = talks.split('id="selected"', 1)[1].split('id="archive"', 1)[0]
check(len(re.findall(r'<article class="talk\b', highlight)) == 10, "HTML highlights count")
check("Catálogo de Soluciones de seguridad: hacia una taxonomía del mercado" in highlight, "I ENISE HTML highlight")
for p, suffix in (("index.html", "events and editions"), ("es.html", "eventos y ediciones")):
    page = read(p)
    check(f"data-contribution-count>{len(records)}<" in page, f"{p} fallback contributions")
    check(f"data-event-count>{event_count} {suffix}<" in page or f"data-event-count>{event_count}<" in page, f"{p} fallback events")

ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
urls = [e.text for e in ET.parse(ROOT / "sitemap.xml").findall("s:url/s:loc", ns)]
check(len(urls) == len(set(urls)), "Duplicate sitemap URL")
check(ORIGIN + "/projects/catalogo-stic-inteco.html" in urls, "Missing historical project in sitemap")
pages = {}
def local_path(url):
    path = unquote(urlsplit(url).path).lstrip("/")
    if not path or path.endswith("/"):
        path += "index.html"
    return path

for url in urls:
    check(urlsplit(url).netloc == urlsplit(ORIGIN).netloc, "Nonlocal sitemap URL " + url)
    path = local_path(url)
    if not (ROOT / path).is_file():
        ERRORS.append("Missing sitemap file: " + path)
        continue
    page = pages.setdefault(path, Page(path))
    check(page.canonicals == [url], "Canonical mismatch: " + path)
    check(page.title and page.lang and page.description and page.viewport, "Missing basic metadata: " + path)
    check(len(page.ids) == len(set(page.ids)), "Duplicate HTML IDs: " + path)
    check(page.images_without_alt == 0, "Missing image alt attribute: " + path)
    for link in page.links:
        dest = urlsplit(urljoin(url, link))
        if dest.scheme not in ("http", "https") or dest.netloc != urlsplit(ORIGIN).netloc:
            continue
        target = local_path(dest.geturl())
        check((ROOT / target).is_file(), f"Missing internal target: {path} -> {link}")
        if dest.fragment and target.endswith(".html") and (ROOT / target).is_file():
            other = pages.setdefault(target, Page(target))
            check(unquote(dest.fragment) in other.ids, f"Missing fragment: {path} -> {link}")
        if target.endswith(".html") and target not in pages and (ROOT / target).is_file():
            pages[target] = Page(target)

app = ROOT / "malware2cti"
catalog = json.dumps(load("malware2cti/v2/kb/catalog.json"), ensure_ascii=False, separators=(",", ":"))
catalog_js = "const KB=" + catalog.replace("<", r"\u003c") + ";\n"
bundle = "'use strict';\n" + catalog_js + "\n".join((app / "v2/src" / file).read_text(encoding="utf-8") for file in ("catalog.js","model.js","adapters.js","engine.js","view.js","app.js"))
generated = (app / "v2/src/template.html").read_text(encoding="utf-8").replace("/* BUNDLE */", bundle, 1)
check(generated == (app / "v2/index.html").read_text(encoding="utf-8"), "Generated v2 frontend out of date")
check((app / "index.html").read_bytes() == (app / "v2/index.html").read_bytes(), "Public frontend differs from v2")
version = load("malware2cti/codemeta.json")["version"]
check(f"version: \"{version}\"" in read("malware2cti/CITATION.cff"), "CFF version mismatch")
check(f"version {version}" in read("malware2cti/CITATION.bib"), "BibTeX version mismatch")
check(f"const VERSION='{version}'" in read("malware2cti/v2/src/model.js"), "Model version mismatch")

# Each portfolio entry must include an image; remote images have a local fallback.
for label, blocks in (("conference", re.findall(r"<details\b[^>]*>[\s\S]*?</details>", talks)), ("highlight", re.findall(r'<article class="talk\b[^>]*>[\s\S]*?</article>', highlight)), ("publication", re.findall(r"<article\b[^>]*>[\s\S]*?</article>", read("publications.html")))):
    for number, block in enumerate(blocks, 1):
        images = re.findall(r"<img\b[^>]*>", block)
        check(bool(images), f"{label} {number}: missing image")
        for image in images:
            if re.search(r'\ssrc="https://', image):
                fallback = re.search(r'\sdata-fallback-src="([^"]+)"', image)
                check(bool(fallback) and (ROOT / fallback.group(1).lstrip("/")).is_file(), f"{label} {number}: missing local image fallback")
print("Visual coverage:", len(records), "conference records,", len(selected), "highlights,", len(re.findall(r"<article\b", read("publications.html"))), "publication/project cards.")

if ERRORS:
    raise SystemExit("\n".join(ERRORS))
print(f"Verified {len(records)} contributions, {event_count} events, {len(selected)} highlights, {len(urls)} sitemap pages and frontend parity.")
