#!/usr/bin/env python3
"""Read-only public link audit. A blocked request does not prove a broken reference."""
from pathlib import Path
from html.parser import HTMLParser
from urllib.parse import urlsplit, urldefrag
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
import json,re,html,ssl
ROOT=Path(__file__).resolve().parents[1]
PAGES=["index.html","es.html","academic-cv.html","talks.html","publications.html","media.html","projects/catalogo-stic-inteco.html","publications/ciber-resiliencia-2014.html","publications/e-commerce-security.html","publications/edufinet-2026.html"]
refs={}
def add(url,source):
    url=urldefrag(html.unescape(url.strip()))[0]
    p=urlsplit(url)
    if p.scheme not in ("http","https") or not p.hostname or p.hostname=="jdpelaez.github.io": return
    if p.username or p.password or p.hostname in ("localhost","127.0.0.1"): return
    refs.setdefault(url,set()).add(source)
class Links(HTMLParser):
    def __init__(self,source):
        super().__init__(convert_charrefs=True);self.source=source
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        for k in ("href","src","data-external-src"):
            if k in a:add(a[k],self.source)
for p in PAGES: Links(p).feed((ROOT/p).read_text(encoding="utf-8"))
for r in json.loads((ROOT/"conference-archive.json").read_text(encoding="utf-8")):
    for label,url in r["sources"]:add(url,"conference archive")
for url in re.findall(r"https?://[^\s{}]+",(ROOT/"publications.bib").read_text(encoding="utf-8")):add(url.rstrip(",;"),"BibTeX")
def probe(url):
    for method in ("HEAD","GET"):
        try:
            headers={"User-Agent":"AcademicPortfolioLinkCheck/1.0","Accept":"*/*"}
            if method=="GET":headers["Range"]="bytes=0-2047"
            with urlopen(Request(url,headers=headers,method=method),timeout=7) as res:
                if method=="GET":res.read(2048)
                return ("OK" if res.geturl()==url else "REDIRECT",res.status,res.geturl())
        except HTTPError as e:
            if method=="HEAD":continue
            if e.code in (404,410):return ("NOT_FOUND",e.code,"")
            if e.code in (401,403,429,451,999):return ("RESTRICTED",e.code,"")
            return ("HTTP_ERROR",e.code,"")
        except (URLError,TimeoutError,OSError,ValueError) as e:
            if method=="HEAD":continue
            return ("UNVERIFIED",type(e).__name__,"")
    return ("UNVERIFIED","","")
print("Public external URLs:",len(refs),flush=True)
with ThreadPoolExecutor(max_workers=10) as pool:
    results=list(pool.map(probe,sorted(refs)))
counts=Counter(r[0] for r in results)
print("LINK_AUDIT_RESULT "+json.dumps(dict(counts),sort_keys=True),flush=True)
for url,(state,code,dest) in zip(sorted(refs),results):
    if state not in ("OK","REDIRECT"):
        # Never print signed image query parameters in logs.
        safe=url.split("?")[0] if urlsplit(url).hostname=="media.licdn.com" else url
        print(f"{state} {code} {safe} [{', '.join(sorted(refs[url]))}]")
print("HTTP status does not establish accuracy of names, titles, or attribution.")
