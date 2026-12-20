#!/usr/bin/env python3
"""Regression checks for the academic site (not a penetration test)."""
from pathlib import Path
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit
root=Path(__file__).resolve().parents[1]
paths=["index.html","es.html","academic-cv.html","academic-preview/index.html","academic-preview/es.html","talks.html","publications.html","media.html","projects/catalogo-stic-inteco.html","publications/ciber-resiliencia-2014.html","publications/e-commerce-security.html","publications/edufinet-2026.html"]
errors=[]
IMAGE_HOSTS=["congresodehackers.es","i.ytimg.com","media.licdn.com","web.archive.org","www.cci-es.org","www.fundacionceoe.es","www.incibe.es","www.marcialpons.es","www.redseguridad.com","www.seguritecnia.es","ethic.es","www.opplus.es","www.tarlogic.com","www.conectaindustria.es","static.merca2.es","www.palenciaenlared.es","veridas.com","www.apiem.org","www.rtpa.es","ikn.es","fiscalizacion.es","www.izertis.com","c1b3rwall.policia.es","www.irisnavarra.com","noticias.ai","master.ismsforum.es","hacken.hacken.es","www.elbierzodigital.com","blogger.googleusercontent.com","www.icfs-uam.es","www.bierzotv.com","www.udl.cat","www.unileon.es","imagenes.diariodeleon.es","occ.ses.mir.es","imagenes.elpais.com","blog.segurostv.es","asociacioncontraelfraude.com","www.cen.es","www.colegioalborada.es","revistasic.es","future.inese.es","navarracapital.es","clustertic.net","cyberworking.es","aiiscyl.wordpress.com"]
def check(ok,p,message):
    if not ok: errors.append(f"{p}: {message}")
class Page(HTMLParser):
    def __init__(self,p):
        super().__init__(convert_charrefs=True)
        self.p=p
        self.csp=False
        self.referrer=False
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        check(not any(k.startswith("on") for k in a),self.p,"inline event handler")
        if tag=="meta":
            if a.get("http-equiv","").lower()=="content-security-policy":
                v=a.get("content","")
                self.csp=all(x in v for x in ("script-src 'self'","object-src 'none'","base-uri 'none'","form-action 'none'"))
            if a.get("name")=="referrer": self.referrer=a.get("content")=="no-referrer"
        if tag=="script":
            check(a.get("type")=="application/ld+json" or bool(a.get("src","").startswith("/assets/")),self.p,"unapproved script")
        if tag=="img":
            src=a.get("src","")
            if src.startswith(("http://","https://","//")):
                url=urlsplit(src)
                check(url.scheme=="https" and url.hostname in IMAGE_HOSTS and not url.username and not url.password,self.p,"unapproved external image host")
                check(a.get("referrerpolicy")=="no-referrer",self.p,"external image missing no-referrer")
                check(a.get("loading")=="lazy",self.p,"external image missing lazy loading")
            check("srcset" not in a,self.p,"review responsive image sources")
        if tag=="form":
            check(a.get("action")=="#",self.p,"unapproved form destination")
        if tag=="iframe":
            check(False,self.p,"unapproved embedded frame")
for p in paths:
    h=(root/p).read_text(encoding="utf-8")
    page=Page(p);page.feed(h)
    check(page.csp,p,"missing restrictive CSP")
    check(page.referrer,p,"missing no-referrer")
    check(not re.search(r"Certification No\.\s*\d+",h,re.I),p,"certification identifier")
    check(not re.search(r"\b(?:\d{8}[A-Z]|[XYZ]\d{7}[A-Z])\b",h),p,"potential identity number")
    check(not re.search(r"https?://(?:mail|drive|docs|meet|calendar)\.google\.com/",h,re.I),p,"private document or message link")
    for email in re.findall(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}",h,re.I):
        check(email.lower()=="juan.pelaez@unileon.es",p,"unapproved email")
    if p in ("index.html","es.html"):
        names=re.findall(r'<p class="sup-author">([^<]+)</p>',h)
        check(set(names)<=set(["Raúl González Martínez","María Rodríguez Rodríguez","Yosif Nikolaev Radoev","Pablo González González del Rey","Sergio del Ser Muñoz","Aitor González Fernández","Óscar Calvo Pintado","Diego Pastrana Crespo","Kevin Álvarez Gregores","César García Fernández","Saúl Corrales Fernández","Alberto Miguel Diez","Andrea Fernández González","Raúl Bayón Martínez","Roberto Viejo","Javier Martín Gallego"]),p,"review student publication source/permission")
contact=(root/"assets/academic-contact.js").read_text(encoding="utf-8")
check(not re.search(r"\b(?:fetch|XMLHttpRequest|localStorage|sessionStorage|sendBeacon|indexedDB)\b",contact),"contact","network/storage operation")
check("encodeURIComponent(subject)" in contact and "encodeURIComponent(body)" in contact,"contact","missing URL encoding")
if errors: raise SystemExit("\n".join(errors))
print("Academic pages: privacy and security regression checks passed.")
