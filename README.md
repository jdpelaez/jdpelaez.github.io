# Juan Delfín Peláez Álvarez — academic website and research software

[Academic profile](https://jdpelaez.github.io/) · [Academic CV](https://jdpelaez.github.io/academic-cv.html) · [Conference archive](https://jdpelaez.github.io/talks.html) · [ORCID](https://orcid.org/0000-0002-6372-4159)

[Perfil académico en español](https://jdpelaez.github.io/es.html) · [Malware2CTI en español](https://malware2cti.com/es.html)

## Malware2CTI

[Launch Malware2CTI](https://malware2cti.com/) · [Documentation and citation](https://malware2cti.com/about.html) · [Research guide](https://malware2cti.com/research-guide.html)

Software developed within my doctoral research at the University of León for multi-source malware intelligence discovery by family or exact file hash, supporting cybersecurity research, digital forensics and evidence review.

- [Project README](https://github.com/jdpelaez/malware2cti/blob/main/README.md)
- [Canonical frontend source](https://github.com/jdpelaez/malware2cti/tree/main/v2/src)
- [Citation file](https://github.com/jdpelaez/malware2cti/blob/main/CITATION.cff)
- [CodeMeta metadata](https://github.com/jdpelaez/malware2cti/blob/main/codemeta.json)
- [Version history](https://github.com/jdpelaez/malware2cti/blob/main/CHANGELOG.md)
- [Software license](https://github.com/jdpelaez/malware2cti/blob/main/LICENSE)

The software license is scoped to the Malware2CTI project. This repository also hosts personal academic web content.

## Citation and updates

[Selected publications (BibTeX)](publications.bib) · [Research updates (Atom)](https://jdpelaez.github.io/research.atom)

## Repository structure

| Area | Canonical location |
| --- | --- |
| Academic profile | `index.html`, `es.html` |
| Curriculum, publications and transfer | `academic-cv.html`, `publications.html`, `publications/`, `media.html` |
| Conferences | `conference-archive.json` (source of truth), `talks.html`, CSV/Markdown exports and statistics |
| Historical professional projects | `projects/` |
| Research software | [Dedicated Malware2CTI repository](https://github.com/jdpelaez/malware2cti); local copy retained for historical compatibility |
| Historical software versions | `malware2cti/v1/`, `preview/`, `legacy/`, and earlier `src/`; retained for continuity, not current development |
| Backend source | [Current backend source](https://github.com/jdpelaez/malware2cti/tree/main/backend); local backend copy is historical |

Conference records require a public source naming the individual or otherwise establishing the scheduled or documented contribution. Distinct sessions, not multiple reports of a single session, are counted separately. Keep the four archive formats and home-page fallback counts consistent; the highlighted section contains ten entries, including the first ENISE in 2007.

Run `python3 scripts/check_site.py` from the repository root to verify local links, archive consistency, metadata and generated frontend parity. This check is offline and does not validate external websites or live provider responses.

## Site

Public GitHub Pages site. [Sitemap](https://jdpelaez.github.io/sitemap.xml).
