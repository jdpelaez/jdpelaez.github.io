# Juan Delfín Peláez Álvarez — academic website and research software

[Academic profile](https://jdpelaez.github.io/) · [Academic CV](https://jdpelaez.github.io/academic-cv.html) · [Conference archive](https://jdpelaez.github.io/talks.html) · [ORCID](https://orcid.org/0000-0002-6372-4159)

[Perfil académico en español](https://jdpelaez.github.io/es.html) · [Malware2CTI en español](https://jdpelaez.github.io/malware2cti/es.html)

## Malware2CTI

[Launch Malware2CTI](https://jdpelaez.github.io/malware2cti/) · [Documentation and citation](https://jdpelaez.github.io/malware2cti/about.html) · [Research guide](https://jdpelaez.github.io/malware2cti/research-guide.html)

Personal research software for multi-source malware intelligence discovery by family or exact file hash, supporting cybersecurity research, digital forensics and evidence review.

- [Project README](malware2cti/README.md)
- [Canonical frontend source](malware2cti/v2/src/)
- [Citation file](malware2cti/CITATION.cff)
- [CodeMeta metadata](malware2cti/codemeta.json)
- [Version history](malware2cti/CHANGELOG.md)
- [Software license](malware2cti/LICENSE)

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
| Research software | `malware2cti/v2/src/` (canonical source); generated HTML at `malware2cti/index.html` and `malware2cti/v2/index.html` |
| Historical software versions | `malware2cti/v1/`, `preview/`, `legacy/`, and earlier `src/`; retained for continuity, not current development |
| Backend source | `malware2cti/backend/`; deployment and credentials managed separately |

Conference records require a public source naming the individual or otherwise establishing the scheduled or documented contribution. Distinct sessions, not multiple reports of a single session, are counted separately. Keep the four archive formats and home-page fallback counts consistent; the highlighted section contains ten entries, including the first ENISE in 2007.

Run `python3 scripts/check_site.py` from the repository root to verify local links, archive consistency, metadata and generated frontend parity. This check is offline and does not validate external websites or live provider responses.

## Site

Public GitHub Pages site. [Sitemap](https://jdpelaez.github.io/sitemap.xml).
