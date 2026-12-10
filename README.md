# Malware2CTI — Malware Analysis & Cyber Threat Intelligence Search

[Launch the application](https://jdpelaez.github.io/malware2cti/) · [Documentation and citation](https://jdpelaez.github.io/malware2cti/about.html) · [Source code](v2/src/) · [ORCID](https://orcid.org/0000-0002-6372-4159)

Malware2CTI is personal research software by Juan Delfín Peláez Álvarez, supporting cybersecurity research, digital forensics and evidence review in a browser.

**Current public version:** 2.0.4 (2026-12-10).

## Features

- Search by malware family or exact file hash.
- Compare available source coverage and reported metadata.
- Explore documented family-level MITRE ATT&CK techniques, bibliographic candidates and defensive reference records.
- Import authorized evidence locally and export structured JSON or section-level CSV.
- Distinguish provider status, documented context and user-imported evidence; preserve provenance.

## Sources and interpretation

The current frontend registers ten source adapters: MalwareBazaar, VirusTotal, ThreatFox, Malpedia, Ransomware.live, ThreatMiner, MITRE ATT&CK, Crossref, DBLP and CIRCL Hashlookup. Modes, availability, access conditions and response limits differ. The app is an evidence discovery and review interface, not a malware execution or acquisition service. Family-level documentation is not proof of behavior in an individual file; provider counts are not a validated dataset. Validate references and findings before research or incident response use. Use non-confidential queries because enabled external services receive the search term. The public interface uses an existing backend for certain providers; external service credentials are not distributed.

## Citation

[Public documentation](https://jdpelaez.github.io/malware2cti/about.html) · [CITATION.cff](CITATION.cff) · [BibTeX](CITATION.bib). Cite the exact version, retrieval date and underlying sources. No DOI has been assigned.

> Peláez Álvarez, J. D. (2026). Malware2CTI: Malware Analysis and Cyber Threat Intelligence Search (Version 2.0.4) [Computer software]. https://jdpelaez.github.io/malware2cti/

## Development

Canonical frontend source: [v2/src/](v2/src/). From the malware2cti directory, run `node build.mjs` to generate public HTML and `node v2/test.mjs` for model tests. No keys required for these tests.

## Releases and feedback

[Changelog](CHANGELOG.md) · [v2.0.0 release](v2/RELEASE-2.0.0.md) · [Earlier documentation](https://github.com/jdpelaez/jdpelaez.github.io/blob/b264f18a041d861f46576b43c920aa9d305e3671/malware2cti/README.md) · [Validation audit](v2/AUDIT-2026-12-10.md) · [Contributing](CONTRIBUTING.md).

Existing [MIT license](LICENSE); external service data, logos and terms are not relicensed here. [Issue tracker](https://github.com/jdpelaez/jdpelaez.github.io/issues): do not post secrets or confidential evidence.
