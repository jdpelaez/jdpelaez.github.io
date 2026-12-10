# Malware2CTI 1.0.0-beta.1 — redesign candidate

This branch is a staged redesign. Main / v0.4.2 remains the production baseline. Do not merge until browser and protected API smoke tests succeed.

## Architecture
- src/catalog.js: inherited documentary index, aliases, three additional official ATT&CK software references (Conti S0575, Ryuk S0446, WannaCry S0366). Inherited references are not freshly verified.
- src/model.js: exact digest validation, typed local evidence, provenance, conservative correlation, metrics and CSV escaping.
- src/adapters.js: fixed public ATT&CK STIX, Crossref and CIRCL metadata adapters; same-origin protected VirusTotal report adapter.
- src/ui.js: quick/advanced search, family sections, provider cards, automatic metadata lookups, session cache, exports.
- src/template.html: responsive shell. Build with node build.mjs; index.html is the checked-in dependency-free bundle served by Pages/Worker.
- Existing workspace.html and local connector remain intact.
- Backend retains existing authentication, encrypted secrets, one exact digest, request limiter, same-origin check. No anonymous academic access.

## Use
Quick Search is default. Family: automatically retrieves public software–technique relationships and Crossref bibliographic candidates; imported evidence is grouped by sample, IOC, IOB and TTP. No automatic sample collection, no binary downloads, no automatic operational IOC harvesting. Hash: automatically calls permitted metadata sources, displays exact matches by provider, and consolidates explicit identities. Public mode does not call VirusTotal with the owner's key. Search sends non-confidential terms/digests to enabled services; Advanced mode allows disabling each.

Advanced mode adds date filters (imported records and papers only), local multi-file import, source catalogue, JSON/CSV export and manual M1–M5 precision/recall/F1 calculator. No persistent evidence storage.

### Import schemas
Native VirusTotal v3 file reports or normalized JSON objects with digests, optional family, classification, analysis_date, stats and reference. Other providers: normalized JSON only, declared origin unverified.
Typed evidence: kind (sample, ioc, iob, ttp), family, source, evidence; optional date, confidence, reference, category. Sample requires explicit digests; other kinds require value; TTP requires ATT&CK technique ID syntax. Imported links are inert text, not download links. Review before sharing export files.

## Validation
Run node test.mjs. 242 assertions passed in isolated JavaScript execution, including 20 family/variant labels and 100 synthetic MD5 metadata records. These are not 100 malware samples or live API queries. Official sources for additional reference records:
https://attack.mitre.org/software/S0575/
https://attack.mitre.org/software/S0446/
https://attack.mitre.org/software/S0366/
ATT&CK STIX relationship reference: https://mitre-attack.github.io/attack-data-model/schemas/relationship-types/
Crossref API: https://www.crossref.org/documentation/retrieve-metadata/rest-api/

## UI validation
31 simulated DOM interaction assertions passed across public and protected editions (17 protected, 14 public), covering automatic lookups, alias, no academic calls for family/public, exact digest, cache, error states, import deduplication, navigation and clear. The final refinements make empty evidence sections compact, include declared-family file-report metadata, snapshot corpus evidence for export and reset hidden advanced filters on entering Quick Search. Browser layout and live provider availability still need production validation.

## Release gates
Real browser desktop/mobile and authenticated VirusTotal regression; real ATT&CK/Crossref/CIRCL availability; validation against authorized corpus; audit source links and family associations; complete provider permissions; more extensive end-to-end tests, strict global quota and deployment check. No credentials in Git. Future STIX/MISP export requires schema validation; M1–M5 experiment management, timing, coverage and quality evaluation are not yet implemented. OpenAlex, Semantic Scholar, arXiv and specialized provider APIs are not connected in this candidate.

## Side-by-side preview
Public beta: https://jdpelaez.github.io/malware2cti/preview/
Protected beta: https://malware2cti-research.jpela.workers.dev/malware2cti/preview/
The main stable index and its protected route are unchanged. The Worker preview route is behind the same authentication and quota controls and pinned to 7bcd93c19d666afb0ad6a062fc133823decef8e4. Preview deployments and actual requests must be verified; do not merge the redesign branch until release gates pass.
