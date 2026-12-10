# Malware2CTI — protected research edition

## v1.0.9 additional API context (2026-12-10)

The Worker source now includes a bounded public Ransomware.live group catalogue lookup (cached for ten minutes per isolate) and an opt-in protected AlienVault OTX report-title search (at most 25 candidates). These are context adapters, not file identity or malware sample discovery services. The public route rejects OTX requests before upstream access; the private route requires the existing research authentication and an authorized `OTX_API_KEY` Worker secret. No credentials are committed or sent to GitHub Pages. Configure the key obtained from the [OTX DirectConnect API](https://otx.alienvault.com/api) with `npx wrangler secret put OTX_API_KEY`, then deploy from this folder with `npx wrangler deploy`. Review the provider terms before using shared quotas. Ransomware.live v2 may respond with rate-limit or availability errors; no live response/schema was verified. OTX uses the official SDK's search route and excludes raw indicators from the response. Local authorized OTX pulse JSON import is supported by the UI and retains each hash as a separate, unverified researcher-labelled file indicator. The existing MalwareBazaar and ThreatFox aggregate limits are unchanged.

Five synthetic backend normalizer/missing-key tests and five native OTX import tests passed. Frontend and Worker JavaScript syntax checked. Production deployment, authenticated live requests, public route behavior, and real provider schemas are not verified. ANY.RUN, Triage, VirusTotal Intelligence, Hybrid Analysis, Joe Sandbox and FileScan.IO still need authorized access/entitlements and dedicated verified adapters; existing normalized report imports remain available.


This Cloudflare Worker serves a pinned copy of the public v0.4.1 workbench and an authenticated, same-origin VirusTotal report endpoint. It does not expose the academic key to JavaScript, GitHub Pages or anonymous visitors. The public GitHub Pages edition remains available without credentials. Live access is for the account holder only until VirusTotal explicitly authorizes additional users. Do not publicly republish provider-derived results without checking the applicable terms.

## Deploy once (owner)

1. Create/sign in to your Cloudflare account. Install Node.js and Git if needed.
2. Clone the repository and enter the backend folder:
   ```sh
   git clone https://github.com/jdpelaez/jdpelaez.github.io.git
   cd jdpelaez.github.io/malware2cti/backend
   npx wrangler login
   npx wrangler deploy
   ```
3. In the terminal, configure the secrets when prompted (do not enter their values in command arguments):
   ```sh
   npx wrangler secret put VT_API_KEY
   npx wrangler secret put RESEARCH_PASSWORD
   ```
   Use the academic API key from https://www.virustotal.com/gui/user/apikey and a separate, randomly generated password of at least 32 characters. Neither value should be committed to Git. The Worker returns 503 until both secrets exist and the rate limiter is available.
4. Open the HTTPS workers.dev URL reported by Wrangler. Sign in with username `researcher` and your separate research password. Choose Hash, enter a known non-confidential MD5/SHA-1/SHA-256, search, then click Query VirusTotal. The result appears on the same page.

Use only your own authorized account. The application allows one exact hash per request; it does not search for samples by family, download binaries or use Premium endpoints. The academic key is sent only to the fixed VirusTotal API endpoint, never to the interface host or in the response. Basic authentication is transmitted only over HTTPS. Do not reuse the research password or share it.

The Worker uses a configured approximate limit of 10 lookups per minute per Cloudflare location, not a global daily quota. VirusTotal's upstream rate/quota errors are respected. For shared access or a strict global quota, use approved access policies and a durable server-side counter. No anonymous API requests are enabled. Verify Cloudflare plan limits and billing settings before deployment.

The Worker serves only the pinned index and local workspace. To update the protected edition after a UI release, review the new commit and change the pinned UI commit in worker.mjs before redeploying. This prevents unreviewed mutable frontend code from gaining access to the protected endpoint.

## Validation

16/16 simulated route tests passed: missing secrets, missing/wrong password, wrong origin, wrong HTTP method/content type, invalid digest/extra field, unavailable/throttled limiter, successful report, 404, upstream 429, inconsistent report, unknown route, protected UI marker. No unauthorized call reached the mocked upstream. No test secret appeared in a response. These are control-flow tests with mocked runtime/crypto/network, not a live Cloudflare or VirusTotal security test. Production deployment, real authentication and real API results remain unverified.

References: https://developers.cloudflare.com/workers/configuration/secrets/ and https://docs.virustotal.com/reference/authentication
