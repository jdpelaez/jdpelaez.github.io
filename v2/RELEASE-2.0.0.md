# Malware2CTI v2.0.0 — production release

Public root and /v2/ are generated from the same modules. Prior public frontend preserved at /v1/ and in commit a10b08e2471a36dc96a8f32f425999b16eabd6c8. Existing Cloudflare Worker and secrets unchanged; its authenticated frontend remains the previously deployed version. Build from malware2cti with node build.mjs; run node v2/test.mjs. No additional sample acquisition or bulk enumeration, no new credentials. 

## Improvements
Provider request provenance and timestamps; exact-digest matches against existing published defensive records; separate documented family-level behaviors from imported observations; declared-platform dataset filter; bibliographic duplicate handling; full section CSV including technical reports and exact-digest reports; reference type labels; active filter summary and explicit source limitations. 

## Verification
268 pure assertions passed, 20 synthetic family inputs, 100 synthetic digest inputs, plus syntax and element IDs. Prior RC4 deployment succeeded. No independent live browser/API search run in this session: earlier browser automation blocked due to wallet balance. Production deployment status must be checked separately. No claim of complete scientific ground truth, comprehensive source coverage, independent link validation, live provider availability or strict global daily quotas. A public release is authorized by the owner; users must validate underlying evidence before research use. 

## Rollback
Copy v1/index.html to index.html or revert the release commit and restore the old root build entry. Existing backend access and API limits are unchanged.