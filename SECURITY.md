# Security and responsible use

OPEN-THYMUS checks explicit owner-authorized control contracts and synthetic fixtures. No public-target discovery, free-form payloads, external active scanning, or production credentials are supported by this release. Evidence adapters consume results of tests that owners independently run in their own CI.

Do not treat a passing fixture or self-reported evidence as proof of real-world security. Keep the history database in controlled storage; hash chains detect changes but cannot attest completeness without an independently retained head. Treat signing keys as secret, keep them outside the repository, and use a trusted signer file.

Report defects privately using GitHub private vulnerability reporting if enabled. Do not publish credentials, production evidence, or private test data in issues.
