# GenLayer Phishing Guard — Decentralized URL Risk Verifier

An Intelligent Contract built on **GenLayer** (`v0.4.0`) that fetches live webpage text via `gl.nondet.web.render` and uses **Equivalence Principle** consensus (`gl.eq_principle.prompt_comparative`) across validators to classify URLs as `SAFE`, `SUSPICIOUS`, or `MALICIOUS`.

## Features
- **Live Web Rendering & Security Prompting:** Extracts webpage text inside a non-deterministic block and evaluates phishing/credential-harvesting indicators.
- **Equivalence Consensus:** Validators reach agreement on the risk verdict and supporting evidence before finalizing on-chain state.
- **On-Chain View Methods:** Exposes `get_last_url`, `get_last_risk_level`, `get_last_summary`, and `get_checked_count`.

## Studio Verification
- **Deploy Tx:** `0xd703...` (`FINALIZED`)
- **Sample `inspect_url` Tx:** `0x67b7...` (`https://example.org` -> `FINALIZED`, `"SAFE"`)
