# ADR-0163: TinyURL Integration in the `.av` Registrar

- **Status:** Proposed
- **Date:** 2026-12-11
- **Location Note:** Filed under `prime-forge/apps/prime-server/` (which is present in this `prime-forge` tree).

## Context

`.av` domains (e.g., `demo.av`, `workstation.av`) resolve locally via `av_dns` / `/etc/hosts` and `prime-server`. When sharing links externally or bridging to environments without local `.av` DNS, a short, portable HTTP redirect (via TinyURL) can act as a public pointer to a verified `.av` artifact or gateway URL.

## Decision

Add optional TinyURL alias minting and tracking to the `.av` registrar (`prime-server` / `av-cli`), **fail-closed** behind the existing CSL & cone verification gate:

1. **Gate First (Existing Gate, Not a New Gate):**
   - `coneVerified` refers to the existing `HoloArtifact.coneVerified` state populated by `av-schema-validate --csl` / `gate-decide::verify_alp_gate`, not a new gate function.
   - `--tinyurl` (CLI) and `mintTinyUrl: true` (`POST /av/register`) are transport flags, not new gates.
2. **Reference vs. Artifact:**
   - The minted TinyURL is a **reference** (a public pointer) to the `.av` artifact—**not** a new artifact and it carries no witness.
   - `coneVerified` at mint time is a precondition on minting, **invisible at resolve time**: a public resolver cannot tell the URL was cone-verified.
3. **Outbound Network Egress Trust Boundary (Declared Exception):**
   - The pipeline is offline-by-default; TinyURL minting is an explicit, opt-in egress exception.
   - **Host & TLS:** `https://api.tinyurl.com` with standard TLS certificate verification.
   - **Fail-Closed on Egress Failure:** If TinyURL is unreachable or returns an error, reject the mint; do **not** fall back to a raw URL.
   - **Fail-Closed on Missing Token:** `TINYURL_API_TOKEN` (environment variable name only—never a literal value) must be set; if missing, reject the mint.
4. **Registrar Record:** Extend the domain registration record with an optional `tinyurl` field:
   ```json
   {
     "domain": "workstation.av",
     "tinyurl": "https://tinyurl.com/<alias>",
     "targetUrl": "https://workstation.av/",
     "coneVerified": true
   }
   ```

## Implementation Plan

1. **Registrar Schema & Store (`prime-server`):**
   - Add `tinyurl?: string` to `HoloArtifact` / domain registry entries.
   - Persist `tinyurl` mappings in `.prime-server/` state.
2. **TinyURL Client (`prime-server/src/registrar/tinyurl.ts`):**
   - Implement `createTinyUrl(targetUrl, alias?)` targeting `https://api.tinyurl.com` using `process.env.TINYURL_API_TOKEN`.
   - Fail closed if `TINYURL_API_TOKEN` is missing, if `coneVerified !== true`, or if `api.tinyurl.com` fails.
3. **API & CLI Integration:**
   - Update `POST /av/register` to accept `mintTinyUrl?: boolean` and `tinyUrlAlias?: string`.
   - Add `--tinyurl` flag to `av` CLI registration/publish commands.
4. **Verification:**
   - Test that a rogue/unverified `.av` manifest (`coneVerified: false` or CSL rejection) is refused before any TinyURL API call is made.
   - Test that missing `TINYURL_API_TOKEN` or unreachable `api.tinyurl.com` fails closed without falling back to a raw URL.
   - Test that a verified `.av` manifest mints and stores the TinyURL alias.
