# `DOMAIN-AV 1` & `.holo` Specification

> *"The `.av` file is the transport envelope; the `.holo` is the proof."*

## 1. `DOMAIN-AV 1` Manifest Format

A `.av` domain is a sovereign local namespace resolved by `AvDnsServer` (`*.av -> 127.0.0.1`) and served over TLS by a `TrustAnchor` (`LocalAnchor` offline Root CA, or `AcmeAnchor` / `ChainAnchor` for federation).

```json
{
  "format": "DOMAIN-AV 1",
  "domain": "prime-materia.av",
  "trustAnchor": {
    "kind": "local",
    "ca": "rootCA.crt"
  },
  "upstreamUrl": "http://127.0.0.1:3000",
  "holoArtifactId": "holo-prime-materia-v1"
}
```

| Field | Type | Description |
| :--- | :--- | :--- |
| `format` | `"DOMAIN-AV 1"` | Protocol version identifier. |
| `domain` | `string` | Sovereign `.av` domain name (must end with `.av`). |
| `trustAnchor` | `object` | `local` (offline Root CA), `acme` (Let's Encrypt), or `chain` (`MTPI_Core`). |
| `upstreamUrl` | `string?` | Optional local app URL masked behind the `.av` domain. |
| `holoArtifactId` | `string` | Reference to the `.holo` proof-carrying artifact. |

---

## 2. `.holo` Proof-Carrying Container Format

A `.holo` artifact is the executable unit gated by `gate-decide` (`GATE_DECIDE_BIN`, fail-closed) and executed by `PirtmRuntime`:

```json
{
  "id": "holo-wasm-add",
  "domain": "calc.av",
  "lipschitzBound": 0.5,
  "coneVerified": true,
  "botBudget": 1,
  "entrypoint": "add",
  "wasmBase64": "<base64-encoded core-wasm@1 binary>",
  "payload": {}
}
```

| Field | Type | Gate / Runtime Requirement |
| :--- | :--- | :--- |
| `id` | `string` | Unique artifact identifier (recorded as `transform_id` in PWEH). |
| `domain` | `string` | Must end with `.av`. |
| `lipschitzBound` | `number` | Contractivity bound $L \in [0, 1)$. |
| `coneVerified` | `boolean` | Must be `true` (verified against the Lean/PIRTM cone). |
| `botBudget` | `number?` | Host interaction budget. `0` is refused on high-budget Node.js hosts. |
| `entrypoint` | `string` | Exported function name in `core-wasm@1`. |
| `wasmBase64` | `string?` | Base64 `core-wasm@1` module, executed in a bounded `Worker` (256MB max, 5s timeout). |

---

## 3. Six-Field PWEH Witness Object

Every state transition executed by `PirtmRuntime` emits a Six-Field PWEH Witness into `MerkleDag` (`witness-dag.jsonl`):

1. `transform_id` — `.holo` artifact ID
2. `input_hash` — SHA-256 of canonical JSON input
3. `output_hash` — SHA-256 of canonical JSON output
4. `lipschitz_bound` — Contractivity bound $L < 1.0$
5. `resonance_status` — `CONVERGED` ($L = 0$), `CONTRACTIVE` ($0 < L < 1$), or `REJECTED`
6. `verification_hash` — ed25519 signature (from `~/.av/keys/node.ed25519`) over fields 1–5 + `parent_root`
