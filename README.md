# Beacon Editorial Assurance Verifier

**v0.2.0-reader release candidate · protocol 1.0-draft + optional evidence v1 · independent verification**

This small, media-independent, read-only verifier independently replays a *portable editorial assurance receipt*. It checks the submitted finite rules, not the private process that generated them. It requires no LLM, issuer credentials, source retrieval, database, network access, or connection to an editorial service.

**What it checks**

- Ed25519 signatures over the original received payload bytes, against an independently authenticated trust list.
- Exact article binding (title, ordered paragraphs, framed UTF-8 SHA-256); contiguous claim ranges and source-reference consistency.
- The equivalence and four-valued verdict of the submitted, bounded Boolean rules. A valid signature alone is insufficient: a signed AND→OR semantic mutation is rejected even if the candidate follows under the stated reference condition. An empty possible-world set is not PASS.
- A separately signed, receipt-bound status snapshot, its time window and an optional externally observed minimum sequence. Missing, invalid, old or mismatched status cannot establish current validity.

**What it does not check:** the actual truth or completeness of natural language, the authenticity of a source before its capture, whether the publisher actually reviewed or published an article, the accuracy of the submitted semantic extraction or source offsets, legal compliance, or changes after the supplied status snapshot. Source references and limits facilitate manual review. Editorial independence remains with the publisher. An application that omits a necessary structured rule cannot be detected by logical replay alone.

## Quick start (offline after dependency installation)

Python 3.12. Install the pinned dependency:

```sh
python -m pip install -r requirements.txt
```

The bundled examples contain synthetic records, signed using an ephemeral demonstration key. They are not evidence of any real article or trusted publisher. The supplied public key is only a fixture trust root. No signing seed is included.

```sh
python check.py examples/demo_receipt.json --trust examples/demo_trust.json --article examples/demo_article.json --status examples/demo_status.json --at 2026-12-20T04:00:00+00:00
```

Expected JSON fields:

```json
{
  "signature": "PASS",
  "structure": "PASS",
  "formal": "PASS",
  "article": "MATCH",
  "status": "ACTIVE",
  "publication_valid": false
}
```

This is an intentionally non-publication-valid demo. Exit code **1** is expected, even though the listed checks pass. For a receipt without finite rules, `formal: "NOT_APPLICABLE"` explicitly indicates that formal rule replay does not apply. It is not equivalent to formal PASS.

Now replay a signed counterexample (its signature is valid; its meaning is not preserved):

```sh
python check.py examples/mutant_receipt.json --trust examples/demo_trust.json --article examples/demo_article.json --status examples/mutant_status.json --at 2026-12-20T04:00:00+00:00
```

Expected: signature PASS, structure PASS, formal FAIL, publication_valid false, exit 1. The verifier stops at the failed gate; later checks may remain UNKNOWN. The specified clock is for reproducing the fixture, **not** a way to establish current validity.

## Real input contract

Provide four separate JSON inputs: a signed receipt, an independently trusted public-key list, an independently observed actual article (title and paragraphs), and a separately signed status record. The receipt's own public-key suggestion is not sufficient for independent trust.

See [SPEC.md](SPEC.md) for the pinned protocol draft (Japanese, with wire field names). Its historical “public candidate / unapproved” wording applies to the preserved draft protocol and operational adoption; this repository release is governed by [LICENSE.md](LICENSE.md). The domain-separated signed byte envelopes avoid cross-language JSON reserialization. Article strings are exact, with Unicode code-point offsets (not JS UTF-16 offsets) and no NFC/whitespace normalization. `--at` fixes evaluation time for historical replay; `--min-sequence` rejects status older than a floor already retained independently. The default clock is the system UTC clock. Use `check.py` as the operator-facing CLI: an invalid UTC `--at` or a `--min-sequence` outside 1..2^53−1 is a command-line error (exit 2, not a signature or status verdict). Successful command parsing yields the same verdict and exit code 0/1 as the pinned `verifier.py` CLI. The direct core CLI and its input-error reporting are preserved for byte compatibility with the issuer and SPEC; use the wrapper for new manual checks. A signed ACTIVE snapshot does not prove that the receipt has not been revoked after its as-of time. There is no online status or trust service in this repository.

**Exact fixed signed limitation.** The wire field `limitations` must equal the following string (no added line breaks or normalization; the authoritative constant is `verifier.LIMITATIONS`):

> 有限形式規則は提出されたモデルに限り独立再計算できます。自然言語の分割・意味抽出の完全性、原典の内容・本人性・最新性、法的適否、編集判断の適否は保証しません。発行元の署名は申告記録の完全性を示すもので、申告の真実性を証明しません。有効状態は署名済み状態記録の時点・鮮度の範囲に限り、リアルタイム監視を保証しません。

The protocol's PASS / FAIL / HOLD / INCONSISTENT are model verdicts. ACTIVE / REVOKED / SUPERSEDED / REVIEW_REQUIRED are separate management states. Only ACTIVE can qualify; the compatible editorial issuer currently emits ACTIVE and REVOKED; SUPERSEDED and REVIEW_REQUIRED are recognized non-active wire states reserved for future issuer support. Only a non-demo receipt with all applicable checks passed, an independent article match and a valid ACTIVE snapshot returns publication_valid true (exit 0). The flag denotes those limited technical conditions, not publication approval, general truth, or a guarantee of current reality.

## Mathematical core and reproducibility

`lean/EditorialVerifier.lean` (Lean 4.19.0, standard library only) contains the finite evaluator and theorem audit: four-valued necessary/sufficient conditions, exhaustive Boolean assignments, equivalence, non-vacuity, AND→OR rejection, monotonicity under pure evidence withdrawal, public wire atom-domain restrictions, and abstract gate/status checks. The math draws on the publicly documented [Ontology Assurance](https://github.com/GhostDriftTheory/beacon-ontology-assurance) and [Gray-Zone Assurance](https://github.com/GhostDriftTheory/beacon-gray-zone-assurance). The proof is about typed finite models and abstract conditions, not a verified implementation of JSON, Unicode, Ed25519, HTTP, timestamp authenticity, or the complete Python program.

```sh
lean -DwarningAsError=true lean/EditorialVerifier.lean
python -m unittest discover -s tests -v
```

For the full suite, install Python 3.12, Lean 4.19.0 and Node.js 20+; set LEAN_BIN if needed. The suite includes deliberately malformed inputs, key and trust substitutions, exact bytes, signed semantic counterexamples, Unicode ranges, multiple rules, missing and stale status, rollback floors, finite work limits, Node cross-language signature and framing checks, and Lean/Python differential tests. A skip caused by absent Lean or Node is not a full verification run. Proof audit output and differential testing are distinct from whole-program verification. Local release checks: 24 unittest methods passed, 32 Lean theorem axiom audits, 1,600 Lean/Python differential cases (1,588 finite and 12 status), 1,296 pure-withdrawal transitions, and independent Node checks. Four separate issuer-to-independent-verifier integration tests also passed against the finalized issuer (including single/multiple/no formal rules, independent temporary live-mode trust, tampered article, missing/expired status, revocation and sequence rollback). All local cross-distribution tests used synthetic fixtures, not live sources or production keys. GitHub Actions itself has not run.

## Shared-core compatibility

The three source-of-truth files are exactly the bytes bundled by the corresponding v0.4.0 editorial issuer; the single external dependency is pinned to the same version. SHA-256 (LF line endings, no transformations):

| Public file | SHA-256 |
|---|---|
| `verifier.py` | `44195e938e1aefb649c67d628af936d39d9255ba97a09bfd970bb4a262946044` |
| `formal_model.py` | `d45fe8970695820f153dc7338067d42eb1b2ea5c3df246c75e8582383acbd828` |
| `SPEC.md` | `8dd281ab1d635d2748d2bb959bb783bb9b52be44d0e4f4a05e5c557e86592e35` |

`cryptography==50.0.0` is installed separately. The shared specification on the issuer is named `RECEIPT_SPEC.md`. Do not independently modify the pinned files or standardize their text/line endings. Refresh and test both distributions together if any shared file or dependency pin changes. The operator-facing wrapper is not part of the wire protocol.

The wire contract, examples and conformance tests form the versioned interoperability baseline; the corresponding issuer consumes a pinned snapshot rather than inventing its own wire rules. Protocol 1.0-draft (including the original SPEC.md wording) is preserved byte-for-byte for compatibility; release v0.1.0 does not designate protocol v1.0.0 or certify production adoption. No private issuance, model prompts, private editorial workflow implementation, internal extraction algorithms or publisher-specific infrastructure is included. The CI workflow runs on pushes and pull requests when enabled on GitHub.

## File layout

- `check.py`: operator-facing argument validation and offline verification CLI.
- `verifier.py`: read-only signature, schema, article, finite-rule and status verification.
- `formal_model.py`: bounded Boolean evaluation and equivalence.
- `SPEC.md`: shared draft contract.
- `lean/EditorialVerifier.lean`: typed mathematics, theorem audit and reference evaluator.
- `examples/`: complete signed synthetic input sets (positive and AND→OR negative).
- `tests/`: conformance, abnormal input, Lean/Python and Node tests. Test-only ephemeral signers are isolated here, not in the verifier.
- `.github/workflows/verify.yml`: repeatable checks.
- `.gitattributes`: preserves LF bytes of the shared contract.
- `.gitignore`: excludes generated files and common local secret-file types.
- `LICENSE.md`: limited public verification terms.

## Publication and rights

Copyright © 2026 AI Assurance, Inc. The [Public Verification Terms v1.0](LICENSE.md) provide purpose-limited copyright permission for independent verification and reproducibility, including paid research, journalism or audit work. They are not an open-source or general product license. Redistribution, product integration and provision of the implementation as a hosted service are outside the permission, subject to applicable law and hosting-platform terms. No patent or trademark license is granted.

**Patent notice.** Related research includes technologies identified in the publicly available [Ontology Assurance patent notice](https://github.com/GhostDriftTheory/beacon-ontology-assurance) as the subject of pending patent applications. This reference does not represent that particular patent claims cover this verifier, that a patent has been granted, or that use is free from patent rights.

The dependency `cryptography` is separately installed under its own Apache-2.0 OR BSD-3-Clause license terms. Python, Lean, Node.js and GitHub Actions are external tools governed by their respective terms. No third-party runtime, production signing key or real editorial record is bundled. External code contributions, if any, require a separate review of provenance and licensing before incorporation.

For private verification, keep actual receipts, articles, trust files and status snapshots outside the repository (for example in a local directory). Do not commit credentials, personal data or confidential inputs. No real issuer trust root or public status service is included; these must be independently established for live verification. Code publication does not itself authorize publication of actual receipts or certify operational readiness.


## Reader extension v0.2.0 (release candidate)

The original receipt and status protocol, shared core and trust format are unchanged. The extension is optional for historical receipts. It adds only three runtime files: `reader.html`, `reader.js`, `evidence.py`. No model, API key, model dependency, external script or new server is required. The browser uses WebCrypto (SHA-256 and Ed25519); use a compatible recent browser over HTTPS or localhost. The Python CLI remains available if the browser does not support these operations or rejects a URL outside its conservative ASCII-host subset.

**Independent use:** obtain this distribution from an independently authenticated channel, and obtain the issuer trust list and fingerprint via a separate official channel. For local browser verification, serve the extracted directory with `python -m http.server 8765 --bind 127.0.0.1` and open `http://127.0.0.1:8765/reader.html`. Load receipt, status, optional evidence and independent trust files. Confirm the trust source. Inspect the result, then paste the actual published title and paragraphs (one blank line between paragraphs) rather than reusing an issuer-provided article copy. For the CLI, use the existing arguments plus `--evidence evidence.json`; supplying an invalid annex yields a failing exit status, separately from the original publication predicate. Old receipts without an annex remain verifiable under the old contract. The browser shows receipt, finite-rule replay, current status, article binding and annex results separately.

**Annex contract:** the optional `agt-evidence-v1` envelope signs exact payload bytes using Ed25519 with domain prefix `AGT-PORTABLE-EVIDENCE-v1\0` (NUL byte); `evidence.py` is the reference schema and validator. The annex is bound to receipt payload SHA-256, exact issuer/key/receipt/article IDs, issuance time and demo flag. Claim order and IDs must match the receipt's factual claims. Each signed evidence locator has exactly one span SHA-256 and optional verbatim excerpt, limited to 600 Unicode code points each and 24,576 UTF-8 bytes in aggregate; excerpts are omitted by default unless the editor explicitly authorizes disclosure of that source. Obligation labels and locator indices are validated; all registered rule IDs must be covered. Identical Python and browser checks reject mutation, omission of registered rules, invalid indices and binding errors. The added Lean lemmas `AGTEvidence.coverageGate_exact`, `omitted_registered_rejected` and `locatorGate_exact` establish the finite coverage and index predicates, not a proof of the entire implementation or the correctness of an extracted meaning.

**Source comparison:** readers can inspect the signed claim, source link, position, digest, optional authorized excerpt, and registered obligations/rules; compare the original manually or a locally obtained exact normalized UTF-8 snapshot. A matching snapshot digest plus correct indexed slice establishes consistency with the committed snapshot, not source provenance or truth. An annex signature alone does not prove that the excerpt is in the real source or that every necessary obligation or factual claim was registered. No source scraping, automated entailment or extra LLM call occurs. An optional copyable prompt enables scrutiny using a reader's own AI service (subject to that service's own charges and data policy); it is not a prerequisite, nor a proof. Readers can copy exact verification identifiers to the publisher's existing correction channel. No reader data is submitted by this tool.

The browser's saved sequence floor is local to that browser; a fresh browser or cleared storage cannot know a previously observed sequence. Check the latest authenticated trust and status, and use an independently obtained sequence floor if required. A stale/missing status cannot establish current validity. A browser running issuer-hosted code is not independently authenticated code distribution; use the independent release for stronger assurance. Verification is time-bounded rather than a claim of real-time state.

The existing public verification terms apply; the release does not grant rights to reproduce source text, supply a hosted third-party product, or license patents. The CI adds required browser desktop/mobile checks in the existing workflow. Browser, core Python/JavaScript differential and Lean predicate tests use synthetic data only. Production deployment, trust distribution and publisher acceptance are separate steps.
