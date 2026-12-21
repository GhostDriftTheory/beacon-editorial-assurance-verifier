"""Operator-facing CLI: distinguish invalid options from failed verification.

The verification core and wire contract are untouched and shared byte-for-byte
with the issuer. This entry point performs the same option checks as the editor.
"""
import argparse
import json

from verifier import ReceiptError, _int, _load, _time, verify_receipt
from evidence import check_annex


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline receipt replay (public verifier)")
    parser.add_argument("receipt",help="signed receipt envelope JSON")
    parser.add_argument("--trust",required=True,help="independently authenticated trust-list JSON")
    parser.add_argument("--article",help="actual title/paragraphs JSON to compare")
    parser.add_argument("--status",help="signed status-envelope JSON (as-of snapshot)")
    parser.add_argument("--evidence",help="optional signed source comparison annex JSON")
    parser.add_argument("--at",help="evaluation time UTC (default: system clock)")
    parser.add_argument("--min-sequence",type=int,help="externally retained anti-rollback sequence floor")
    args = parser.parse_args(argv)
    # Operator input errors are not failed signatures/statuses. This wrapper
    # preserves the exact independent public baseline and uses the same checks
    # only after validating CLI arguments.
    if args.at is not None:
        try:
            _time(args.at)
        except (ValueError, TypeError, OverflowError):
            parser.error("--at requires a valid UTC timestamp (Z or +00:00)")
    if args.min_sequence is not None:
        try:
            _int(args.min_sequence, 1, 2**53-1)
        except ReceiptError:
            parser.error("--min-sequence requires an integer from 1 to 2^53-1")
    try:
        receipt,trust=_load(args.receipt),_load(args.trust)
        out = verify_receipt(receipt,trust,
                             article=_load(args.article) if args.article else None,
                             status=_load(args.status) if args.status else None,
                             at=args.at,min_sequence=args.min_sequence)
        if args.evidence:
            out["evidence_annex"]=check_annex(_load(args.evidence),receipt,trust,at=args.at)
    except (OSError,ValueError):
        out = {"publication_valid":False,"reason":"data file unavailable or invalid"}
    print(json.dumps(out,indent=2,ensure_ascii=False))
    return 0 if out["publication_valid"] and (not args.evidence or out.get("evidence_annex",{}).get("evidence")=="PASS") else 1


if __name__ == "__main__":
    raise SystemExit(main())
