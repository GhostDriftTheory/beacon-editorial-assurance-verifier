"""Independent, read-only portable editorial-assurance verifier. No network.

Verifier replays explicitly declared finite rules, not natural-language extraction,
source authenticity, editorial approval, or a live evidence registry. Status
validity is bounded by a separately signed snapshot and the verifier's clock.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import struct
from urllib.parse import urlsplit, parse_qsl

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from formal_model import atoms, check_rule, evaluate_claim, MODEL_VERSION

SCHEMA = "agt-portable-receipt-v1"
STATUS_SCHEMA = "agt-portable-status-v1"
SPEC_VERSION = "1.0-draft"
ALGORITHM = "Ed25519"
STATES = frozenset(("ACTIVE", "REVOKED", "SUPERSEDED", "REVIEW_REQUIRED"))
MAX_STATUS_SECONDS = 86400
MAX_PAYLOAD_BYTES = 1_048_576
MAX_WIRE_BYTES = 2_097_152
MAX_RULES = 48
MAX_REPLAY_WORK = 8_388_608
MAX_CLAIMS = 48
_SCOPE_FIELDS = frozenset(("subject", "modality", "time", "exceptions", "metric"))
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|\+00:00)\Z")
_RECEIPT_DOMAIN = b"AGT-PORTABLE-RECEIPT-v1\0"
_STATUS_DOMAIN = b"AGT-PORTABLE-STATUS-v1\0"
_ARTICLE_DOMAIN = b"AGT-ARTICLE-v1\0"
LIMITATIONS = (
    "有限形式規則は提出されたモデルに限り独立再計算できます。自然言語の分割・意味抽出の完全性、"
    "原典の内容・本人性・最新性、法的適否、編集判断の適否は保証しません。"
    "発行元の署名は申告記録の完全性を示すもので、申告の真実性を証明しません。"
    "有効状態は署名済み状態記録の時点・鮮度の範囲に限り、リアルタイム監視を保証しません。"
)


class ReceiptError(ValueError):
    """Malformed, unauthorizable or over-budget contract input."""


def _fail(message):
    raise ReceiptError(message)


def _keys(obj, keys):
    if type(obj) is not dict or set(obj) != set(keys):
        _fail("unexpected or missing JSON fields")


def _text(x, max_len, *, empty=False):
    if (type(x) is not str or len(x) > max_len or (not empty and not x.strip())
            or any(ord(c) < 32 and c not in "\n\t" or ord(c) == 127 for c in x)):
        _fail("invalid text")
    return x


def _id(x):
    if type(x) is not str or not _ID.fullmatch(x):
        _fail("invalid identifier")
    return x


def _hash(x):
    if type(x) is not str or not _HASH.fullmatch(x):
        _fail("invalid digest")
    return x


def _int(x, lo, hi):
    if type(x) is not int or not lo <= x <= hi:
        _fail("integer out of bounds")
    return x


def _list(x, lo, hi):
    if type(x) is not list or not lo <= len(x) <= hi:
        _fail("array out of bounds")
    return x


def _time(x):
    if isinstance(x, datetime):
        t = x
    elif type(x) is str and _TIME.fullmatch(x):
        t = datetime.fromisoformat(x.replace("Z", "+00:00"))
    else:
        _fail("invalid UTC timestamp")
    if t.tzinfo is None or t.utcoffset() != timedelta(0):
        _fail("UTC timestamp required")
    return t.astimezone(timezone.utc)


def _b64(x):
    return base64.b64encode(x).decode("ascii")


def _unb64(x, max_bytes, exact_len=None):
    if type(x) is not str or len(x) > 4 * ((max_bytes + 2) // 3):
        _fail("base64 size/type")
    try:
        out = base64.b64decode(x, validate=True)
    except (ValueError, binascii.Error):
        _fail("invalid base64")
    if len(out) > max_bytes or (exact_len is not None and len(out) != exact_len) or _b64(out) != x:
        _fail("noncanonical base64 or size mismatch")
    return out


def _sha(x):
    return hashlib.sha256(x).hexdigest()


def _strict_tree(value):
    remaining = 100000
    def visit(v, depth=0):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 64:
            _fail("JSON complexity limit")
        if type(v) is dict:
            for k, child in v.items():
                if type(k) is not str:
                    _fail("non-string key")
                k.encode("utf-8", errors="strict")
                visit(child, depth + 1)
        elif type(v) is list:
            for child in v:
                visit(child, depth + 1)
        elif type(v) is str:
            v.encode("utf-8", errors="strict")
        elif v is None or type(v) is bool:
            pass
        elif type(v) is int and -(2**53-1) <= v <= 2**53-1:
            pass
        else:
            _fail("unsupported JSON value")
    visit(value)
    return value


def _pairs(items):
    out = {}
    for k, v in items:
        if k in out:
            _fail("duplicate JSON key")
        out[k] = v
    return out


def _reject_number(_):
    _fail("only bounded integers permitted")


def strict_json(raw, *, limit=MAX_WIRE_BYTES):
    """Strict UTF-8 JSON, no duplicate keys, NaN, floats, or surrogate escapes."""
    if type(raw) is not bytes or len(raw) > limit:
        _fail("JSON byte limit")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                           parse_float=_reject_number, parse_constant=_reject_number)
        return _strict_tree(value)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ReceiptError("invalid or over-limit JSON") from exc


def _draft(article):
    _keys(article, ("title", "paragraphs"))
    title = _text(article["title"], 180)
    paras = _list(article["paragraphs"], 1, 20)
    for p in paras:
        _text(p, 2000)
    if sum(map(len, paras)) + len(title) > 6000:
        _fail("article too long")
    _strict_tree(article)
    return {"title": title, "paragraphs": list(paras)}


def article_sha256(article):
    """Hash exact article fields, not HTML or display-normalized text."""
    doc = _draft(article)
    fs = [doc["title"], *doc["paragraphs"]]
    binary = _ARTICLE_DOMAIN + struct.pack(">I", len(fs))
    for f in fs:
        raw = f.encode("utf-8", errors="strict")
        binary += struct.pack(">I", len(raw)) + raw
    return _sha(binary)


def _url(url):
    _text(url, 2048)
    if any(ord(c) < 33 or ord(c) == 127 for c in url) or "\\" in url:
        _fail("unsafe source URL")
    p = urlsplit(url)
    if (p.scheme != "https" or not p.hostname
            or p.username is not None or p.password is not None or p.port not in (None,443)):
        _fail("unsafe source URL")
    host = p.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if (not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", host)
            or host.endswith((".local",".localhost",".internal",".home",".lan",".test",".invalid",".onion"))):
        _fail("potential nonpublic source host")
    if any(re.search(r"(?:^|[-_])(?:token|secret|password|signature|credential|authorization|apikey|api_key)(?:$|[-_])", k, re.I)
            for k, _ in parse_qsl(p.query, max_num_fields=80)):
        _fail("possible secret in source URL")
    return url


def _domain(schema):
    if schema == SCHEMA:
        return _RECEIPT_DOMAIN
    if schema == STATUS_SCHEMA:
        return _STATUS_DOMAIN
    _fail("unsupported schema")


def _read_envelope(env):
    if type(env) is bytes:
        env = strict_json(env)
    _keys(env, ("algorithm", "payload", "signature"))
    if env["algorithm"] != ALGORITHM:
        _fail("unsupported signature algorithm")
    raw = _unb64(env["payload"], MAX_PAYLOAD_BYTES)
    signature = _unb64(env["signature"], 64, 64)
    payload = strict_json(raw, limit=MAX_PAYLOAD_BYTES)
    if type(payload) is not dict or payload.get("algorithm") != ALGORITHM:
        _fail("unsupported payload algorithm")
    _domain(payload.get("schema"))
    return payload, raw, signature


def decode_envelope(env):
    """Decode strictly, without authenticating it. Never trust for decisions."""
    return _read_envelope(env)[0]


def receipt_payload_sha256(env):
    payload, raw, _ = _read_envelope(env)
    if payload["schema"] != SCHEMA:
        _fail("not a receipt")
    return _sha(raw)


def _trusted_key(trust, payload, at, signed_time):
    rows = _list(trust, 1, 64)
    seen = set()
    matches = []
    for e in rows:
        _keys(e, ("issuer_id","kid","algorithm","demo","public_key","not_before","not_after","revoked"))
        ident = (_id(e["issuer_id"]), _hash(e["kid"]))
        if ident in seen:
            _fail("duplicate trust entry")
        seen.add(ident)
        if ident == (payload.get("issuer_id"), payload.get("kid")):
            matches.append(e)
    if len(matches) != 1:
        _fail("untrusted issuer/key")
    entry = matches[0]
    if (entry["algorithm"] != ALGORITHM or type(entry["demo"]) is not bool
            or entry["demo"] is not payload.get("demo") or entry["revoked"] is not False):
        _fail("inactive or mismatched trust entry")
    key = _unb64(entry["public_key"], 32, 32)
    if _sha(key) != entry["kid"]:
        _fail("trust key identifier mismatch")
    if entry["not_before"] is not None:
        nb = _time(entry["not_before"])
        if at < nb or signed_time < nb:
            _fail("key not yet valid")
    if entry["not_after"] is not None:
        na = _time(entry["not_after"])
        if at >= na or signed_time >= na:
            _fail("key expired")
    return Ed25519PublicKey.from_public_bytes(key)


def _signature(payload, raw, sig, trust, at, signed_time):
    _trusted_key(trust, payload, at, signed_time).verify(sig, _domain(payload["schema"]) + raw)


def _rule_work(rule):
    ref, cand = rule["reference_ast"], rule["candidate_ast"]
    ref_ids, cand_ids = set(atoms(ref)), set(atoms(cand))
    if not cand_ids <= ref_ids or ref_ids != {"p"+str(i+1) for i in range(len(ref_ids))}:
        _fail("rule atoms must be compact and shared")
    labels = rule["atom_labels"]
    if type(labels) is not dict or set(labels) != ref_ids:
        _fail("rule labels mismatch")
    for v in labels.values(): _text(v,120)
    if len(set(labels.values())) != len(labels):
        _fail("ambiguous rule labels")
    _keys(rule["scope"], _SCOPE_FIELDS)
    for v in rule["scope"].values():
        _text(v,120)
        if v.strip().lower() in {"不明","未確認","unknown","unspecified","不明確","不詳","n/a"}:
            _fail("unconfirmed structured rule scope")
    # AST grammar bounds checked by atoms() above. Count both exhaustive
    # scans (equivalence and conditional four-value evaluation) conservatively.
    def nodes(a):
        if "atom" in a: return 1
        if a["op"] == "NOT": return 1+nodes(a["arg"])
        return 1+sum(nodes(x) for x in a["args"])
    return 2*(nodes(ref)+nodes(cand))*(2**len(ref_ids))


def _validate_receipt(p):
    _keys(p, ("schema","spec_version","model_version","algorithm","issuer_id","kid","demo",
              "article_id","receipt_id","context_generation","article","article_sha256",
              "verifier_version","verified_at","approved_at","issued_at","verdict",
              "scope","limitations","sources","claims"))
    if (p["schema"] != SCHEMA or p["spec_version"] != SPEC_VERSION or p["model_version"] != MODEL_VERSION
            or p["algorithm"] != ALGORITHM or p["verdict"] != "PASS" or type(p["demo"]) is not bool
            or p["limitations"] != LIMITATIONS):
        _fail("incompatible receipt model or claim of scope")
    for k in ("issuer_id","article_id","receipt_id","verifier_version"): _id(p[k])
    _hash(p["kid"]); _hash(p["article_sha256"])
    _int(p["context_generation"],1,2**53-1)
    if not _time(p["verified_at"]) <= _time(p["approved_at"]) <= _time(p["issued_at"]):
        _fail("receipt times out of order")
    _text(p["scope"],3000)
    doc = _draft(p["article"])
    if article_sha256(doc) != p["article_sha256"]:
        _fail("signed article hash mismatch")
    parts = [doc["title"],*doc["paragraphs"]]
    sources = {}
    for i,s in enumerate(_list(p["sources"],1,3),1):
        _keys(s, ("id","url","title","sha256","retrieved_at","active"))
        if s["id"] != "s"+str(i) or s["active"] is not True:
            _fail("invalid source ID/state")
        _url(s["url"]); _hash(s["sha256"]); _text(s["title"],1000)
        if _time(s["retrieved_at"]) > _time(p["verified_at"]):
            _fail("source retrieval later than verification")
        sources[s["id"]] = s
    return _validate_claims(p["claims"], sources, parts)


def _validate_claims(claims, sources, parts, *, max_rules=MAX_RULES, max_work=MAX_REPLAY_WORK):
    offsets = [0]*len(parts)
    claims = _list(claims,1,MAX_CLAIMS)
    rules, work = [], 0
    prior_index = 0
    for i,c in enumerate(claims,1):
        _keys(c, ("id","index","start","end","quote","kind","track","model_verdict",
                  "equivalence_verdict","process_verdict","conditions","unconfirmed","evidence","rules"))
        if c["id"] != "c"+str(i) or c["process_verdict"] != "PASS":
            _fail("invalid claim ID or non-PASS process")
        idx = _int(c["index"],0,len(parts)-1)
        start, end = _int(c["start"],0,len(parts[idx])), _int(c["end"],1,len(parts[idx]))
        if (idx < prior_index or start != offsets[idx] or end <= start
                or c["quote"] != parts[idx][start:end]):
            _fail("claim partition or article span mismatch")
        prior_index = idx
        offsets[idx] = end
        for field in ("conditions","unconfirmed"):
            for item in _list(c[field],0,20): _text(item,1000)
        evidence, rr = _list(c["evidence"],0,12), _list(c["rules"],0,20)
        if c["kind"] == "factual":
            if not evidence or c["track"] not in ("evidence_editorial","structured_required"):
                _fail("factual claim requires evidence and known track")
        elif c["kind"] in ("editorial","nonclaim"):
            if evidence or rr or c["track"] != c["kind"]:
                _fail("nonfactual track must be distinct")
        else:
            _fail("unknown claim kind")
        for e in evidence:
            _keys(e, ("source_id","url","sha256","local_start","local_end","page"))
            src = sources.get(e["source_id"])
            if not src or src["url"] != e["url"] or src["sha256"] != e["sha256"]:
                _fail("evidence reference mismatch")
            lo, hi = _int(e["local_start"],0,120000), _int(e["local_end"],1,120000)
            if lo >= hi:
                _fail("invalid evidence span")
            if e["page"] is not None: _int(e["page"],1,10000)
        structured = c["track"] == "structured_required"
        if structured != bool(rr):
            _fail("declared structured track requires all finite rules")
        expect = "PASS" if len(rr)==1 else None
        if c["model_verdict"] != expect or c["equivalence_verdict"] != expect:
            _fail("claim-level finite verdict inconsistent with rule count")
        for r in rr:
            _keys(r, ("id","reference_ast","candidate_ast","atom_labels","scope",
                      "model_verdict","equivalence_verdict","process_verdict"))
            if (r["id"] != "r"+str(len(rules)+1)
                    or any(r[k] != "PASS" for k in ("model_verdict","equivalence_verdict","process_verdict"))):
                _fail("invalid rule ID or non-PASS model")
            work += _rule_work(r)
            rules.append(r)
            if len(rules) > max_rules or work > max_work:
                _fail("receipt-wide finite replay budget exceeded")
    if offsets != list(map(len,parts)):
        _fail("claims must cover every codepoint of title and paragraphs")
    return rules


def _replay(rules):
    for r in rules:
        ref, candidate = r["reference_ast"], r["candidate_ast"]
        if (check_rule(ref,candidate)["verdict"] != r["equivalence_verdict"]
                or evaluate_claim(candidate,evidence=[ref])["verdict"] != r["model_verdict"]):
            _fail("declared equivalence or four-value verdict failed replay")


def _validate_status(p, receipt, raw_receipt, at, min_sequence):
    _keys(p, ("schema","spec_version","algorithm","issuer_id","kid","demo",
              "article_id","receipt_id","receipt_sha256","state","sequence",
              "as_of","valid_until","reason"))
    if (p["schema"] != STATUS_SCHEMA or p["spec_version"] != SPEC_VERSION
            or p["algorithm"] != ALGORITHM or p["state"] not in STATES):
        _fail("incompatible status")
    for k in ("issuer_id","kid","demo","article_id","receipt_id"):
        if p[k] != receipt[k] or type(p[k]) is not type(receipt[k]):
            _fail("status belongs to another receipt or issuer")
    if p["receipt_sha256"] != _sha(raw_receipt):
        _fail("status digest mismatch")
    seq = _int(p["sequence"],1,2**53-1)
    if min_sequence is not None and seq < _int(min_sequence,1,2**53-1):
        _fail("status older than independently observed floor")
    _text(p["reason"],200,empty=True)
    start,end = _time(p["as_of"]), _time(p["valid_until"])
    if not (_time(receipt["issued_at"]) <= start <= at < end
            and timedelta(0) < end-start <= timedelta(seconds=MAX_STATUS_SECONDS)):
        _fail("status time window invalid or stale")


def verify_receipt(envelope, trust, *, article=None, status=None, at=None, min_sequence=None):
    """Read-only offline check. Current availability is UNKNOWN without fresh status.

    Supply a trust list authenticated independently of the receipt. To check an
    article as published, supply its actual title/paragraphs (not merely the copy
    embedded by the issuer). at is the verifier's evaluation time.
    """
    result = {"signature":"NOT_CHECKED","structure":"NOT_CHECKED","formal":"NOT_CHECKED",
              "article":"UNKNOWN","status":"UNKNOWN","publication_valid":False,
              "demo":None,"formal_rules":0,"status_as_of":None,"status_valid_until":None,
              "status_sequence":None,"reason":"", "receipt_id":None}
    try:
        at = datetime.now(timezone.utc) if at is None else _time(at)
        payload, raw, sig = _read_envelope(envelope)
        if payload.get("schema") != SCHEMA:
            _fail("wrong envelope schema")
        result["signature"] = "FAIL"
        stamp = _time(payload.get("issued_at"))
        if stamp > at:
            _fail("receipt is from the future")
        _signature(payload,raw,sig,trust,at,stamp)
        result["signature"] = "PASS"
        result["structure"] = "FAIL"
        rules = _validate_receipt(payload)
        result["structure"] = "PASS"
        result["demo"] = payload["demo"]
        result["receipt_id"] = payload["receipt_id"]
        result["formal_rules"] = len(rules)
        result["formal"] = "FAIL"
        _replay(rules)
        result["formal"] = "PASS" if rules else "NOT_APPLICABLE"
    except (ReceiptError, InvalidSignature, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        if result["signature"] == "NOT_CHECKED": result["signature"]="FAIL"
        result["reason"] = "receipt rejected: malformed, untrusted, inconsistent or over limit"
        return result
    if article is not None:
        try:
            proposed = _draft(article)
            result["article"] = "MATCH" if proposed == payload["article"] and article_sha256(proposed) == payload["article_sha256"] else "MISMATCH"
        except (ReceiptError, ValueError, TypeError, KeyError, RecursionError):
            result["article"] = "MISMATCH"
    if status is not None:
        try:
            current, status_raw, status_sig = _read_envelope(status)
            if current.get("schema") != STATUS_SCHEMA:
                _fail("wrong status schema")
            _signature(current,status_raw,status_sig,trust,at,_time(current.get("as_of")))
            _validate_status(current,payload,raw,at,min_sequence)
            result.update(status=current["state"], status_as_of=current["as_of"],
                          status_valid_until=current["valid_until"], status_sequence=current["sequence"])
        except (ReceiptError, InvalidSignature, ValueError, TypeError, KeyError, OverflowError, RecursionError):
            result["reason"] = "status unavailable: invalid, stale, mismatched or below observed sequence"
    result["publication_valid"] = (not payload["demo"] and result["article"] == "MATCH"
                                   and result["status"] == "ACTIVE")
    if not result["reason"]:
        if payload["demo"]: result["reason"] = "demo: not for publication"
        elif result["article"] != "MATCH": result["reason"] = "actual published article not confirmed"
        elif result["status"] != "ACTIVE": result["reason"] = "fresh active state not established"
        else: result["reason"] = "declared receipt checks passed within signed status window only"
    return result


def _load(path):
    with Path(path).open("rb") as f:
        return strict_json(f.read(MAX_WIRE_BYTES+1))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline receipt replay (public verifier candidate)")
    parser.add_argument("receipt",help="signed receipt envelope JSON")
    parser.add_argument("--trust",required=True,help="independently authenticated trust-list JSON")
    parser.add_argument("--article",help="actual title/paragraphs JSON to compare")
    parser.add_argument("--status",help="signed status-envelope JSON (as-of snapshot)")
    parser.add_argument("--at",help="evaluation time UTC (default: system clock)")
    parser.add_argument("--min-sequence",type=int,help="externally retained anti-rollback sequence floor")
    args = parser.parse_args(argv)
    try:
        out = verify_receipt(_load(args.receipt),_load(args.trust),
                             article=_load(args.article) if args.article else None,
                             status=_load(args.status) if args.status else None,
                             at=args.at,min_sequence=args.min_sequence)
    except (OSError,ValueError):
        out = {"publication_valid":False,"reason":"data file unavailable or invalid"}
    print(json.dumps(out,indent=2,ensure_ascii=False))
    return 0 if out["publication_valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
