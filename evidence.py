"""Read-only, optional evidence annex. Does NOT prove source truth or extraction."""
from __future__ import annotations
from datetime import datetime, timezone
from cryptography.exceptions import InvalidSignature
import verifier as w

SCHEMA = "agt-evidence-v1"
DOMAIN = b"AGT-PORTABLE-EVIDENCE-v1\0"
MAX_BYTES = 262144
MAX_EXCERPT_BYTES = 24576
MAX_EXCERPT_CHARS = 600

def read_envelope(env):
    if type(env) is bytes:
        env = w.strict_json(env)
    w._keys(env, ("algorithm","payload","signature"))
    if env["algorithm"] != w.ALGORITHM:
        w._fail("evidence algorithm")
    raw = w._unb64(env["payload"],MAX_BYTES)
    sig = w._unb64(env["signature"],64,64)
    p = w.strict_json(raw,limit=MAX_BYTES)
    w._keys(p,("schema","algorithm","issuer_id","kid","demo","article_id","receipt_id",
               "receipt_sha256","issued_at","article_url","claims"))
    if p["schema"] != SCHEMA or p["algorithm"] != w.ALGORITHM:
        w._fail("evidence schema")
    return p,raw,sig

def validate(p, receipt, raw_receipt):
    """Compare with the authenticated receipt; every registered locator/rule is represented."""
    for k in ("issuer_id","kid","demo","article_id","receipt_id"):
        if type(p[k]) is not type(receipt[k]) or p[k] != receipt[k]:
            w._fail("evidence binding mismatch")
    if p["receipt_sha256"] != w._sha(raw_receipt) or w._time(p["issued_at"]) < w._time(receipt["issued_at"]):
        w._fail("evidence receipt/time mismatch")
    w._url(p["article_url"])
    from urllib.parse import urlsplit
    u=urlsplit(p["article_url"])
    if u.query or u.fragment or u.netloc != u.hostname or u.path in ("","/"):
        w._fail("invalid article URL")
    expected = [c for c in receipt["claims"] if c["kind"] == "factual"]
    rows=w._list(p["claims"],len(expected),len(expected))
    total=0
    for row,c in zip(rows,expected):
        w._keys(row,("id","spans","obligations"))
        if row["id"]!=c["id"]:
            w._fail("missing or reordered claim")
        locs=c["evidence"]
        for span,loc in zip(w._list(row["spans"],len(locs),len(locs)),locs):
            w._keys(span,("digest","excerpt"))
            w._hash(span["digest"])
            excerpt=span["excerpt"]
            if excerpt is not None:
                w._text(excerpt,MAX_EXCERPT_CHARS)
                if len(excerpt)!=loc["local_end"]-loc["local_start"] or w._sha(excerpt.encode("utf-8"))!=span["digest"]:
                    w._fail("excerpt length/digest mismatch")
                total+=len(excerpt.encode("utf-8"))
                if total>MAX_EXCERPT_BYTES:
                    w._fail("excerpt byte budget")
        # Obligation metadata is the issuer's declared semantic mapping, not proof
        # that the source inventory is complete. It must cover all receipt rules.
        obligations=w._list(row["obligations"],1,96)
        rule_ids=[r["id"] for r in c["rules"]]
        seen=[]
        for o in obligations:
            w._keys(o,("kind","label","rule_id","anchors"))
            if o["kind"] not in ("material","qualifier"):
                w._fail("obligation kind")
            w._text(o["label"],500)
            if o["rule_id"] is not None:
                if o["kind"]!="material" or o["rule_id"] not in rule_ids or o["rule_id"] in seen:
                    w._fail("rule mapping")
                seen.append(o["rule_id"])
            for a in w._list(o["anchors"],1,12):
                w._keys(a,("index","start","end"))
                e=locs[w._int(a["index"],0,len(locs)-1)]
                lo=w._int(a["start"],e["local_start"],e["local_end"]-1)
                w._int(a["end"],lo+1,e["local_end"])
        if set(seen)!=set(rule_ids):
            w._fail("missing rule anchor")
    return p

def verify_annex(env, receipt, raw_receipt, trust, *, at=None):
    """Caller must authenticate receipt and replay first; this checks annex only."""
    p,raw,sig=read_envelope(env)
    at=datetime.now(timezone.utc) if at is None else w._time(at)
    stamp=w._time(p["issued_at"])
    if stamp>at:
        w._fail("future annex")
    w._trusted_key(trust,p,at,stamp).verify(sig,DOMAIN+raw)
    return validate(p,receipt,raw_receipt)

def check_annex(env, receipt_env, trust, *, at=None):
    """Public CLI-facing gate; no status or actual article assertion is made."""
    core=w.verify_receipt(receipt_env,trust,at=at)
    if core["signature"]!="PASS" or core["structure"]!="PASS" or core["formal"] not in ("PASS","NOT_APPLICABLE"):
        return {"evidence":"NOT_CHECKED","reason":"receipt verification failed"}
    if env is None:
        return {"evidence":"NOT_PROVIDED"}
    try:
        p,raw,_=w._read_envelope(receipt_env)
        a=verify_annex(env,p,raw,trust,at=at)
        n=sum(len(c["spans"]) for c in a["claims"])
        m=sum(s["excerpt"] is not None for c in a["claims"] for s in c["spans"])
        return {"evidence":"PASS","locators":n,"excerpts":m,"reason":"authenticated declared mappings only; not source authenticity or semantic completeness"}
    except (ValueError,TypeError,KeyError,InvalidSignature,RecursionError,OverflowError):
        return {"evidence":"FAIL","reason":"annex invalid or untrusted"}
