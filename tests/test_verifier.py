"""Portable receipt and status contract: independent adversarial replays."""
import base64
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import verifier as r


NOW = datetime(2026, 12, 20, 4, 0, tzinfo=timezone.utc)
END = NOW + timedelta(minutes=10)


def b64(b):
    return base64.b64encode(b).decode("ascii")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def signed(payload, key, *, raw=None):
    """Test-only signer; credentials are generated ephemerally in process memory."""
    if raw is None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    domains = {r.SCHEMA: b"AGT-PORTABLE-RECEIPT-v1\0",
               r.STATUS_SCHEMA: b"AGT-PORTABLE-STATUS-v1\0"}
    return {"algorithm":"Ed25519", "payload":b64(raw),
            "signature":b64(key.sign(domains[payload["schema"]] + raw))}


def make_fixture(*, demo=False, structured=True):
    """Synthetic specimen only. No source is asserted to be real."""
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    trust = {"issuer_id":"synthetic-test-issuer", "kid":sha(pub),
             "algorithm":"Ed25519", "demo":demo,"public_key":b64(pub),
             "not_before":None,"not_after":None,"revoked":False}
    draft = {"title":"架空😀𠮷検証テスト", "paragraphs":["条件Aと条件Bを両方満たす。"]}
    ast = {"op":"AND","args":[{"atom":"p1"},{"atom":"p2"}]}
    url = "https://example.org/synthetic"
    stamp = NOW.isoformat()
    digest = sha(b"SYNTHETIC: both A and B.")
    claim = {"id":"c3","index":1,"start":0,"end":len(draft["paragraphs"][0]),
             "quote":draft["paragraphs"][0], "kind":"factual", "track":"structured_required" if structured else "evidence_editorial",
             "model_verdict":"PASS" if structured else None,"equivalence_verdict":"PASS" if structured else None,
             "process_verdict":"PASS","conditions":["限定条件の確認"],"unconfirmed":["自然言語の完全性は保証外"],
             "evidence":[{"source_id":"s1","url":url,"sha256":digest,"local_start":1,"local_end":19,"page":None}],
             "rules":[{"id":"r1","reference_ast":ast,"candidate_ast":deepcopy(ast),
                       "atom_labels":{"p1":"条件A","p2":"条件B"},
                       "scope":dict(subject="架空の規則",time="2026年",modality="義務",exceptions="例外なし",metric="対象条件"),
                       "model_verdict":"PASS","equivalence_verdict":"PASS","process_verdict":"PASS"}] if structured else []}
    headlines = [dict(claim,id=f"c{i}",index=0,start=lo,end=hi,quote=draft["title"][lo:hi],
                      kind="nonclaim",track="nonclaim",model_verdict=None,equivalence_verdict=None,
                      conditions=[],unconfirmed=[],evidence=[],rules=[])
                 for i,lo,hi in [(1,0,3),(2,3,len(draft["title"]))]]
    payload = {"schema":r.SCHEMA,"spec_version":r.SPEC_VERSION,"model_version":r.MODEL_VERSION,
               "algorithm":"Ed25519","issuer_id":trust["issuer_id"],"kid":trust["kid"],"demo":demo,
               "verdict":"PASS","article_id":"synthetic-article","receipt_id":"synthetic-receipt",
               "article":draft,"article_sha256":r.article_sha256(draft),"context_generation":1,
               "verifier_version":"synthetic-issuer-1","verified_at":stamp,"approved_at":stamp,"issued_at":stamp,
               "scope":"合成標本の限定モデル検証（実在記事ではない）","limitations":r.LIMITATIONS,
               "sources":[{"id":"s1","url":url,"title":"架空資料","sha256":digest,
                          "retrieved_at":stamp,"active":True}],
               "claims":[*headlines,claim]}
    return draft, payload, key, trust


def signed_status(envelope, key, *, state="ACTIVE",sequence=1,start=NOW,end=END):
    receipt = r.decode_envelope(envelope)
    p = {k:receipt[k] for k in ("schema","spec_version","algorithm","issuer_id","kid","demo","article_id","receipt_id")}
    p.update(schema=r.STATUS_SCHEMA,receipt_sha256=sha(base64.b64decode(envelope["payload"])),
             state=state,sequence=sequence,as_of=start.isoformat(),valid_until=end.isoformat(),reason="SYNTHETIC")
    return signed(p,key)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.draft,self.payload,self.key,trust = make_fixture()
        self.trust = [trust]
        self.env = signed(self.payload,self.key)
        self.status = self.state()

    def state(self, *, envelope=None,state="ACTIVE",sequence=1,start=NOW,end=END):
        return signed_status(envelope or self.env,self.key,state=state,sequence=sequence,start=start,end=end)

    def verify(self, **kwargs):
        params = dict(envelope=self.env,trust=self.trust,article=self.draft,status=self.status,at=NOW)
        params.update(kwargs)
        return r.verify_receipt(**params)

    def resig(self, mutate, *, status=False):
        payload = r.decode_envelope(self.status if status else self.env)
        mutate(payload)
        return signed(payload,self.key)

    def test_live_valid_and_preconditions(self):
        out = self.verify()
        self.assertEqual([out[k] for k in ("signature","structure","formal","article","status")],
                         ["PASS","PASS","PASS","MATCH","ACTIVE"])
        self.assertTrue(out["publication_valid"])
        self.assertFalse(out["demo"])
        self.assertEqual(out["formal_rules"],1)
        q = self.verify(article=None)
        self.assertFalse(q["publication_valid"]); self.assertEqual(q["article"],"UNKNOWN")
        q = self.verify(status=None)
        self.assertFalse(q["publication_valid"]); self.assertEqual(q["status"],"UNKNOWN")

    def test_demo_and_nonstructured(self):
        for demo in (True,False):
            draft,payload,key,trust = make_fixture(demo=demo,structured=False)
            env = signed(payload,key)
            status = signed_status(env,key)
            out = r.verify_receipt(env,[trust],article=draft,status=status,at=NOW)
            self.assertEqual(out["formal"],"NOT_APPLICABLE")
            self.assertEqual(out["publication_valid"],not demo)
        # A live trust entry cannot be reused for a demo key purpose.
        trust["demo"] = True
        self.assertEqual(r.verify_receipt(env,[trust],article=draft,status=status,at=NOW)["signature"],"FAIL")

    def test_multiple_rules_and_unicode_codepoint_partition(self):
        def extend(p):
            c = p["claims"][-1]
            c["rules"].append(dict(deepcopy(c["rules"][0]),id="r2"))
            c.update(model_verdict=None,equivalence_verdict=None)
        env = self.resig(extend)
        out = self.verify(envelope=env,status=self.state(envelope=env))
        self.assertTrue(out["publication_valid"])
        self.assertEqual(out["formal_rules"],2)
        # A single claim summary of PASS must not misrepresent multiple rules.
        self.assertEqual(self.verify(envelope=self.resig(lambda p:(extend(p), p["claims"][-1].update(model_verdict="PASS"))))["structure"],"FAIL")
        # A producer must not count supplementary code points as UTF-16 units.
        self.assertEqual(self.verify(envelope=self.resig(lambda p:p["claims"][0].update(end=4)))["structure"],"FAIL")

    def test_article_framing_unicode_and_mismatch(self):
        self.assertNotEqual(r.article_sha256({"title":"A","paragraphs":["B\n\nC"]}),
                            r.article_sha256({"title":"A","paragraphs":["B","C"]}))
        self.assertNotEqual(r.article_sha256({"title":"é","paragraphs":["作業"]}),
                            r.article_sha256({"title":"e\u0301","paragraphs":["作業"]}))
        self.assertNotEqual(r.article_sha256({"title":"A","paragraphs":["B C"]}),
                            r.article_sha256({"title":"A","paragraphs":["B  C"]}))
        d = deepcopy(self.draft); d["title"] = d["title"].replace("😀","😃")
        out = self.verify(article=d)
        self.assertFalse(out["publication_valid"]); self.assertEqual(out["article"],"MISMATCH")

    def test_key_and_signature_fail(self):
        for trust in ([],[make_fixture()[3]],
                      [dict(self.trust[0],revoked=True)],
                      [dict(self.trust[0],not_after=NOW.isoformat())],
                      [dict(self.trust[0],not_before=END.isoformat())],[self.trust[0],self.trust[0]],
                      [dict(self.trust[0],public_key=make_fixture()[3]["public_key"])]):
            with self.subTest(trust=trust):
                self.assertEqual(self.verify(trust=trust)["signature"],"FAIL")
        env = deepcopy(self.env); env["algorithm"]="none"
        self.assertFalse(self.verify(envelope=env)["publication_valid"])
        env = deepcopy(self.env); env["signature"]=b64(bytes(64))
        self.assertEqual(self.verify(envelope=env)["signature"],"FAIL")
        env = deepcopy(self.env); env["payload"] = self.status["payload"]
        self.assertEqual(self.verify(envelope=env)["signature"],"FAIL")
        env = deepcopy(self.env); env["signature"] += "\n"
        self.assertEqual(self.verify(envelope=env)["signature"],"FAIL")
        env = deepcopy(self.env); raw = base64.b64decode(env["payload"])
        env["signature"] = b64(self.key.sign(b"AGT-PORTABLE-STATUS-v1\0" + raw))
        self.assertEqual(self.verify(envelope=env)["signature"],"FAIL")
        env = deepcopy(self.env); raw = base64.b64decode(env["payload"])
        env["payload"] = b64(raw + b" ")
        self.assertEqual(self.verify(envelope=env)["signature"],"FAIL")

    def test_status_revoke_stale_floor_swapped(self):
        for state in ("REVOKED","REVIEW_REQUIRED","SUPERSEDED"):
            with self.subTest(state=state):
                out = self.verify(status=self.state(state=state,sequence=2))
                self.assertFalse(out["publication_valid"]); self.assertEqual(out["status"],state)
        for override in (dict(at=END),dict(min_sequence=2),dict(status=self.env),
                         dict(status=self.state(envelope=self.resig(lambda p:p.update(receipt_id="other")))),
                         dict(status=self.resig(lambda p:p.update(receipt_sha256="b"*64),status=True)),
                         dict(status=self.resig(lambda p:p.update(as_of=END.isoformat()),status=True))):
            with self.subTest(override=override.keys()):
                q = self.verify(**override)
                self.assertEqual(q["status"],"UNKNOWN"); self.assertFalse(q["publication_valid"])
        self.assertEqual(self.verify(status=self.state(state="REVOKED"),at=END)["status"],"UNKNOWN")
        self.assertTrue(self.verify(status=self.state(sequence=2),min_sequence=2)["publication_valid"])
        self.assertFalse(self.verify(status=self.state(sequence=2),min_sequence=3)["publication_valid"])

    def test_status_bad_signature_freshness_and_sequence_type(self):
        for state,seq,start,end in (("NONE",1,NOW,END),("ACTIVE",True,NOW,END),
                                    ("ACTIVE",1,NOW,NOW),("ACTIVE",1,NOW,NOW+timedelta(days=2)),
                                    ("ACTIVE",1,NOW-timedelta(minutes=1),END)):
            with self.subTest(state=state,seq=seq):
                self.assertEqual(self.verify(status=self.state(state=state,sequence=seq,start=start,end=end))["status"],"UNKNOWN")
        env = deepcopy(self.status);env["signature"]=b64(bytes(64))
        self.assertEqual(self.verify(status=env)["status"],"UNKNOWN")

    def test_signed_and_or_lie_rejected(self):
        def change(p):
            p["claims"][-1]["rules"][0]["candidate_ast"]["op"]="OR"
        out = self.verify(envelope=self.resig(change))
        self.assertEqual(out["signature"],"PASS")
        self.assertEqual(out["structure"],"PASS")
        self.assertEqual(out["formal"],"FAIL")
        self.assertFalse(out["publication_valid"])
        # Nonempty-world condition: equivalence of identical contradictions
        # doesn't establish a conditional PASS.
        def contradiction(p):
            rr = p["claims"][-1]["rules"][0]
            ast = {"op":"AND","args":[{"atom":"p1"},{"op":"NOT","arg":{"atom":"p1"}}]}
            rr.update(reference_ast=ast,candidate_ast=ast,atom_labels={"p1":"条件A"})
        self.assertEqual(self.verify(envelope=self.resig(contradiction))["formal"],"FAIL")

    def test_signed_schema_and_claim_abnormalities(self):
        changes = [
            lambda p:p.update(spec_version="future"),
            lambda p:p.update(model_version="other"),
            lambda p:p.update(scope="unexpected\x7fcontrol"),
            lambda p:p.update(scope="unexpected\rnewline"),
            lambda p:p.update(verdict="HOLD"),
            lambda p:p.update(article_sha256="0"*64),
            lambda p:p.update(approved_at=END.isoformat()),
            lambda p:p["claims"].pop(0),
            lambda p:p["claims"][-1].update(quote="不一致"),
            lambda p:p["claims"][-1].update(start=1),
            lambda p:p["claims"][-1].update(evidence=[]),
            lambda p:p["claims"][-1]["evidence"][0].update(sha256="b"*64),
            lambda p:p["sources"][0].update(active=False),
            lambda p:p["claims"][-1].update(rules=[]),
            lambda p:p["claims"][-1].update(model_verdict=None),
            lambda p:p["claims"][-1]["rules"][0].update(model_verdict="INCONSISTENT"),
            lambda p:p["claims"][-1]["rules"][0].update(atom_labels={"p1":"A"}),
            lambda p:p["claims"][-1]["rules"][0].update(candidate_ast={"op":"BAD"}),
            lambda p:p["claims"][-1]["rules"][0].update(unexpected_field="invalid"),
            lambda p:p["sources"][0].update(url="http://example.org"),
            lambda p:p["claims"][-1]["rules"][0].update(candidate_ast={"atom":"p3"}),
            lambda p:p["claims"][-1]["rules"][0].update(reference_ast={"atom":"p2"},candidate_ast={"atom":"p2"},atom_labels={"p2":"B"}),
            lambda p:p["claims"][-1]["rules"][0]["atom_labels"].update(p2="条件A"),
            lambda p:p["claims"][-1]["rules"][0]["scope"].update(metric="未知",time="不明"),
        ]
        for change in changes:
            with self.subTest(change=changes.index(change)):
                out = self.verify(envelope=self.resig(change))
                self.assertFalse(out["publication_valid"])
                self.assertEqual(out["structure"],"FAIL")
                self.assertEqual(out["signature"],"PASS")

    def test_replay_budget_is_global(self):
        def inflate(p):
            rr = p["claims"][-1]["rules"][0]
            # 12 atom leaves used repeatedly in one large expression.
            ids = ["p"+str(i) for i in range(1,13)]
            ast={"op":"AND","args":[{"atom":ids[i%12]} for i in range(120)]}
            rr.update(reference_ast=ast,candidate_ast=ast,atom_labels={i:i for i in ids})
            rules=[dict(deepcopy(rr),id="r"+str(i)) for i in range(1,10)]
            p["claims"][-1].update(rules=rules,model_verdict=None,equivalence_verdict=None)
        self.assertEqual(self.verify(envelope=self.resig(inflate))["structure"],"FAIL")

    def test_strict_wire_json_and_signed_duplicate_payload_fields(self):
        for raw in (b'{"x":1,"x":2}',b'{"x":NaN}',b'{"x":1.0}',b'{"x":"\\ud800"}',
                    b'['*70+b'0'+b']'*70,b'{} '*int(r.MAX_WIRE_BYTES/2)):
            with self.subTest(sample=raw[:30]):
                with self.assertRaises(r.ReceiptError): r.strict_json(raw)
        raw = base64.b64decode(self.env["payload"])
        raw = raw[:-1]+b',"demo":false}'
        env = signed(self.payload,self.key,raw=raw)
        self.assertFalse(self.verify(envelope=env)["publication_valid"])
        # Alternate serialization of exactly signed bytes is valid when signed
        # over those bytes; verifier never reserializes payload for signature.
        payload = r.decode_envelope(self.env)
        raw = json.dumps(payload,indent=2,ensure_ascii=True).encode()
        env = signed(self.payload,self.key,raw=raw)
        self.assertEqual(self.verify(envelope=env)["formal"],"PASS")
        # State originally signed for a different payload's exact bytes fails.
        self.assertEqual(self.verify(envelope=env)["status"],"UNKNOWN")

    def test_cli_exact_byte_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            for name,obj in (("receipt",self.env),("status",self.status),("trust",self.trust),("article",self.draft)):
                (directory/(name+".json")).write_text(json.dumps(obj,ensure_ascii=False),encoding="utf-8")
            proc=subprocess.run([sys.executable,str(Path(r.__file__).resolve()),str(directory/"receipt.json"),
                                 "--trust",str(directory/"trust.json"),"--article",str(directory/"article.json"),
                                 "--status",str(directory/"status.json"),"--at",NOW.isoformat()],
                                capture_output=True,text=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["publication_valid"])
            # Operator-facing wrapper must preserve the live core verdict exactly.
            wrapped=subprocess.run([sys.executable,str(Path(r.__file__).resolve().with_name("check.py")),
                                    str(directory/"receipt.json"),"--trust",str(directory/"trust.json"),
                                    "--article",str(directory/"article.json"),"--status",str(directory/"status.json"),
                                    "--at",NOW.isoformat()],capture_output=True,text=True,timeout=20)
            self.assertEqual(wrapped.returncode,proc.returncode,wrapped.stderr)
            self.assertEqual(json.loads(wrapped.stdout),json.loads(proc.stdout))


class StaticExampleTests(unittest.TestCase):
    def test_cli_static_examples(self):
        root = Path(r.__file__).resolve().parent
        for label in ("demo", "mutant"):
            args = [sys.executable, "verifier.py", f"examples/{label}_receipt.json",
                    "--trust", "examples/demo_trust.json", "--article", "examples/demo_article.json",
                    "--status", f"examples/{label}_status.json", "--at", NOW.isoformat()]
            result = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1, result.stderr)
            out = json.loads(result.stdout)
            self.assertEqual(out["signature"], "PASS")
            self.assertEqual(out["structure"], "PASS")
            self.assertEqual(out["formal"], "PASS" if label=="demo" else "FAIL")
            self.assertEqual(out["article"], "MATCH" if label=="demo" else "UNKNOWN")
            self.assertEqual(out["status"], "ACTIVE" if label=="demo" else "UNKNOWN")
            self.assertFalse(out["publication_valid"])
            self.assertTrue(out["demo"])
            if label == "demo":
                args[-1] = END.isoformat()
                stale = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=20)
                self.assertEqual(stale.returncode, 1)
                self.assertEqual(json.loads(stale.stdout)["status"], "UNKNOWN")

    def test_operator_cli_option_errors_and_equivalence(self):
        root = Path(r.__file__).resolve().parent
        base = ["examples/demo_receipt.json", "--trust", "examples/demo_trust.json",
                "--article", "examples/demo_article.json", "--status", "examples/demo_status.json"]
        for option, value in (
            ("--at", "not-a-time"), ("--at", "2026-02-30T00:00:00Z"),
            ("--at", "2026-12-20T13:00:00+09:00"), ("--at", "2026-12-20T04:00:00"),
            ("--min-sequence", "0"), ("--min-sequence", "-1"),
            ("--min-sequence", str(2**53)), ("--min-sequence", "bad"),
        ):
            with self.subTest(option=option,value=value):
                cp = subprocess.run([sys.executable,"check.py",*base,option,value],cwd=root,
                                    capture_output=True,text=True,timeout=20)
                self.assertEqual(cp.returncode,2,cp.stderr)
                self.assertEqual(cp.stdout,"")
                self.assertIn(option,cp.stderr)
        for floor in ("1",str(2**53-1)):
            args = [*base,"--at",NOW.isoformat(),"--min-sequence",floor]
            a,b = (subprocess.run([sys.executable,entry,*args],cwd=root,capture_output=True,
                                  text=True,timeout=20) for entry in ("check.py","verifier.py"))
            self.assertEqual(a.returncode,b.returncode)
            self.assertEqual(json.loads(a.stdout),json.loads(b.stdout))

    def test_documented_shared_contract_and_limitations(self):
        root=Path(r.__file__).resolve().parent
        readme=(root/"README.md").read_text(encoding="utf-8")
        self.assertIn("> "+r.LIMITATIONS+"\n",readme)
        for name in ("verifier.py","formal_model.py","SPEC.md"):
            self.assertIn(sha((root/name).read_bytes()),readme)
        self.assertIn("cryptography==50.0.0",(root/"requirements.txt").read_text())

    def test_node_independent_signature_and_article_framing(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js unavailable; required for cross-language development test")
        root = Path(r.__file__).resolve().parent
        # Independent Node standard crypto, not a port/import of the verifier.
        # Verifies both fixture signature pairs including the signed semantic mutant.
        code = r"""
const fs = require("node:fs"), c = require("node:crypto"), assert = require("node:assert/strict");
const read = f => JSON.parse(fs.readFileSync("examples/" + f + ".json", "utf8"));
const sha = b => c.createHash("sha256").update(b).digest("hex");
const trust = read("demo_trust")[0], article = read("demo_article");
const pub = Buffer.from(trust.public_key, "base64");
assert.equal(sha(pub), trust.kid);
const key = c.createPublicKey({key: Buffer.concat([Buffer.from("302a300506032b6570032100","hex"), pub]),
                               format:"der", type:"spki"});
const d1 = Buffer.from("AGT-PORTABLE-RECEIPT-v1\x00"), d2 = Buffer.from("AGT-PORTABLE-STATUS-v1\x00");
const frame = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const fields = [article.title, ...article.paragraphs].map(s => Buffer.from(s, "utf8"));
const articleDigest = sha(Buffer.concat([Buffer.from("AGT-ARTICLE-v1\x00"),frame(fields.length),
                                         ...fields.flatMap(b => [frame(b.length),b])]));
for (const name of ["demo", "mutant"]) {
  const re = read(name+"_receipt"), st = read(name+"_status");
  function open(env, d, bad) {
    const bytes = Buffer.from(env.payload, "base64"), sig = Buffer.from(env.signature, "base64");
    assert.equal(c.verify(null, Buffer.concat([d,bytes]), key, sig), true);
    assert.equal(c.verify(null, Buffer.concat([bad,bytes]), key, sig), false);
    return JSON.parse(bytes.toString("utf8"));
  }
  const receipt = open(re,d1,d2), status = open(st,d2,d1);
  assert.equal(receipt.article_sha256, articleDigest);
  assert.deepEqual(receipt.article, article);
  assert.equal(status.receipt_sha256, sha(Buffer.from(re.payload,"base64")));
  assert.equal(status.receipt_id, receipt.receipt_id);
  assert.equal(receipt.demo, true);
  assert.equal(receipt.claims.at(-1).rules[0].candidate_ast.op, name==="demo" ? "AND" : "OR");
  for (const claim of receipt.claims) {
    const field = [article.title, ...article.paragraphs][claim.index];
    assert.equal(claim.quote, Array.from(field).slice(claim.start,claim.end).join(""));
  }
  assert.notEqual(receipt.claims[0].quote, article.title.slice(0,3)); // UTF-16 bug demonstration
}
"""
        # A raw Python string gives JS the literal escape sequence; JS creates the NUL.
        proc = subprocess.run([node, "-e", code], cwd=root, capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode,0,proc.stdout+proc.stderr)

if __name__ == "__main__":
    unittest.main()
