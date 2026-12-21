"""Cross-runtime/browser conformance with temporary keys and synthetic sources."""
import base64
import copy
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest
import threading
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from unittest.mock import patch

import evidence as ev
import verifier as w
from formal_model import check_rule, evaluate_claim
from test_verifier import make_fixture, signed, signed_status, NOW, END, b64, sha

ROOT=Path(__file__).resolve().parents[1]
def wire(x):
    return json.dumps(x,ensure_ascii=False,separators=(",",":")).encode()

def annex_payload(p, receipt):
    expr="原典😀本文を正確に保存した架空の資料です"[:18]
    assert len(expr)==18
    return {"schema":ev.SCHEMA,"algorithm":w.ALGORITHM,
            **{k:p[k] for k in ("issuer_id","kid","demo","article_id","receipt_id")},
            "receipt_sha256":sha(base64.b64decode(receipt["payload"])),"issued_at":p["issued_at"],
            "article_url":"https://example.org/article",
            "claims":[{"id":"c3","spans":[{"digest":sha(expr.encode()),"excerpt":expr}],
                       "obligations":[{"kind":"material","label":"架空条件","rule_id":"r1" if p["claims"][-1]["rules"] else None,
                                       "anchors":[{"index":0,"start":1,"end":19}]}]}]}

def annex_sign(p,key):
    b=wire(p)
    return {"algorithm":w.ALGORITHM,"payload":b64(b),"signature":b64(key.sign(ev.DOMAIN+b))}

def node_cases(cases):
    runner=r"""
const R=require('./reader.js'), fs=require('fs');
const cases=JSON.parse(fs.readFileSync(0,'utf8'));
(async()=>{let out=[];for(const c of cases){
 const args={...c};for(const k of ['receipt','trust','status','evidence']) if(args[k]) args[k]=Buffer.from(args[k],'base64');
 out.push((await R.verify(args)).result);
}console.log(JSON.stringify(out));})().catch(e=>{console.error(e);process.exit(1)})
"""
    cp=subprocess.run(["node","-e",runner],input=wire(cases),capture_output=True,cwd=ROOT,timeout=75)
    if cp.returncode:
        raise AssertionError(cp.stderr.decode())
    return json.loads(cp.stdout)

class ReaderTests(unittest.TestCase):
    def test_python_js_signed_and_adversarial_parity(self):
        draft,p,key,trust=make_fixture();receipt=signed(p,key);status=signed_status(receipt,key)
        annex=annex_payload(p,receipt)
        good=annex_sign(annex,key)
        cases=[];expected=[]
        def add(name,rec=receipt,t=[trust],article=draft,stat=status,side=good,at=NOW,min_seq=None):
            # Preserve exact incoming bytes, including malformed JSON.
            def raw(x):return x if isinstance(x,bytes) else wire(x)
            a={"receipt":b64(raw(rec)),"trust":b64(raw(t)),"article":article,
               "status":b64(raw(stat)) if stat is not None else None,
               "evidence":b64(raw(side)) if side is not None else None,"at":at.isoformat(),"min":min_seq}
            cases.append(a)
            try:
                # Python CLI also rejects malformed outer and trust files.
                rr=w.strict_json(raw(rec));tt=w.strict_json(raw(t))
                ss=w.strict_json(raw(stat)) if stat is not None else None
                aa=w.strict_json(raw(side)) if side is not None else None
                out=w.verify_receipt(rr,tt,article=article,status=ss,at=at,min_sequence=min_seq)
                out["evidence"]=ev.check_annex(aa,rr,tt,at=at)["evidence"]
            except (ValueError,TypeError):
                out={"signature":"FAIL","publication_valid":False}
            expected.append((name,out))
        add("live")
        add("article absent",article=None)
        add("article change",article=dict(draft,title=draft["title"]+"改"))
        add("no status",stat=None)
        add("stale",at=END)
        add("rollback floor",min_seq=2)
        add("revoked",stat=signed_status(receipt,key,state="REVOKED",sequence=2))
        add("no annex",side=None)
        add("wrong trust",t=[dict(trust,revoked=True)])
        add("duplicate trust",t=[trust,trust])
        add("future key",t=[dict(trust,not_before=(NOW+timedelta(seconds=1)).isoformat())])
        add("expired key",t=[dict(trust,not_after=NOW.isoformat())])
        add("invalid signature",rec=dict(receipt,signature=b64(bytes(64))))
        add("duplicate outer",rec=wire(receipt).replace(b'{',b'{"algorithm":"Ed25519",',1))
        add("noncanonical b64",rec=dict(receipt,payload=receipt["payload"]+"\n"))
        for name,mutate in [
          ("signature of AND->OR",lambda x:x["claims"][-1]["rules"][0]["candidate_ast"].update(op="OR")),
          ("missing claim",lambda x:x["claims"].pop(0)),
          ("wrong codepoint offset",lambda x:x["claims"][1].update(start=4)),
          ("source reference",lambda x:x["claims"][-1]["evidence"][0].update(source_id="s9")),
          ("unknown rule scope",lambda x:x["claims"][-1]["rules"][0]["scope"].update(time="unknown")),
          ("unsafe source URL",lambda x:x["sources"][0].update(url="https://127.0.0.1/x")),
          ("non-Boolean demo",lambda x:x.update(demo=1)),
          ("rule false empty",lambda x:x["claims"][-1]["rules"][0].update(reference_ast={"op":"AND","args":[{"atom":"p1"},{"op":"NOT","arg":{"atom":"p1"}}]},candidate_ast={"op":"AND","args":[{"atom":"p1"},{"op":"NOT","arg":{"atom":"p1"}}]},atom_labels={"p1":"A"})),
        ]:
            z=copy.deepcopy(p);mutate(z);rec=signed(z,key);add(name,rec=rec,stat=signed_status(rec,key),side=None)
        for name,mutate in [
          ("wrong receipt",lambda x:x.update(receipt_sha256="0"*64)),
          ("missing claim",lambda x:x["claims"].clear()),
          ("missing span",lambda x:x["claims"][0]["spans"].clear()),
          ("missing rule",lambda x:x["claims"][0]["obligations"][0].update(rule_id=None)),
          ("anchor outside",lambda x:x["claims"][0]["obligations"][0]["anchors"][0].update(end=20)),
          ("altered excerpt",lambda x:x["claims"][0]["spans"][0].update(excerpt="X"*18)),
          ("future annex",lambda x:x.update(issued_at=(NOW+timedelta(seconds=1)).isoformat())),
          ("withhold excerpt",lambda x:x["claims"][0]["spans"][0].update(excerpt=None)),
        ]:
            z=copy.deepcopy(annex);mutate(z);add(name,side=annex_sign(z,key))
        add("bad annex sig",side=dict(good,signature=b64(bytes(64))))
        for name,raw in [("duplicate signed key",wire(p).replace(b'{',b'{"schema":"agt-portable-receipt-v1",',1)),
                         ("float signed",wire(p).replace(b'"context_generation":1',b'"context_generation":1.0')),
                         ("surrogate signed",wire(p).replace(b'"verifier_version":"synthetic-issuer-1"',b'"verifier_version":"\\ud800"')),
                         ("BOM",b"\xef\xbb\xbf"+wire(p))]:
            rec=signed(p,key,raw=raw);add(name,rec=rec,stat=None,side=None)
        # Mixed structure/no formal rules and two-rule cases.
        d,p2,k2,t2=make_fixture(structured=False);r2=signed(p2,k2);add("no formal",rec=r2,t=[t2],article=d,stat=signed_status(r2,k2),side=annex_sign(annex_payload(p2,r2),k2))
        z=copy.deepcopy(p);c=z["claims"][-1];c["rules"].append(copy.deepcopy(c["rules"][0]));c["rules"][1]["id"]="r2";c["model_verdict"]=c["equivalence_verdict"]=None;rec=signed(z,key)
        a=annex_payload(z,rec);a["claims"][0]["obligations"].append(dict(a["claims"][0]["obligations"][0],rule_id="r2"))
        add("two rules",rec=rec,stat=signed_status(rec,key),side=annex_sign(a,key))
        outs=node_cases(cases)
        for (name,exp),got in zip(expected,outs):
            with self.subTest(name=name):
                for k in ("signature","structure","formal","article","status","publication_valid","evidence"):
                    if k in exp:self.assertEqual(got[k],exp[k],(name,k,exp,got))
        self.assertEqual(len(outs),len(cases))
        print("Browser/CLI signed input differential cases:",len(cases))

    def test_finite_replay_differential(self):
        rand=random.Random(177);rules=[]
        def formula(d):
            if not d or rand.randrange(3)==0:return {"atom":"p"+str(rand.randrange(1,4))}
            op=rand.choice(["AND","OR","NOT"])
            return {"op":op,"arg":formula(d-1)} if op=="NOT" else {"op":op,"args":[formula(d-1),formula(d-1)]}
        for _ in range(1000):
            a,b=formula(3),formula(3)
            rules.append({"reference_ast":a,"candidate_ast":b,"atom_labels":{"p1":"A","p2":"B","p3":"C"}})
        cp=subprocess.run(["node","-e","const R=require('./reader.js');let x=JSON.parse(require('fs').readFileSync(0,'utf8'));console.log(JSON.stringify(x.map(R.replay)))"],
                          input=wire(rules),capture_output=True,cwd=ROOT,timeout=40,check=True)
        for r,got in zip(rules,json.loads(cp.stdout)):
            a,b=r["reference_ast"],r["candidate_ast"]
            self.assertEqual(got,{"equivalence":check_rule(a,b)["verdict"],"verdict":evaluate_claim(b,evidence=[a])["verdict"]})
        print("Browser/Python finite rule cases:",len(rules))

    def test_reader_ui_in_node_dom_harness(self):
        """Exercise actual UI handlers with a minimal DOM adapter; not a rendering test."""
        from datetime import datetime,timezone
        d,p,key,trust=make_fixture()
        instant=datetime.now(timezone.utc)-timedelta(seconds=2)
        for k in ("verified_at","approved_at","issued_at"):p[k]=instant.isoformat()
        for s in p["sources"]:s["retrieved_at"]=instant.isoformat()
        p["receipt_id"]="a"*32
        receipt=signed(p,key);st=signed_status(receipt,key,start=instant,end=instant+timedelta(minutes=5))
        annex=annex_sign(annex_payload(p,receipt),key)
        data={n:b64(wire(x)) for n,x in [("receipt",receipt),("status",st),("evidence",annex),("trust",[trust])]}
        js=r"""
const vm=require('node:vm'),fs=require('node:fs'),A=require('node:assert/strict');
const packet=JSON.parse(fs.readFileSync(0,'utf8'));
class Node {
 constructor(tag){this.tag=tag;this.children=[];this.textContent='';this.value='';this.checked=false;this.files=[];this.hidden=false}
 append(...xs){this.children.push(...xs)}replaceChildren(...xs){this.children=xs}prepend(...xs){this.children.unshift(...xs)}
 addEventListener(k,v){this['on'+k]=v}select(){}
}
const elements=new Map(),get=id=>{if(!elements.has(id))elements.set(id,new Node('div'));return elements.get(id)};
const doc={getElementById:get,createElement:tag=>new Node(tag),addEventListener(){}};
const requests=[],saved=new Map();let copied='';
const context=vm.createContext({document:doc,location:{pathname:'/verify/reader.html',search:'?rid='+ 'a'.repeat(32)},URL,URLSearchParams,TextEncoder,TextDecoder,Uint8Array,DataView,crypto:globalThis.crypto,atob,btoa,Date,AbortSignal,Response,console,localStorage:{getItem:k=>saved.get(k),setItem:(k,v)=>saved.set(k,v)},navigator:{clipboard:{writeText:async t=>{copied=t}}},setTimeout:()=>0,clearTimeout:()=>{},fetch:async (path,opts)=>{requests.push(path);A.equal(opts.credentials,'omit');A.equal(opts.redirect,'error');const key=path.split('/').pop().replace('.json','');A.ok(['receipt','status','evidence'].includes(key));return new Response(Buffer.from(packet.data[key],'base64'))}});
vm.runInContext(fs.readFileSync('reader.js','utf8'),context);
(async()=>{
 const trust=Buffer.from(packet.data.trust,'base64');
 get('trust').files=[{size:trust.length,arrayBuffer:async()=>trust.buffer.slice(trust.byteOffset,trust.byteOffset+trust.byteLength)}];
 get('trust-confirm').checked=true;
 await get('verify').onclick();
 let out=JSON.parse(get('raw-result').textContent);
 A.equal(out.evidence,'PASS');A.equal(out.article,'UNKNOWN');A.equal(out.publication_valid,false);
 get('title').value=packet.article.title;get('body').value=packet.article.paragraphs.join('\n\n');
 await get('compare').onclick();
 out=JSON.parse(get('raw-result').textContent);A.equal(out.publication_valid,true);
 get('title').value='変更';get('title').oninput();
 A.equal(JSON.parse(get('raw-result').textContent).publication_valid,false);
 await get('compare').onclick();A.equal(JSON.parse(get('raw-result').textContent).article,'MISMATCH');
 await get('copy-all').onclick();A.ok(copied.includes('原典')&&copied.includes('a'.repeat(32)));
 await get('copy-objection').onclick();A.ok(copied.includes('主張ID'));
 A.equal(requests.length,9);A.ok(requests.every(r=>r.startsWith('a'.repeat(32)+'/')));
 console.log('Online reader handler flow PASS (DOM adapter; no external requests)');
})().catch(e=>{console.error(e);process.exit(1)})
"""
        cp=subprocess.run(["node","-e",js],cwd=ROOT,input=wire({"data":data,"article":d}),capture_output=True,timeout=30)
        self.assertEqual(cp.returncode,0,cp.stderr.decode())
        print(cp.stdout.decode().strip())

    def test_browser_desktop_mobile(self):
        from playwright.sync_api import sync_playwright
        from datetime import datetime,timezone
        d,p,key,trust=make_fixture()
        instant=datetime.now(timezone.utc)-timedelta(seconds=2)
        for k in ("verified_at","approved_at","issued_at"):p[k]=instant.isoformat()
        for s in p["sources"]:s["retrieved_at"]=instant.isoformat()
        receipt=signed(p,key);st=signed_status(receipt,key,start=instant,end=instant+timedelta(minutes=5));annex=annex_sign(annex_payload(p,receipt),key)
        class Quiet(SimpleHTTPRequestHandler):
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(("127.0.0.1",0),partial(Quiet,directory=ROOT))
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with tempfile.TemporaryDirectory() as td,sync_playwright() as play:
                t=Path(td)
                for n,v in [("receipt",receipt),("status",st),("evidence",annex),("trust",[trust])]:
                    (t/(n+".json")).write_bytes(wire(v))
                binary=os.getenv("AGT_CHROMIUM_BIN")
                browser=play.chromium.launch(headless=True,**({"executable_path":binary} if binary else {}))
                try:
                    for vp in ({"width":1440,"height":900},{"width":390,"height":844}):
                        page=browser.new_page(viewport=vp)
                        errors=[];page.on("pageerror",lambda err:errors.append(str(err)))
                        page.goto(f"http://127.0.0.1:{server.server_port}/reader.html")
                        page.locator("#offline-files details").evaluate("(e)=>e.open=true")
                        for n in ("receipt","status","evidence","trust"):
                            page.locator("#"+n).set_input_files(str(t/(n+".json")))
                        page.locator("#trust-confirm").check();page.locator("#verify").click()
                        page.locator("#results").wait_for(state="visible")
                        self.assertIn('"evidence": "PASS"',page.locator("#raw-result").text_content())
                        self.assertIn('"article": "UNKNOWN"',page.locator("#raw-result").text_content())
                        self.assertTrue(page.locator("#claims a").filter(has_text="架空資料").first.is_visible())
                        page.locator("#title").fill(d["title"]);page.locator("#body").fill(d["paragraphs"][0])
                        page.locator("#compare").click()
                        page.wait_for_function("document.querySelector('#raw-result').textContent.includes('\"publication_valid\": true')")
                        page.locator("#title").fill("改変")
                        self.assertIn('"publication_valid": false',page.locator("#raw-result").text_content())
                        page.locator("#compare").click()
                        page.wait_for_function("document.querySelector('#raw-result').textContent.includes('\"article\": \"MISMATCH\"')")
                        self.assertTrue(page.evaluate("document.documentElement.scrollWidth<=innerWidth"))
                        self.assertEqual(errors,[])
                        page.close()
                finally:browser.close()
        finally:server.shutdown();server.server_close();thread.join()
