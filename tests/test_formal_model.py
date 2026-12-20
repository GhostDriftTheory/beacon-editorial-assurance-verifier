"""Closed-model and cross-language checks, no network/model API keys required.

Run all tests with python -m unittest discover -s tests -v.
Set LEAN_BIN to Lean 4.19.0 (or put lean on PATH) for the mandatory development
proof/differential checks. Production deployment has no Lean toolchain dependency.
"""
import itertools
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest

import verifier

from formal_model import (
    ModelError, atoms, canonical_ast, check_canonical_witness, check_rule,
    evaluate_claim,
)


def atom(name):
    return {"atom": name}


def neg(a):
    return {"op": "NOT", "arg": a}


def AND(*args):
    return {"op": "AND", "args": list(args)}


def OR(*args):
    return {"op": "OR", "args": list(args)}


def iff(x, y):
    return OR(AND(x, y), AND(neg(x), neg(y)))


A, B, C = map(atom, ["A", "B", "C"])
AB = ["A", "B"]
WORLD2 = list(itertools.product((False, True), repeat=2))


def frommask(mask, names=AB):
    """Construct independent truth-table DNF. Every atom included."""
    ws = list(itertools.product((False, True), repeat=len(names)))
    terms = []
    for i, vals in enumerate(ws):
        if mask & (1 << i):
            xs = [atom(k) if v else neg(atom(k)) for k, v in zip(names, vals)]
            terms.append(AND(*xs) if len(xs) >= 2 else xs[0])
    if not terms:
        xs = [atom(names[0]), neg(atom(names[0]))]
        xs.extend(OR(atom(k), neg(atom(k))) for k in names[1:])
        return AND(*xs)
    return OR(*terms) if len(terms) >= 2 else terms[0]


def expected(wmask, qmask):
    g = bool(wmask & qmask)
    d = bool(wmask & ~qmask)
    return "HOLD" if g and d else "PASS" if g else "FAIL" if d else "INCONSISTENT"


def random_expr(rng, names, depth=0):
    if depth >= 3 or rng.random() < 0.25:
        return atom(rng.choice(names))
    op = rng.choice(["NOT", "AND", "OR"])
    if op == "NOT":
        return neg(random_expr(rng, names, depth + 1))
    return (AND if op == "AND" else OR)(
        *(random_expr(rng, names, depth + 1) for _ in range(rng.randint(2, 3)))
    )


def rpn(expr, names):
    """Transport *validated* structure to the independent Lean typed decoder."""
    expr = json.loads(canonical_ast(expr))

    def walk(x):
        if "atom" in x:
            return "i" + str(names.index(x["atom"]))
        if x["op"] == "NOT":
            return walk(x["arg"]) + " not"
        it = iter(x["args"])
        s = walk(next(it))
        for e in it:
            s += " " + walk(e) + " " + x["op"].lower()
        return s

    return walk(expr)


class FiniteModelTests(unittest.TestCase):
    def test_ontology_mutation_replays_holds_and_wrong_pass(self):
        source = iff(C, AND(A, B))
        altered = iff(C, OR(A, B))
        strict = AND(neg(A), neg(B))
        self.assertEqual(evaluate_claim(strict, [neg(C)], [source])["verdict"], "HOLD")
        self.assertEqual(evaluate_claim(strict, [neg(C)], [altered])["verdict"], "PASS")
        eq = check_rule(source, altered)
        self.assertEqual(eq["verdict"], "FAIL")
        self.assertIsNotNone(eq["counterexample"])
        self.assertNotEqual(eq["reference_value"], eq["candidate_value"])
        self.assertFalse(check_canonical_witness(canonical_ast(source), altered))
        self.assertTrue(check_canonical_witness(canonical_ast(altered), altered))

    def test_unknown_not_false_and_coverage(self):
        for claim, evid, verdict in [
            (AND(A, B), [A], "HOLD"), (OR(A, B), [A], "PASS"),
            (A, [neg(A)], "FAIL"), (A, [A, neg(A)], "INCONSISTENT"),
            (A, [], "HOLD"), (OR(A, neg(A)), [], "PASS"),
            (AND(A, neg(A)), [], "FAIL"),
        ]:
            r = evaluate_claim(claim, evid)
            self.assertEqual(r["verdict"], verdict)
            self.assertEqual(r["positive_possible"], verdict in ("PASS", "HOLD"))
            self.assertEqual(r["negative_possible"], verdict in ("FAIL", "HOLD"))
            self.assertEqual(r["positive_witness"] is not None, r["positive_possible"])
            self.assertEqual(r["negative_witness"] is not None, r["negative_possible"])

    def test_equivalence_separate_from_evidence(self):
        self.assertEqual(check_rule(AND(A, B), OR(A, B))["verdict"], "FAIL")
        self.assertEqual(check_rule(AND(A, B), AND(B, A))["verdict"], "PASS")
        self.assertEqual(check_rule(neg(AND(A, B)), OR(neg(A), neg(B)))["verdict"], "PASS")
        # Misusing current evidence as base can conceal the mutation.
        self.assertEqual(check_rule(AND(A, B), OR(A, B), [A, B])["verdict"], "PASS")
        # Hence production rule check must use fixed base, not current evidence.
        self.assertEqual(evaluate_claim(AND(A, B), [A, B])["verdict"], "PASS")
        with self.assertRaises(ModelError):
            check_rule(A, A, [A, neg(A)])
        with self.assertRaises(ModelError):
            evaluate_claim(A, [], [A, neg(A)])

    def test_all_two_atom_models_and_equivalence(self):
        exprs = [frommask(x) for x in range(16)]
        for wmask, qmask in itertools.product(range(16), repeat=2):
            r = evaluate_claim(exprs[qmask], [exprs[wmask]])
            self.assertEqual(r["verdict"], expected(wmask, qmask))
            self.assertEqual(r["world_count"], wmask.bit_count())
            for witness, positive in ((r["positive_witness"], True), (r["negative_witness"], False)):
                if witness is not None:
                    i = WORLD2.index(tuple(witness[k] for k in AB))
                    self.assertTrue(wmask & (1 << i))
                    self.assertEqual(bool(qmask & (1 << i)), positive)
            eq = check_rule(exprs[wmask], exprs[qmask])
            self.assertEqual(eq["verdict"], "PASS" if wmask == qmask else "FAIL")
            if eq["counterexample"] is not None:
                i = WORLD2.index(tuple(eq["counterexample"][k] for k in AB))
                self.assertNotEqual(bool(wmask & (1 << i)), bool(qmask & (1 << i)))

    def test_withdrawals_exhaustive_two_atoms_and_redundancy(self):
        exprs = [frommask(x) for x in range(16)]
        actual = [[evaluate_claim(q, [w])["verdict"] for q in exprs] for w in exprs]
        permitted = {"PASS": {"PASS", "HOLD"}, "FAIL": {"FAIL", "HOLD"},
                     "HOLD": {"HOLD"}, "INCONSISTENT": {"PASS", "FAIL", "HOLD", "INCONSISTENT"}}
        checks = 0
        for s, t in itertools.product(range(16), repeat=2):
            if s & ~t:
                continue
            for q in range(16):
                checks += 1
                self.assertIn(actual[t][q], permitted[actual[s][q]])
        self.assertEqual(checks, 1296)
        self.assertEqual(evaluate_claim(A, [A, A])["verdict"], "PASS")
        self.assertEqual(evaluate_claim(A, [A])["verdict"], "PASS")
        self.assertEqual(evaluate_claim(A, [])["verdict"], "HOLD")
        self.assertEqual(evaluate_claim(A, [A, neg(A)])["verdict"], "INCONSISTENT")
        self.assertEqual(evaluate_claim(A, [A])["verdict"], "PASS")

    def test_malformed_and_bounds_fail_closed(self):
        bad = [None, True, {}, {"atom": 1}, {"atom": "A "}, {"atom": "日本語"},
               {"atom": "A", "extra": 1}, {"op": "AND", "args": []},
               {"op": "OR", "args": [A]}, {"op": "NOT", "args": [A]},
               {"op": "XOR", "args": [A, B]}, {"op": "AND", "args": (A, B)},
               AND(*[atom("x" + str(i)) for i in range(13)])]
        deep = A
        for _ in range(20):
            deep = neg(deep)
        bad.append(deep)
        cycle = {"op": "NOT"}
        cycle["arg"] = cycle
        bad.append(cycle)
        for x in bad:
            with self.assertRaises(ModelError):
                canonical_ast(x)
            self.assertFalse(check_canonical_witness("{}", x))
        for x in (None, [A] * 41, (i for i in [A])):
            with self.assertRaises(ModelError):
                evaluate_claim(A, x)
        q = AND(*[atom("x" + str(i)) for i in range(12)])
        self.assertEqual(evaluate_claim(q)["world_count"], 4096)
        self.assertEqual(len(atoms(q)), 12)
        self.assertEqual(evaluate_claim(q)["verdict"], "HOLD")

    def test_deterministic_typed_references(self):
        x = AND(A, neg(B))
        t = canonical_ast(x)
        self.assertEqual(t, '{"args":[{"atom":"A"},{"arg":{"atom":"B"},"op":"NOT"}],"op":"AND"}')
        self.assertTrue(check_canonical_witness(t, x))
        self.assertFalse(check_canonical_witness(t + " ", x))
        self.assertFalse(check_canonical_witness(t, OR(A, neg(B))))
        self.assertEqual(evaluate_claim(x), evaluate_claim(json.loads(t)))
        self.assertNotEqual(evaluate_claim(x)["model_digest"], evaluate_claim(x, [A])["model_digest"])


class LeanDifferentialTests(unittest.TestCase):
    def test_reference_proof_and_cross_language_semantics(self):
        lean = os.environ.get("LEAN_BIN") or shutil.which("lean")
        if not lean:
            self.skipTest("Lean 4.19.0 unavailable; set LEAN_BIN for proof/differential test")
        version = subprocess.run([lean, "--version"], capture_output=True, text=True, check=True, timeout=15)
        self.assertIn("version 4.19.0", version.stdout)
        rows, out = [], []

        def claim(q, evid=(), base=()):
            terms = [q, *evid, *base]
            names = sorted(set().union(*(set(atoms(e)) for e in terms)))
            rows.append("|".join(["C", str(len(names)), ";".join(rpn(e, names) for e in base),
                                  ";".join(rpn(e, names) for e in evid), rpn(q, names)]))
            try:
                x = evaluate_claim(q, evid, base)
            except ModelError:
                out.append("ERROR")
            else:
                out.append(f"{x['verdict']} {x['base_world_count']} {x['world_count']}")

        def rule(a, b, base=()):
            names = sorted(set().union(*(set(atoms(e)) for e in [a, b, *base])))
            rows.append("|".join(["R", str(len(names)), ";".join(rpn(e, names) for e in base),
                                  rpn(b, names), rpn(a, names)]))
            try:
                x = check_rule(a, b, base)
            except ModelError:
                out.append("ERROR")
            else:
                out.append(f"{x['verdict']} {x['world_count']}")

        def public_rule(ref, candidate):
            # Compare the actual receiver's dense-support / semantic rule gates
            # with the separately executed Lean typed rule gate. Names p1..pN
            # are translated to zero-based indices; sparse support is rejected.
            names = ["p"+str(i) for i in range(1,1+max(int(x[1:]) for x in set(atoms(ref))|set(atoms(candidate))))]
            rows.append("|".join(["P",str(len(names)),"",rpn(candidate,names),rpn(ref,names)]))
            rule_record = {"reference_ast":ref, "candidate_ast":candidate,
                           "atom_labels":{k:k for k in atoms(ref)},
                           "scope":dict(subject="s",modality="m",time="t",exceptions="e",metric="x"),
                           "model_verdict":"PASS","equivalence_verdict":"PASS"}
            try:
                verifier._rule_work(rule_record)
                verifier._replay([rule_record])
            except (verifier.ReceiptError,ModelError):
                out.append("FAIL")
            else:
                out.append("PASS")

        exprs = [frommask(x) for x in range(16)]
        for a, b in itertools.product(exprs, repeat=2):
            claim(a, (b,))
            rule(a, b)
        for a, b in itertools.product([frommask(x,["p1","p2"]) for x in range(16)], repeat=2):
            public_rule(a,b)
        p1,p2,p3 = map(atom,["p1","p2","p3"])
        public_rule(OR(p1,AND(p1,OR(p2,neg(p2)))),p1)
        public_rule(p1,AND(p1,OR(p2,neg(p2))))
        public_rule(AND(p1,p3),AND(p1,p3))
        public_rule(AND(p1,neg(p1)),AND(p1,neg(p1)))
        public_rule(AND(p1,p2),OR(p1,p2))
        rng = random.Random(61723)
        for _ in range(200):
            xs = [random_expr(rng, ["A", "B", "C", "D"]) for _ in range(5)]
            claim(xs[0], (xs[1], xs[2]), (xs[3],))
            rule(xs[0], xs[4], (xs[3],))
            pair = [random_expr(rng, ["p1", "p2", "p3", "p4"]) for _ in range(2)]
            public_rule(*pair)
            public_rule(pair[0],pair[0])
        claim(AND(neg(A), neg(B)), (neg(C),), (iff(C, AND(A, B)),))
        claim(AND(neg(A), neg(B)), (neg(C),), (iff(C, OR(A, B)),))
        rule(iff(C, AND(A, B)), iff(C, OR(A, B)))
        claim(A, (), (A, neg(A)))
        rule(A, A, (A, neg(A)))
        q = AND(*[atom("X" + str(i)) for i in range(12)])
        claim(q)
        rule(q, q)
        malformed = ["C|13|||i0", "C|1|||i1", "C|1|||not",
                     "C|1|||i0 i0", "R|2||i0|i0 xor", "Q|1|||i0",
                     "P|2|i0|i0|i0", "P|2||i0|i2"]
        rows.extend(malformed)
        out.extend(["ERROR"] * len(malformed))

        # Signed status cases are compared with the Lean abstract gate under
        # corresponding typed identity, authenticity and timestamp premises.
        # This does not claim the crypto, date parser or trust adapter proved.
        from datetime import timedelta
        from test_verifier import NOW, make_fixture, signed, signed_status, b64
        article,payload,key,trust = make_fixture()
        receipt = signed(payload,key)
        status_rows, status_expected = [], []
        for state, asof, expiry, at, seq, floor, matched, auth in [
            ("ACTIVE",12,20,15,7,7,True,True),
            ("ACTIVE",12,20,15,7,None,True,True),
            ("REVOKED",12,20,15,7,7,True,True),
            ("SUPERSEDED",12,20,15,7,7,True,True),
            ("REVIEW_REQUIRED",12,20,15,7,7,True,True),
            ("ACTIVE",12,20,20,7,7,True,True),
            ("ACTIVE",16,20,15,7,7,True,True),
            ("ACTIVE",9,20,15,7,7,True,True),
            ("ACTIVE",12,20,15,6,7,True,True),
            ("ACTIVE",12,20,15,7,7,False,True),
            ("ACTIVE",12,20,15,7,7,True,False),
        ]:
            stamp = lambda t: NOW + timedelta(seconds=t-10)
            bound = receipt if matched else signed(dict(payload,receipt_id="other"),key)
            st = signed_status(bound,key,state=state,sequence=seq,start=stamp(asof),end=stamp(expiry))
            if not auth:
                st["signature"] = b64(bytes(64))
            py = verifier.verify_receipt(receipt,[trust],article=article,status=st,at=stamp(at),min_sequence=floor)
            status_expected.append("valid" if py["publication_valid"] else
                                   "unknown" if py["status"]=="UNKNOWN" else "invalid")
            state_name = {"ACTIVE":".active","REVOKED":".revoked","SUPERSEDED":".superseded",
                          "REVIEW_REQUIRED":".reviewRequired"}[state]
            floor_arg = "none" if floor is None else f"(some {floor})"
            identity = "AGT.sampleIdentity" if matched else "{AGT.sampleIdentity with receiptId := 99}"
            status_rows.append(f'#eval IO.println ("AGT_STATUS " ++ reprStr (AGT.verifyStatus AGT.sampleIdentity 10 {at} {floor_arg} (some ⟨{identity}, {str(auth).lower()}, {state_name}, {seq}, {asof}, {expiry}⟩)))')
        status_rows.append('#eval IO.println ("AGT_STATUS " ++ reprStr (AGT.verifyStatus AGT.sampleIdentity 10 15 none none))')
        py = verifier.verify_receipt(receipt,[trust],article=article,at=NOW)
        self.assertFalse(py["publication_valid"])
        self.assertEqual(py["status"],"UNKNOWN")
        status_expected.append("unknown")

        source = Path(__file__).resolve().parents[1] / "lean" / "EditorialVerifier.lean"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "cases.txt"
            p.write_text("\n".join(rows) + "\n", encoding="utf-8")
            # Add only test evaluations to a copy; the released Lean remains
            # a self-contained source carrying the audited theorems.
            runnable = Path(d) / "StatusAndRules.lean"
            runnable.write_text(source.read_text(encoding="utf-8")+"\n"+"\n".join(status_rows)+"\n",encoding="utf-8")
            run = subprocess.run([lean, "-DwarningAsError=true", "--run", str(runnable), str(p)],
                                 text=True, capture_output=True, timeout=120)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn("sorryAx", run.stdout + run.stderr)
        audits = [x for x in run.stdout.splitlines() if x.startswith("'AGT.") and
                  ("depends on axioms:" in x or "does not depend on any axioms" in x)]
        self.assertEqual(len(audits), 32, run.stdout)
        for line in audits:
            if "depends on axioms:" in line:
                items = line.split("depends on axioms:", 1)[1].strip()[1:-1].split(", ")
                self.assertTrue(set(items) <= {"propext", "Classical.choice", "Quot.sound"}, line)
        actual = [x.removeprefix("AGT_RESULT ") for x in run.stdout.splitlines()
                  if x.startswith("AGT_RESULT ")]
        self.assertEqual(len(actual), len(out))
        for i, (a, b) in enumerate(zip(actual, out)):
            self.assertEqual(a, b, f"case {i}: {rows[i]}")
        actual_status = [line.removeprefix("AGT_STATUS ").split(".")[-1] for line in run.stdout.splitlines()
                         if line.startswith("AGT_STATUS ")]
        self.assertEqual(actual_status,status_expected)
        print(f"Lean cross-language differential: {len(out)} finite cases + {len(status_expected)} status cases; {len(audits)} named axiom audits.")


if __name__ == "__main__":
    unittest.main()
