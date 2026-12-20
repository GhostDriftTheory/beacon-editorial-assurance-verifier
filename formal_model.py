"""Independent bounded propositional checks.

The input contract is typed structure, not natural language: the truth of atom
labels, coverage of source meanings and provenance require separate checks.
The matching Lean development proves the abstract finite checker, not this
Python program, its JSON decoder, or extraction from natural-language sources.
"""

from __future__ import annotations

from hashlib import sha256
from itertools import product
import json
import re
from typing import Iterable

MAX_ATOMS = 12
MAX_NODES = 128
MAX_DEPTH = 16
MAX_CONSTRAINTS = 40
MODEL_VERSION = "AGT-finite-boolean-v1"
_ATOM = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,63}\Z")


class ModelError(ValueError):
    """Malformed, unsupported or over-limit typed input: no model verdict."""


def _normalize(node, depth: int = 0, budget: list[int] | None = None):
    """Convert exact JSON AST grammar into immutable internal tuples."""
    if budget is None:
        budget = [MAX_NODES]
    budget[0] -= 1
    if depth > MAX_DEPTH or budget[0] < 0:
        raise ModelError("式のサイズ／深さ上限を超えました")
    if type(node) is not dict:
        raise ModelError("式がJSONオブジェクトではありません")
    keys = set(node)
    if keys == {"atom"}:
        name = node["atom"]
        if type(name) is not str or not _ATOM.fullmatch(name):
            raise ModelError("未対応の原子IDです")
        return ("atom", name)
    op = node.get("op")
    if keys == {"op", "arg"} and op == "NOT":
        return ("NOT", _normalize(node["arg"], depth + 1, budget))
    if keys == {"op", "args"} and op in ("AND", "OR"):
        args = node["args"]
        if type(args) is not list or not 2 <= len(args) <= MAX_NODES:
            raise ModelError("AND／ORには2個以上の引数が必要です")
        return (op, tuple(_normalize(a, depth + 1, budget) for a in args))
    raise ModelError("未対応の構文、余分なキーまたは型不一致です")


def _to_json(expr):
    op, arg = expr
    if op == "atom":
        return {"atom": arg}
    if op == "NOT":
        return {"op": op, "arg": _to_json(arg)}
    return {"op": op, "args": [_to_json(x) for x in arg]}


def _names(expr) -> set[str]:
    op, arg = expr
    if op == "atom":
        return {arg}
    if op == "NOT":
        return _names(arg)
    return set().union(*(_names(a) for a in arg))


def _json(value) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def canonical_ast(ast) -> str:
    """Canonical text of a *validated typed* AST; exact syntax, not NL."""
    expr = _normalize(ast)
    if len(_names(expr)) > MAX_ATOMS:
        raise ModelError("原子数の上限を超えました")
    return _json(_to_json(expr))


def check_canonical_witness(text, proposed_ast) -> bool:
    """Check canonical input identity. Cannot establish source grounding."""
    if type(text) is not str:
        return False
    try:
        return text == canonical_ast(proposed_ast)
    except ModelError:
        return False


def atoms(ast) -> list[str]:
    """Sorted IDs in validated AST."""
    expr = _normalize(ast)
    out = sorted(_names(expr))
    if len(out) > MAX_ATOMS:
        raise ModelError("原子数の上限を超えました")
    return out


def _normalize_many(expressions: Iterable):
    # Input must be a finite explicit list/tuple; do not silently cap generators.
    if type(expressions) not in (list, tuple) or len(expressions) > MAX_CONSTRAINTS:
        raise ModelError("制約は上限以内の明示的なリスト／タプルが必要です")
    return tuple(_normalize(e) for e in expressions)


def _eval(expr, world: dict[str, bool]) -> bool:
    op, arg = expr
    if op == "atom":
        return world[arg]
    if op == "NOT":
        return not _eval(arg, world)
    if op == "AND":
        return all(_eval(x, world) for x in arg)
    if op == "OR":
        return any(_eval(x, world) for x in arg)
    # Defensive internal assertion: grammar validation should preclude this.
    raise AssertionError("invalid internal expression")


def _prepare(expressions, base, evidence=()):
    names = sorted(set().union(*(_names(e) for e in (*expressions, *base, *evidence))))
    if len(names) > MAX_ATOMS:
        raise ModelError("モデル全体の原子数の上限を超えました")
    return names


def _worlds(names):
    for values in product((False, True), repeat=len(names)):
        yield dict(zip(names, values))


def _meta(names, base, expressions, evidence=()):
    preimage = {"model_version": MODEL_VERSION, "atoms": names,
                "base_constraints": [_to_json(x) for x in base],
                "expressions": [_to_json(x) for x in expressions],
                "evidence": [_to_json(x) for x in evidence]}
    return {"model_version": MODEL_VERSION, "atoms": names,
            "model_digest": sha256(_json(preimage).encode("ascii")).hexdigest(),
            "complete": True}


def evaluate_claim(claim, evidence=(), constraints=()) -> dict:
    """Exact four-value check over all assignments satisfying base constraints
    and live evidence. Absence of an assertion is not a negative assertion.
    Empty *base* means malformed model; empty compatible live evidence means
    INCONSISTENT. Each witness is an example, not a standalone PASS certificate.
    """
    q = _normalize(claim)
    base = _normalize_many(constraints)
    live = _normalize_many(evidence)
    names = _prepare((q,), base, live)
    positive = negative = None
    count = base_count = 0
    for world in _worlds(names):
        if not all(_eval(e, world) for e in base):
            continue
        base_count += 1
        if not all(_eval(e, world) for e in live):
            continue
        count += 1
        if _eval(q, world):
            if positive is None:
                positive = world
        elif negative is None:
            negative = world
    if not base_count:
        raise ModelError("基礎制約が矛盾しているためモデルを評価できません")
    g, d = positive is not None, negative is not None
    verdict = ("HOLD" if d else "PASS") if g else ("FAIL" if d else "INCONSISTENT")
    return {**_meta(names, base, (q,), live), "verdict": verdict,
            "base_world_count": base_count, "world_count": count,
            "positive_possible": g, "negative_possible": d,
            "positive_witness": positive, "negative_witness": negative}


def check_rule(reference, candidate, constraints=()) -> dict:
    """Exact rule equivalence on a fixed base, never on current evidence.

    Caller binds both ASTs to independent source/article extraction, validates
    declared atom scope and rule metadata, and keeps base constraints fixed.
    FAIL means a discriminating assignment exists, not that a real-world fact
    is false. Base inconsistency is rejected instead of vacuously accepted.
    """
    a, b = _normalize(reference), _normalize(candidate)
    base = _normalize_many(constraints)
    names = _prepare((a, b), base)
    counterexample = None
    count = 0
    for world in _worlds(names):
        if not all(_eval(e, world) for e in base):
            continue
        count += 1
        if counterexample is None and _eval(a, world) != _eval(b, world):
            counterexample = world
    if not count:
        raise ModelError("基礎制約が矛盾しているため同値性を評価できません")
    good = counterexample is None
    return {**_meta(names, base, (a, b)), "verdict": "PASS" if good else "FAIL",
            "world_count": count, "counterexample": counterexample,
            "reference_value": None if good else _eval(a, counterexample),
            "candidate_value": None if good else _eval(b, counterexample)}
