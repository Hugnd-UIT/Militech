import argparse
import json
import re
import time
from pathlib import Path

import z3


# Z3 operators allowed inside constraint expressions
_OPS = {
    k: getattr(z3, k)
    for k in (
        "And", "Or", "Not", "Xor", "Implies", "If",
        "ULT", "ULE", "UGT", "UGE", "UDiv", "URem", "LShR",
        "Concat", "Extract", "ZeroExt", "SignExt", "BV2Int", "Int2BV",
        "Length", "Contains", "PrefixOf", "SuffixOf", "SubString", "IndexOf", "StrToInt",
        "IntVal", "BitVecVal", "StringVal", "RealVal",
    )
    if hasattr(z3, k)
}


# Declare one Z3 symbolic variable: int, real, bool, str, or bitvector (bv8/16/32/64)
def _make_var(name: str, typ: str):
    t = str(typ).strip().lower()

    if t == "int":
        return z3.Int(name)
    if t == "real":
        return z3.Real(name)
    if t == "bool":
        return z3.Bool(name)
    if t == "str":
        return z3.String(name)

    m = re.fullmatch(r"bv(\d+)", t)
    if m and int(m.group(1)) > 0:
        return z3.BitVec(name, int(m.group(1)))

    raise ValueError(f"Unsupported var type `{typ}` for `{name}`")


# Convert internal Z3 model objects into plain JSON values
def _to_json(val):
    val = z3.simplify(val)

    if z3.is_int_value(val) or z3.is_bv_value(val):
        return val.as_long()
    if z3.is_rational_value(val):
        return float(val.as_fraction())
    if z3.is_bool(val):
        return z3.is_true(val)
    if z3.is_string_value(val):
        return re.sub(r"\\u\{([0-9a-fA-F]+)\}", lambda m: chr(int(m.group(1), 16)), val.as_string())

    return str(val)


# Solve one constraint list; for strings prefer printable ASCII -> 7-bit ASCII -> full Unicode
def _solve_one(vars_map: dict, exprs: list[str], env: dict, timeout_ms: int) -> dict:
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)

    for expr in exprs:
        solver.add(eval(str(expr), {"__builtins__": {}}, env))

    # Keep string solutions clean (ASCII) when possible, fallback if CRLF/null/Unicode is required
    str_vars = [v for v in vars_map.values() if z3.is_string(v)]
    status = "unknown"

    for lo, hi in ((" ", "~"), ("\x00", "\x7f")):
        if not str_vars:
            break
        solver.push()
        for sv in str_vars:
            solver.add(z3.InRe(sv, z3.Star(z3.Range(lo, hi))))
        status = str(solver.check())
        if status == "sat":
            break
        solver.pop()

    if status != "sat":
        status = str(solver.check())

    if status != "sat":
        return {"status": status, "model": None}

    m = solver.model()
    model = {k: _to_json(m.evaluate(v, model_completion=True)) for k, v in vars_map.items()}
    return {"status": "sat", "model": model}


# Solve both I_benign (path + benign) and I_attack (path + attack) on the same single path
def solve_spec(spec: dict, timeout_ms: int = 10000) -> dict:
    t0 = time.perf_counter()

    raw_vars = spec.get("vars")
    if not isinstance(raw_vars, dict) or not raw_vars:
        raise ValueError("spec.vars must be a non-empty object")

    path = list(spec.get("path") or [])
    benign = list(spec.get("benign") or [])
    attack = list(spec.get("attack") or [])
    if not (path or attack):
        raise ValueError("spec must include at least one constraint in `path` or `attack`")

    vars_map = {k: _make_var(k, v) for k, v in raw_vars.items()}
    env = {**_OPS, **vars_map}

    return {
        "solver": "z3",
        "vars": raw_vars,
        "path_count": len(path),
        "benign": _solve_one(vars_map, path + benign, env, timeout_ms),
        "attack": _solve_one(vars_map, path + attack, env, timeout_ms),
        "solve_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


def main():
    ap = argparse.ArgumentParser(description="Single-path Z3 solver for I_benign, I_attack pairs.")
    ap.add_argument("--spec", required=True, help="Path to JSON constraint spec")
    ap.add_argument("--out", help="Optional output JSON path")
    ap.add_argument("--timeout-ms", type=int, default=10000)
    args = ap.parse_args()

    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    res = solve_spec(spec, timeout_ms=args.timeout_ms)
    text = json.dumps(res, indent=2, ensure_ascii=False)

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text, encoding="utf-8")

    print(text)


if __name__ == "__main__":
    main()
