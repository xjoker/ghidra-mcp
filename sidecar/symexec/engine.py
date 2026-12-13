"""Bounded Symbolic Execution & MBA/VM Deobfuscator Engine (Z3 + Capstone + SymPy).

All user expressions are parsed via ``ast.parse(..., mode="eval")`` with an explicit
whitelist and depth/size bounds; ``eval()`` / ``exec()`` is never used.
"""
from __future__ import annotations

import ast
import operator
import re
from dataclasses import dataclass, field
from typing import Any, Callable

import capstone as cs
import sympy as sp
import z3

DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS = 10_000, 50, 30_000
MAX_CODE_BYTES, MAX_SOLVE_PATH_INSNS = 4096, 512
DEFAULT_TRACE_INSNS, MAX_TRACE_INSNS = 512, 2048
MAX_INDEX_ENTRIES, MAX_TABLE_BYTES, MAX_ENUM_TARGETS = 256, 65536, 64
MAX_FLIP_SYMBOLIC_MEM_BYTES, MAX_SOLUTIONS = 256, 16
MAX_AST_NODES, MAX_AST_DEPTH = 512, 48

SUPPORTED_BITWIDTHS = (8, 16, 32, 64)
SUPPORTED_ARCHES = ("arm64", "arm", "thumb", "x86_64", "x86")
SUPPORTED_ACTIONS = (
    "simplify_mba", "prove_opaque", "solve_path",
    "slice_trace", "solve_indirect", "solve_constraints", "flip_branch",
)
_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_SIGNED_INT_RE = re.compile(r"^-?(?:0x[0-9a-fA-F]+|\d+)$")
_UNSIGNED_INT_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)$")
_PC_CANONS = frozenset({"pc", "rip", "eip", "r15"})

class SymExecInputError(ValueError):
    """Raised when caller input fails validation or bounds checks."""

def _req(cond: Any, msg: str) -> None:
    if not cond:
        raise SymExecInputError(msg)

def _clamp_int(value: Any, default: int, lo: int, hi: int, name: str) -> int:
    if value is None:
        return default
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError) as exc:
        raise SymExecInputError(f"{name} must be an integer") from exc

def _clamp_timeout_ms(value: Any) -> int:
    return _clamp_int(value, DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, "timeout_ms")

def _validate_bitwidth(value: Any, default: int = 64) -> int:
    if value is None:
        return default
    try:
        bw = int(value)
    except (TypeError, ValueError) as exc:
        raise SymExecInputError("bitwidth must be an integer (8, 16, 32, or 64)") from exc
    _req(bw in SUPPORTED_BITWIDTHS, f"unsupported bitwidth {bw}; expected one of {SUPPORTED_BITWIDTHS}")
    return bw

def _parse_int(value: Any, name: str = "value") -> int:
    if isinstance(value, (bool, int)):
        return int(value)
    _req(isinstance(value, str) and value.strip(), f"{name} must be an integer or non-empty hex string")
    try:
        return int(value.strip(), 0)
    except ValueError as exc:
        raise SymExecInputError(f"invalid integer for {name}: {value!r}") from exc

def _parse_hex_bytes(value: Any, name: str = "code_hex", max_bytes: int = MAX_CODE_BYTES) -> bytes:
    _req(isinstance(value, str), f"{name} must be a hex string")
    cleaned = re.sub(r"[\s_]+", "", value.strip())
    cleaned = cleaned[2:] if cleaned.startswith(("0x", "0X")) else cleaned
    _req(cleaned and len(cleaned) % 2 == 0, f"{name} must be a non-empty even-length hex string")
    _req(len(cleaned) // 2 <= max_bytes, f"{name} exceeds maximum length of {max_bytes} bytes")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise SymExecInputError(f"{name} contains invalid hex characters") from exc

def _make_solver(timeout_ms: int) -> z3.Solver:
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    return s

def _mask(bw: int) -> int:
    return (1 << bw) - 1

def _to_signed(val: int, bw: int) -> int:
    m = val & _mask(bw)
    return m - (1 << bw) if (m & (1 << (bw - 1))) else m

def _fmt_hex(val: int, bw: int = 64) -> str:
    return hex(val & _mask(bw))

def _fmt_bv_const(val: int, bw: int) -> str:
    s = _to_signed(val, bw)
    return str(s) if -16 <= s <= 255 else hex(val & _mask(bw))

def _model_bv_int(model: z3.ModelRef, var: z3.BitVecRef) -> int:
    ev = model.eval(var, model_completion=True)
    return ev.as_long() if z3.is_bv_value(ev) else 0

# Safe AST -> Z3 BitVec / Bool parser (no eval)

def _coerce_bv(a: Any, b: Any, default_bw: int) -> tuple[z3.BitVecRef, z3.BitVecRef]:
    bw = max(a.size() if z3.is_bv(a) else (default_bw if isinstance(a, z3.BoolRef) else 0), b.size() if z3.is_bv(b) else (default_bw if isinstance(b, z3.BoolRef) else 0)) or default_bw
    return _to_bv(a, bw), _to_bv(b, bw)

def _to_bv(val: Any, bw: int) -> z3.BitVecRef:
    if isinstance(val, (bool, int)):
        return z3.BitVecVal(int(val), bw)
    if isinstance(val, z3.BoolRef):
        return z3.If(val, z3.BitVecVal(1, bw), z3.BitVecVal(0, bw))
    if z3.is_bv(val):
        return val if val.size() == bw else (z3.ZeroExt(bw - val.size(), val) if val.size() < bw else z3.Extract(bw - 1, 0, val))
    raise SymExecInputError(f"cannot convert {type(val).__name__} to BitVec({bw})")

def _to_bool(val: Any) -> z3.BoolRef:
    if isinstance(val, z3.BoolRef):
        return val
    if isinstance(val, (bool, int)):
        return z3.BoolVal(bool(val))
    if z3.is_bv(val):
        return val != z3.BitVecVal(0, val.size())
    raise SymExecInputError(f"cannot convert {type(val).__name__} to Bool")

_AST_BINOPS: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
    ast.FloorDiv: operator.truediv, ast.Mod: z3.SRem, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
    ast.BitXor: operator.xor, ast.LShift: operator.lshift, ast.RShift: operator.rshift,
}
_AST_CMPOPS: dict[type[ast.cmpop], Callable[[Any, Any], Any]] = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge,
}
_CALL_BINOPS: dict[str, Callable[[Any, Any], Any]] = {
    "udiv": z3.UDiv, "urem": z3.URem, "sdiv": operator.truediv, "srem": z3.SRem, "ashr": operator.rshift,
    "lshr": z3.LShR, "shl": operator.lshift, "rol": z3.RotateLeft, "ror": z3.RotateRight,
    "ult": z3.ULT, "ule": z3.ULE, "ugt": z3.UGT, "uge": z3.UGE,
    "slt": operator.lt, "sle": operator.le, "sgt": operator.gt, "sge": operator.ge,
}

class SafeASTZ3Parser:
    """Strictly whitelisted AST-to-Z3 compiler."""

    def __init__(self, env: dict[str, z3.BitVecRef], default_bitwidth: int = 64, *, auto_create: bool = False, var_order: list[str] | None = None) -> None:
        self.env, self.default_bitwidth, self.auto_create = env, default_bitwidth, auto_create
        self.var_order: list[str] = var_order if var_order is not None else []
        self._node_count = 0

    def parse(self, expr: str) -> Any:
        _req(isinstance(expr, str) and expr.strip(), "expression must be a non-empty string")
        _req(len(expr) <= 16_384, "expression exceeds maximum length (16384 chars)")
        try:
            tree = ast.parse(expr.strip(), mode="eval")
        except SyntaxError as exc:
            raise SymExecInputError(f"invalid expression syntax: {exc.msg}") from exc
        self._node_count = 0
        return self._visit(tree.body, 0)

    def _visit(self, node: ast.AST, depth: int) -> Any:
        self._node_count += 1
        _req(self._node_count <= MAX_AST_NODES, f"expression exceeds maximum AST node limit ({MAX_AST_NODES})")
        _req(depth <= MAX_AST_DEPTH, f"expression exceeds maximum nesting depth ({MAX_AST_DEPTH})")

        if isinstance(node, ast.Constant):
            _req(isinstance(node.value, (bool, int)), f"unsupported literal type: {type(node.value).__name__}")
            return z3.BoolVal(node.value) if isinstance(node.value, bool) else int(node.value)
        if isinstance(node, ast.Name):
            name = node.id
            if name in ("True", "true", "False", "false"):
                return z3.BoolVal(name in ("True", "true"))
            if name in self.env or name.lower() in self.env:
                return self.env[name] if name in self.env else self.env[name.lower()]
            _req(self.auto_create and _IDENT_RE.match(name), f"unknown or invalid variable {name!r}")
            bv = self.env[name] = z3.BitVec(name, self.default_bitwidth)
            if name not in self.var_order:
                self.var_order.append(name)
            return bv
        if isinstance(node, ast.UnaryOp):
            op, val = node.op, self._visit(node.operand, depth + 1)
            if isinstance(op, (ast.UAdd, ast.Not)):
                return val if isinstance(op, ast.UAdd) else z3.Not(_to_bool(val))
            _req(isinstance(op, (ast.Invert, ast.USub)), f"unsupported unary operator: {type(op).__name__}")
            fn = operator.invert if isinstance(op, ast.Invert) else operator.neg
            return fn(val) if isinstance(val, int) else fn(_to_bv(val, self.default_bitwidth))
        if isinstance(node, ast.BinOp):
            return self._eval_binop(node.op, self._visit(node.left, depth + 1), self._visit(node.right, depth + 1))
        if isinstance(node, ast.BoolOp):
            _req(isinstance(node.op, (ast.And, ast.Or)), f"unsupported boolean operator: {type(node.op).__name__}")
            return (z3.And if isinstance(node.op, ast.And) else z3.Or)(*[_to_bool(self._visit(v, depth + 1)) for v in node.values])
        if isinstance(node, ast.Compare):
            cur, clauses = self._visit(node.left, depth + 1), []
            for op, comp in zip(node.ops, node.comparators):
                nxt = self._visit(comp, depth + 1)
                clauses.append(self._eval_compare(op, cur, nxt))
                cur = nxt
            return clauses[0] if len(clauses) == 1 else z3.And(*clauses)
        if isinstance(node, ast.IfExp):
            cond, tv, fv = _to_bool(self._visit(node.test, depth + 1)), self._visit(node.body, depth + 1), self._visit(node.orelse, depth + 1)
            return z3.If(cond, tv, fv) if (isinstance(tv, z3.BoolRef) and isinstance(fv, z3.BoolRef)) else z3.If(cond, *_coerce_bv(tv, fv, self.default_bitwidth))
        if isinstance(node, ast.Call):
            return self._eval_call(node, depth + 1)
        raise SymExecInputError(f"unsupported AST construct: {type(node).__name__}")

    def _eval_binop(self, op: ast.operator, left: Any, right: Any) -> Any:
        if isinstance(op, ast.Pow):
            exp = right if isinstance(right, int) else (right.as_long() if z3.is_bv_value(right) else None)
            _req(exp is not None and 0 <= exp <= 16, "exponent must be an integer constant between 0 and 16")
            if isinstance(left, int):
                return left**exp
            lbv = _to_bv(left, self.default_bitwidth)
            acc = z3.BitVecVal(1, lbv.size()) if exp == 0 else lbv
            for _ in range(exp - 1):
                acc = acc * lbv
            return acc
        _req((fn := _AST_BINOPS.get(type(op))) is not None, f"unsupported binary operator: {type(op).__name__}")
        return fn(*_coerce_bv(left, right, self.default_bitwidth))

    def _eval_compare(self, op: ast.cmpop, left: Any, right: Any) -> z3.BoolRef:
        if isinstance(left, z3.BoolRef) and isinstance(right, z3.BoolRef) and isinstance(op, (ast.Eq, ast.NotEq)):
            return (left == right) if isinstance(op, ast.Eq) else (left != right)
        _req((fn := _AST_CMPOPS.get(type(op))) is not None, f"unsupported comparison operator: {type(op).__name__}")
        return fn(*_coerce_bv(left, right, self.default_bitwidth))

    def _eval_call(self, node: ast.Call, depth: int) -> Any:
        _req(isinstance(node.func, ast.Name) and not node.keywords, "only direct whitelisted helper function calls without keywords are allowed")
        fname, args = node.func.id.lower(), [self._visit(a, depth + 1) for a in node.args]
        if fname in _CALL_BINOPS:
            _req(len(args) == 2, f"{fname}() requires 2 arguments")
            return _CALL_BINOPS[fname](*_coerce_bv(args[0], args[1], self.default_bitwidth))
        if fname in ("zext", "sext"):
            _req(len(args) == 2, f"{fname}() requires 2 arguments")
            ext_fn = z3.ZeroExt if fname == "zext" else z3.SignExt
            if isinstance(args[0], int) and z3.is_bv(args[1]):
                _req(0 <= args[0] and args[1].size() + args[0] <= 256, f"invalid extension width for {fname}")
                return ext_fn(args[0], args[1])
            _req(z3.is_bv(args[0]) and isinstance(args[1], int) and args[0].size() <= args[1] <= 256, f"{fname}() invalid arguments")
            return args[0] if args[1] == args[0].size() else ext_fn(args[1] - args[0].size(), args[0])
        if fname == "extract":
            _req(len(args) == 3, "extract() requires 3 arguments")
            if isinstance(args[0], int) and isinstance(args[1], int) and z3.is_bv(args[2]):
                hi, lo, x = args
            else:
                _req(z3.is_bv(args[0]) and isinstance(args[1], int) and isinstance(args[2], int), "extract() expects (hi, lo, x) or (x, hi, lo)")
                x, hi, lo = args
            _req(0 <= lo <= hi < x.size(), f"extract bounds [{hi}:{lo}] out of range for BitVec({x.size()})")
            return z3.Extract(hi, lo, x)
        if fname == "concat":
            _req(len(args) >= 2, "concat() requires at least 2 arguments")
            return z3.Concat(*[_to_bv(a, self.default_bitwidth) for a in args])
        if fname in ("ite", "if"):
            _req(len(args) == 3, f"{fname}() requires 3 arguments")
            return z3.If(_to_bool(args[0]), *_coerce_bv(args[1], args[2], self.default_bitwidth))
        if fname == "bv":
            _req(len(args) == 2 and isinstance(args[0], int) and isinstance(args[1], int) and 1 <= args[1] <= 256, "bv() requires (int, 1..256)")
            return z3.BitVecVal(args[0], args[1])
        if fname in ("not", "and", "or"):
            _req((len(args) == 1) if fname == "not" else (len(args) >= 1), f"{fname}() wrong argument count")
            bargs = [_to_bool(a) for a in args]
            return z3.Not(bargs[0]) if fname == "not" else (z3.And if fname == "and" else z3.Or)(*bargs)
        raise SymExecInputError(f"unsupported function {node.func.id!r}")

# Z3 AST -> C/Python infix pretty-printer

_Z3_BIN_OPS = {
    z3.Z3_OP_BADD: " + ", z3.Z3_OP_BSUB: " - ", z3.Z3_OP_BMUL: " * ", z3.Z3_OP_BAND: " & ",
    z3.Z3_OP_BOR: " | ", z3.Z3_OP_BXOR: " ^ ", z3.Z3_OP_BSHL: " << ", z3.Z3_OP_BASHR: " >> ",
    z3.Z3_OP_EQ: " == ", z3.Z3_OP_DISTINCT: " != ", z3.Z3_OP_SLT: " < ", z3.Z3_OP_SLEQ: " <= ",
    z3.Z3_OP_SGT: " > ", z3.Z3_OP_SGEQ: " >= ", z3.Z3_OP_AND: " and ", z3.Z3_OP_OR: " or ",
}
_Z3_FN_OPS = {
    z3.Z3_OP_BLSHR: "lshr", z3.Z3_OP_BUDIV: "udiv", z3.Z3_OP_BUREM: "urem", z3.Z3_OP_BSDIV: "sdiv",
    z3.Z3_OP_BSREM: "srem", z3.Z3_OP_ULT: "ult", z3.Z3_OP_ULEQ: "ule", z3.Z3_OP_UGT: "ugt", z3.Z3_OP_UGEQ: "uge", z3.Z3_OP_ITE: "ite",
}

def z3_to_infix(expr: z3.ExprRef, *, max_depth: int = 40) -> str:
    """Render a Z3 BitVec/Bool expression into re-parseable C/Python syntax."""
    if max_depth <= 0:
        return str(expr)
    if z3.is_bv_value(expr):
        return _fmt_bv_const(expr.as_long(), expr.size())
    if z3.is_true(expr) or z3.is_false(expr):
        return "True" if z3.is_true(expr) else "False"
    if z3.is_const(expr) and expr.decl().kind() == z3.Z3_OP_UNINTERPRETED:
        return expr.decl().name()
    kind = expr.decl().kind()
    if kind == z3.Z3_OP_CONCAT:
        return f"concat({', '.join(f'bv({c.as_long()}, {c.size()})' if z3.is_bv_value(c) else z3_to_infix(c, max_depth=max_depth - 1) for c in expr.children())})"
    args = [z3_to_infix(c, max_depth=max_depth - 1) for c in expr.children()]
    if kind in (z3.Z3_OP_BNOT, z3.Z3_OP_BNEG):
        op = "~" if kind == z3.Z3_OP_BNOT else "-"
        return f"{op}({args[0]})" if " " in args[0] else f"{op}{args[0]}"
    if kind == z3.Z3_OP_NOT:
        return f"not ({args[0]})"
    if kind in _Z3_BIN_OPS:
        return "(" + _Z3_BIN_OPS[kind].join(args) + ")"
    if kind in _Z3_FN_OPS:
        return f"{_Z3_FN_OPS[kind]}({', '.join(args)})"
    if kind == z3.Z3_OP_EXTRACT:
        return f"extract({expr.params()[0]}, {expr.params()[1]}, {args[0]})"
    if kind in (z3.Z3_OP_ZERO_EXT, z3.Z3_OP_SIGN_EXT):
        return f"{'zext' if kind == z3.Z3_OP_ZERO_EXT else 'sext'}({expr.params()[0]}, {args[0]})"
    return str(expr)

def _strip_outer_parens(s: str) -> str:
    s = s.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        for i, ch in enumerate(s):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and i < len(s) - 1:
                return s
        if depth != 0:
            break
        s = s[1:-1].strip()
    return s

def _collect_z3_vars(expr: z3.ExprRef) -> list[str]:
    found, stack, seen = set(), [expr], set()
    while stack:
        cur = stack.pop()
        if (cid := cur.get_id()) not in seen:
            seen.add(cid)
            if z3.is_const(cur) and cur.decl().kind() == z3.Z3_OP_UNINTERPRETED:
                if not z3.is_array(cur):
                    found.add(cur.decl().name())
            else:
                stack.extend(cur.children())
    return sorted(found)

# Action 1: simplify_mba (SiMBA truth-table synthesis + SymPy + Z3 proof)

def _simba_synthesize(orig_bv: z3.BitVecRef, var_names: list[str], bw: int) -> list[str]:
    """SiMBA Möbius-inversion linear MBA synthesis over {0, 1}^n for n <= 4."""
    def _eval(assign: dict[str, int]) -> int | None:
        r = z3.simplify(z3.substitute(orig_bv, *[(z3.BitVec(k, bw), z3.BitVecVal(v, bw)) for k, v in assign.items()]))
        return r.as_long() if z3.is_bv_value(r) else None

    n = len(var_names)
    if n == 0:
        return [_fmt_bv_const(val, bw)] if (val := _eval({})) is not None else []
    if n > 4:
        return []
    modulus, f_vals, coeffs = 1 << bw, {}, {}
    for m in range(1 << n):
        if (val := _eval({var_names[i]: (m >> i) & 1 for i in range(n)})) is None:
            return []
        f_vals[m] = val % modulus
    for m in range(1 << n):
        total, sub = f_vals[m], (m - 1) & m
        while sub:
            total, sub = (total - coeffs[sub]) % modulus, (sub - 1) & m
        coeffs[m] = (total - coeffs[0]) % modulus if m else total

    sc = {k: _to_signed(v, bw) for k, v in coeffs.items()}
    if all(sc[m] == 0 for m in range(1, 1 << n)):
        return [_fmt_bv_const(coeffs[0], bw)]

    candidates: list[str] = []
    if n in (1, 2):
        pats = (
            {(-1, -1): f"~{var_names[0]}", (0, 1): var_names[0], (0, -1): f"-{var_names[0]}"}
            if n == 1 else (
                lambda x, y: {
                    (0, 1, 1, 0): f"{x} + {y}", (0, 1, -1, 0): f"{x} - {y}", (0, -1, 1, 0): f"{y} - {x}",
                    (0, 0, 0, 1): f"{x} & {y}", (0, 1, 1, -1): f"{x} | {y}", (0, 1, 1, -2): f"{x} ^ {y}",
                    (-1, 0, 0, -1): f"~({x} & {y})", (-1, -1, -1, 1): f"~({x} | {y})", (-1, -1, -1, 2): f"~({x} ^ {y})",
                    (0, 1, 0, -1): f"{x} & ~{y}", (0, 0, 1, -1): f"~{x} & {y}", (-1, 0, -1, 1): f"{x} | ~{y}", (-1, -1, 0, 1): f"~{x} | {y}",
                }
            )(*var_names)
        )
        if hit := pats.get(tuple(sc[i] for i in range(1 << n))):
            candidates.append(hit)

    terms = ([(sc[0], "")] if sc[0] else []) + [
        (sc[m], names[0] if len(names) == 1 else "(" + " & ".join(names) + ")")
        for m in range(1, 1 << n) if sc[m]
        for names in ([var_names[i] for i in range(n) if (m >> i) & 1],)
    ]
    if terms:
        parts = [
            (_fmt_bv_const(c, bw) if idx == 0 else (f"- {-c}" if -16 <= c < 0 else f"+ {_fmt_bv_const(c, bw)}")) if not t
            else ((t if c == 1 else (f"-{t}" if c == -1 else f"{c} * {t}")) if idx == 0 else (f"+ {t}" if c == 1 else (f"- {t}" if c == -1 else (f"+ {c} * {t}" if c > 0 else f"- {-c} * {t}"))))
            for idx, (c, t) in enumerate(terms)
        ]
        candidates.append(" ".join(parts))
    return candidates

_SYMPY_UNOPS = {ast.USub: operator.neg, ast.UAdd: lambda x: x, ast.Invert: lambda x: sp.Integer(-1) - x}
_SYMPY_BINOPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul}

def _sympy_simplify_candidate(expr_str: str, var_names: list[str], bw: int) -> str | None:
    if len(expr_str) > 1024:
        return None
    try:
        tree = ast.parse(expr_str.strip(), mode="eval")
    except SyntaxError:
        return None
    sym_map = {name: sp.Symbol(name, integer=True) for name in var_names}

    def _to_sp(node: ast.AST, depth: int = 0) -> sp.Expr | None:
        if depth > MAX_AST_DEPTH:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return sp.Integer(node.value)
        if isinstance(node, ast.Name):
            return sym_map.get(node.id)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _SYMPY_UNOPS:
            return None if (inner := _to_sp(node.operand, depth + 1)) is None else _SYMPY_UNOPS[type(node.op)](inner)
        if isinstance(node, ast.BinOp) and (lhs := _to_sp(node.left, depth + 1)) is not None and (rhs := _to_sp(node.right, depth + 1)) is not None:
            if type(node.op) in _SYMPY_BINOPS:
                return _SYMPY_BINOPS[type(node.op)](lhs, rhs)
            if isinstance(node.op, ast.Pow) and isinstance(rhs, sp.Integer) and 0 <= int(rhs) <= 16:
                return lhs ** int(rhs)
        return None

    if (sp_expr := _to_sp(tree.body)) is None:
        return None
    expanded, modulus = sp.expand(sp_expr), 1 << bw
    new_terms = [
        (sp.Integer(c_mod) * rest if (c_mod := _to_signed(int(coeff) % modulus, bw)) else None) if coeff.is_Integer else term
        for term in (expanded.args if expanded.is_Add else (expanded,))
        for coeff, rest in (term.as_coeff_Mul(),)
    ]
    kept = [t for t in new_terms if t is not None]
    return str(sp.simplify(sp.Add(*kept) if kept else sp.Integer(0)))

def _simplify_mba_bv(
    orig_bv: z3.BitVecRef, orig_str: str, bw: int, var_order: list[str], env: dict[str, z3.BitVecRef], timeout_ms: int,
) -> dict[str, Any]:
    referenced = _collect_z3_vars(orig_bv)
    active_vars = [v for v in var_order if v in referenced] + [v for v in referenced if v not in var_order]
    candidates = _simba_synthesize(orig_bv, active_vars, bw) if len(active_vars) <= 4 else []
    for extra in (_sympy_simplify_candidate(orig_str, active_vars, bw), _strip_outer_parens(z3_to_infix(z3.simplify(orig_bv)))):
        if extra and extra not in candidates:
            candidates.append(extra)
    best_expr, best_proved, seen = orig_str.strip(), False, set()
    for cand in candidates:
        if not (c_clean := _strip_outer_parens(cand)) or c_clean in seen:
            continue
        seen.add(c_clean)
        try:
            cand_bv = _to_bv(SafeASTZ3Parser(dict(env), default_bitwidth=bw, auto_create=False).parse(c_clean), bw)
        except SymExecInputError:
            continue
        s = _make_solver(timeout_ms)
        a, b = _coerce_bv(orig_bv, cand_bv, orig_bv.size())
        s.add(a != b)
        if s.check() == z3.unsat and (not best_proved or len(c_clean) < len(best_expr)):
            best_expr, best_proved = c_clean, True
    return {"ok": True, "original": orig_str.strip(), "simplified": best_expr, "proved_equivalent": best_proved, "bitwidth": bw, "vars": active_vars}

def _build_var_env(raw_vars: Any, default_bw: int, *, allow_dict: bool) -> tuple[dict[str, z3.BitVecRef], list[str]]:
    env, var_order = {}, []
    if raw_vars is None:
        return env, var_order
    if allow_dict and isinstance(raw_vars, dict):
        items = [(k, _validate_bitwidth(v, default=default_bw)) for k, v in raw_vars.items()]
    elif isinstance(raw_vars, list):
        items = [(v, default_bw) for v in raw_vars]
    else:
        raise SymExecInputError("vars must be a dict {name: bitwidth} or a list of names" if allow_dict else "vars must be a list of variable names")
    for vname, bw in items:
        _req(isinstance(vname, str) and _IDENT_RE.match(vname), f"invalid variable name: {vname!r}")
        env[vname] = z3.BitVec(vname, bw)
        if vname not in var_order:
            var_order.append(vname)
    return env, var_order

def simplify_mba(payload: dict[str, Any]) -> dict[str, Any]:
    """Simplify a Mixed Boolean-Arithmetic (MBA) expression with mandatory Z3 proof."""
    expr_str = payload.get("expr")
    _req(isinstance(expr_str, str) and expr_str.strip(), "simplify_mba requires a non-empty 'expr' string")
    bw, timeout_ms = _validate_bitwidth(payload.get("bitwidth"), default=64), _clamp_timeout_ms(payload.get("timeout_ms"))
    env, var_order = _build_var_env(payload.get("vars"), bw, allow_dict=False)
    orig_bv = _to_bv(SafeASTZ3Parser(env, default_bitwidth=bw, auto_create=True, var_order=var_order).parse(expr_str), bw)
    return _simplify_mba_bv(orig_bv, expr_str, bw, var_order, env, timeout_ms)

# Capstone Disassembler + Bounded Symbolic Lifter (ARM64 / ARM / Thumb / x86)

@dataclass
class DisasmInsn:
    address: int
    mnemonic: str
    op_str: str
    size: int = 4

@dataclass
class TraceStep:
    index: int
    address: int
    mnemonic: str
    op_str: str
    reads: set[str] = field(default_factory=set)
    writes: set[str] = field(default_factory=set)
    reads_mem: bool = False
    writes_mem: bool = False
    supported: bool = True
    skip_reason: str | None = None

_ARCH_ALIASES = {"aarch64": "arm64", "arm64e": "arm64", "arm32": "arm", "amd64": "x86_64", "x64": "x86_64", "i386": "x86", "x86_32": "x86"}
_CS_ARCH_MODE = {
    "arm64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM), "arm": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM),
    "thumb": (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB), "x86_64": (cs.CS_ARCH_X86, cs.CS_MODE_64), "x86": (cs.CS_ARCH_X86, cs.CS_MODE_32),
}

def _normalize_arch(arch: Any) -> str:
    _req(isinstance(arch, str) and arch.strip(), "arch must be specified (arm64, arm, thumb, x86_64, x86)")
    a = _ARCH_ALIASES.get(k := arch.strip().lower().replace("-", "_"), k)
    _req(a in SUPPORTED_ARCHES, f"unsupported arch {arch!r}; expected one of {SUPPORTED_ARCHES}")
    return a

def disassemble_code(code_bytes: bytes, arch: str, base_addr: int = 0, max_insns: int = MAX_SOLVE_PATH_INSNS) -> list[DisasmInsn]:
    md = cs.Cs(*_CS_ARCH_MODE[_normalize_arch(arch)])
    return [DisasmInsn(i.address, i.mnemonic.lower(), i.op_str.strip(), i.size) for _, i in zip(range(max_insns), md.disasm(code_bytes, base_addr))]

def _split_operands(op_str: str) -> list[str]:
    if not op_str.strip():
        return []
    parts, cur, depth = [], [], 0
    for ch in op_str:
        depth = max(0, depth + (ch == "[") - (ch == "]"))
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    return parts + (["".join(cur).strip()] if cur else [])

def _build_x86_regs() -> tuple[dict[str, tuple[str, int, int]], dict[str, tuple[str, int, int]]]:
    r64: dict[str, tuple[str, int, int]] = {"rip": ("rip", 64, 0), "eip": ("rip", 32, 0)}
    r32: dict[str, tuple[str, int, int]] = {"eip": ("eip", 32, 0)}
    for k in "abcd":
        r64.update({f"r{k}x": (f"r{k}x", 64, 0), f"e{k}x": (f"r{k}x", 32, 0), f"{k}x": (f"r{k}x", 16, 0), f"{k}l": (f"r{k}x", 8, 0), f"{k}h": (f"r{k}x", 8, 8)})
        r32.update({f"e{k}x": (f"e{k}x", 32, 0), f"{k}x": (f"e{k}x", 16, 0), f"{k}l": (f"e{k}x", 8, 0), f"{k}h": (f"e{k}x", 8, 8)})
    for k in ("si", "di", "bp", "sp"):
        r64.update({f"r{k}": (f"r{k}", 64, 0), f"e{k}": (f"r{k}", 32, 0), k: (f"r{k}", 16, 0), f"{k}l": (f"r{k}", 8, 0)})
        r32.update({f"e{k}": (f"e{k}", 32, 0), k: (f"e{k}", 16, 0)})
    for i in range(8, 16):
        r64.update({f"r{i}": (f"r{i}", 64, 0), f"r{i}d": (f"r{i}", 32, 0), f"r{i}w": (f"r{i}", 16, 0), f"r{i}b": (f"r{i}", 8, 0)})
    return r64, r32

_X86_64_REGS, _X86_32_REGS = _build_x86_regs()
_ARM32_ALIASES = {"sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12", "sp": "r13", "lr": "r14", "pc": "r15"}
_ARM64_FIXED_REGS = {"xzr": ("xzr", 64, 0), "wzr": ("wzr", 32, 0), "sp": ("sp", 64, 0), "wsp": ("sp", 32, 0), "lr": ("x30", 64, 0), "fp": ("x29", 64, 0), "pc": ("pc", 64, 0)}
_ARM64_SIMD_FP_REG_RE = re.compile(r"(?<![a-z0-9_])(?:[qvdshb](?:[0-9]|[12][0-9]|3[01]))(?:\.[0-9a-z]+)?(?:\[\d+\])?(?![a-z0-9_])", re.IGNORECASE)


def _find_arm64_simd_fp_regs(ops: list[str]) -> list[str]:
    return list(dict.fromkeys(mt.group(0).lower() for op in ops for mt in _ARM64_SIMD_FP_REG_RE.finditer(op)))
_ARM64_INDIRECT_BRANCH_MNEMONICS = frozenset({"br", "blr", "braa", "brab", "blraa", "blrab", "braaz", "brabz", "blraaz", "blrabz"})
_ARM_COND_NAMES = frozenset({"eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"})
_X86_COND_NAMES = frozenset({"e", "z", "ne", "nz", "b", "c", "nae", "ae", "nb", "nc", "be", "na", "a", "nbe", "s", "ns", "o", "no", "l", "nge", "ge", "nl", "le", "ng", "g", "nle"})

class SymbolicState:
    """Bounded Z3 BitVec symbolic CPU & memory state."""

    def __init__(self, arch: str, concrete_state: dict[str, Any] | None = None, memory_writes: Any = None, symbolic_vars: list[str] | None = None) -> None:
        self.arch = _normalize_arch(arch)
        self.ptr_bits = 64 if self.arch in ("arm64", "x86_64") else 32
        self.regs: dict[str, z3.BitVecRef] = {}
        self.init_vars: dict[str, z3.BitVecRef] = {}
        self.flags: dict[str, z3.BoolRef] = {k: z3.Bool(f"init_{k}") for k in ("N", "Z", "C", "V")}
        self.mem: z3.ArrayRef = z3.Array("mem", z3.BitVecSort(self.ptr_bits), z3.BitVecSort(8))
        self.concrete_mem: dict[int, int] = {}
        self.symbolic_slots: dict[str, tuple[z3.BitVecRef, dict[int, z3.BitVecRef]]] = {}
        self.symbolic_mem_written = self.saw_unknown_call = self._cur_reads_mem = self._cur_writes_mem = False
        self.unknown_call_count = self.havoc_count = self._havoc_serial = 0
        self._cur_reads: set[str] = set()
        self._cur_writes: set[str] = set()

        explicit_sym: set[str] = set()
        for r in symbolic_vars or ():
            if isinstance(r, str) and r.strip() and (canon := self._reg_info(r.strip())[0]):
                explicit_sym.add(canon)
                self._ensure_reg(canon)
        if concrete_state:
            _req(isinstance(concrete_state, dict), "concrete_state must be a dict mapping register names to values")
            for rname, rval in concrete_state.items():
                val_int, (canon, width, _) = _parse_int(rval, name=f"concrete_state[{rname}]"), self._reg_info(rname)
                if canon and canon not in explicit_sym:
                    self.write_reg(rname, z3.BitVecVal(val_int, width), track=False)
        if memory_writes:
            self.apply_memory_writes(memory_writes)

    def apply_memory_writes(self, memory_writes: Any) -> None:
        if isinstance(memory_writes, dict):
            entries = [{"address": k, **({"hex": v} if isinstance(v, str) else ({"value": v} if isinstance(v, int) else {"_bad": k}))} for k, v in memory_writes.items()]
        else:
            _req(isinstance(memory_writes, list), "memory_writes must be a dict or list")
            entries = memory_writes
        for item in entries:
            _req(isinstance(item, dict) and "_bad" not in item, "invalid memory_writes entry")
            addr = _parse_int(item.get("address", item.get("addr")), name="memory_write.address")
            if (hex_str := item.get("hex", item.get("data_hex", item.get("bytes_hex")))) is not None:
                self.load_concrete_bytes(addr, _parse_hex_bytes(hex_str, name="memory_write.hex", max_bytes=16_384))
            else:
                _req("value" in item, "memory_write entry must include 'hex' or 'value'")
                size = int(item.get("size", self.ptr_bits // 8))
                self.load_concrete_bytes(addr, (_parse_int(item["value"], name="memory_write.value") & _mask(size * 8)).to_bytes(size, "little"))

    def load_concrete_bytes(self, base_addr: int, data: bytes) -> None:
        m = _mask(self.ptr_bits)
        for i, b in enumerate(data):
            a = (base_addr + i) & m
            self.concrete_mem[a] = b
            self.mem = z3.Store(self.mem, z3.BitVecVal(a, self.ptr_bits), z3.BitVecVal(b, 8))

    def _reg_info(self, name: str) -> tuple[str | None, int, int]:
        r = name.strip().lower()
        if self.arch == "arm64":
            if r in _ARM64_FIXED_REGS:
                return _ARM64_FIXED_REGS[r]
            return (f"x{int(r[1:])}", 64 if r[0] == "x" else 32, 0) if (len(r) >= 2 and r[0] in "xw" and r[1:].isdigit() and 0 <= int(r[1:]) <= 30) else (None, 0, 0)
        if self.arch in ("arm", "thumb"):
            r = _ARM32_ALIASES.get(r, r)
            return (f"r{int(r[1:])}", 32, 0) if (len(r) >= 2 and r[0] == "r" and r[1:].isdigit() and 0 <= int(r[1:]) <= 15) else (None, 0, 0)
        return (_X86_64_REGS if self.arch == "x86_64" else _X86_32_REGS).get(r, (None, 0, 0))

    def canonical_reg(self, name: str) -> str:
        return self._reg_info(name)[0] or name.strip().lower()

    def _ensure_reg(self, canon: str) -> z3.BitVecRef:
        if canon not in self.regs:
            self.regs[canon] = self.init_vars[canon] = z3.BitVec(canon, self.ptr_bits)
        return self.regs[canon]

    def read_reg(self, name: str, *, track: bool = True) -> z3.BitVecRef:
        if self.arch == "arm64" and (r := name.strip().lower()) in ("xzr", "wzr"):
            return z3.BitVecVal(0, 64 if r == "xzr" else 32)
        canon, width, offset = self._reg_info(name)
        _req(canon is not None, f"unknown register {name!r} for arch {self.arch}")
        if track:
            self._cur_reads.add(canon)
        full = self._ensure_reg(canon)
        return full if (width == self.ptr_bits and offset == 0) else z3.Extract(offset + width - 1, offset, full)

    def write_reg(self, name: str, val: z3.BitVecRef, *, track: bool = True) -> None:
        if self.arch == "arm64" and name.strip().lower() in ("xzr", "wzr"):
            return
        canon, width, offset = self._reg_info(name)
        _req(canon is not None, f"unknown register {name!r} for arch {self.arch}")
        if track:
            self._cur_writes.add(canon)
        v = _to_bv(val, width)
        if width == self.ptr_bits and offset == 0:
            self.regs[canon] = v
        elif self.arch in ("arm64", "x86_64") and width == 32 and offset == 0:
            self.regs[canon] = z3.ZeroExt(32, v)
        else:
            full = self._ensure_reg(canon)
            parts = ([z3.Extract(self.ptr_bits - 1, offset + width, full)] if offset + width < self.ptr_bits else []) + [v] + ([z3.Extract(offset - 1, 0, full)] if offset > 0 else [])
            self.regs[canon] = z3.Concat(*parts) if len(parts) > 1 else parts[0]

    def read_mem(self, addr: z3.BitVecRef, num_bytes: int, *, track: bool = True) -> z3.BitVecRef:
        self._cur_reads_mem = self._cur_reads_mem or track
        addr_bv, m = _to_bv(addr, self.ptr_bits), _mask(self.ptr_bits)
        simp_addr = z3.simplify(addr_bv)
        if not self.symbolic_mem_written and z3.is_bv_value(simp_addr):
            base = simp_addr.as_long()
            if all(((base + i) & m) in self.concrete_mem for i in range(num_bytes)):
                return z3.BitVecVal(sum(self.concrete_mem[(base + i) & m] << (8 * i) for i in range(num_bytes)), num_bytes * 8)
        if (entry := self.symbolic_slots.get(str(simp_addr))) is not None and all(i in entry[1] for i in range(num_bytes)):
            ordered = [entry[1][i] for i in range(num_bytes - 1, -1, -1)]
            return ordered[0] if num_bytes == 1 else z3.Concat(*ordered)
        be = [z3.Select(self.mem, addr_bv + z3.BitVecVal(i, self.ptr_bits)) for i in range(num_bytes - 1, -1, -1)]
        return be[0] if num_bytes == 1 else z3.Concat(*be)

    def _invalidate_slots(self, simp_addr: z3.BitVecRef, num_bytes: int) -> None:
        for key in list(self.symbolic_slots):
            base_expr, bmap = self.symbolic_slots[key]
            if not z3.is_bv_value(delta := z3.simplify(simp_addr - base_expr)):
                del self.symbolic_slots[key]
                continue
            d = _to_signed(delta.as_long(), self.ptr_bits)
            for j in [j for j in bmap if d <= j < d + num_bytes]:
                del bmap[j]
            if not bmap:
                del self.symbolic_slots[key]

    def havoc_memory(self) -> None:
        self.mem = z3.Array(f"mem_havoc_{self._havoc_serial_next()}", z3.BitVecSort(self.ptr_bits), z3.BitVecSort(8))
        self.concrete_mem, self.symbolic_slots, self.symbolic_mem_written = {}, {}, True

    def write_mem(self, addr: z3.BitVecRef, val: z3.BitVecRef, num_bytes: int, *, track: bool = True) -> None:
        self._cur_writes_mem = self._cur_writes_mem or track
        addr_bv, val_bv = _to_bv(addr, self.ptr_bits), _to_bv(val, num_bytes * 8)
        simp_addr, simp_val = z3.simplify(addr_bv), z3.simplify(val_bv)
        self._invalidate_slots(simp_addr, num_bytes)
        if z3.is_bv_value(simp_addr) and z3.is_bv_value(simp_val):
            self.load_concrete_bytes(simp_addr.as_long(), (simp_val.as_long() & _mask(num_bytes * 8)).to_bytes(num_bytes, "little"))
            return
        self.symbolic_mem_written = True
        entry = self.symbolic_slots.setdefault(str(simp_addr), (simp_addr, {}))
        for i in range(num_bytes):
            entry[1][i] = bv = z3.simplify(z3.Extract(8 * i + 7, 8 * i, simp_val))
            self.mem = z3.Store(self.mem, addr_bv + z3.BitVecVal(i, self.ptr_bits), bv)

    def _havoc_serial_next(self) -> int:
        self._havoc_serial += 1
        return self._havoc_serial

    def fresh_havoc_reg(self, name: str, tag: str) -> None:
        canon, width, _ = self._reg_info(name)
        if canon is not None and canon not in ("xzr", "wzr", *_PC_CANONS):
            self.havoc_count += 1
            self.write_reg(name, z3.BitVec(f"{tag}_{canon}_{self._havoc_serial_next()}", width or self.ptr_bits))

    def havoc_flags(self) -> None:
        self.flags = {k: z3.Bool(f"havoc_flag_{k}_{self._havoc_serial_next()}") for k in ("N", "Z", "C", "V")}
        self._cur_writes.add("FLAGS")

    def _set_nzcv(self, n: z3.BoolRef, z: z3.BoolRef, c: z3.BoolRef, v: z3.BoolRef) -> None:
        self.flags.update({"N": n, "Z": z, "C": c, "V": v})
        self._cur_writes.add("FLAGS")

    def set_flags_add(self, a: z3.BitVecRef, b: z3.BitVecRef, res: z3.BitVecRef) -> None:
        z0 = z3.BitVecVal(0, res.size())
        self._set_nzcv(res < z0, res == z0, z3.ULT(res, a), z3.And((a < z0) == (b < z0), (res < z0) != (a < z0)))

    def set_flags_sub(self, a: z3.BitVecRef, b: z3.BitVecRef, res: z3.BitVecRef) -> None:
        z0 = z3.BitVecVal(0, res.size())
        self._set_nzcv(res < z0, res == z0, z3.UGE(a, b) if self.arch in ("arm64", "arm", "thumb") else z3.ULT(a, b), z3.And((a < z0) != (b < z0), (res < z0) != (a < z0)))

    def set_flags_logic(self, res: z3.BitVecRef) -> None:
        z0 = z3.BitVecVal(0, res.size())
        self._set_nzcv(res < z0, res == z0, z3.BoolVal(False), z3.BoolVal(False))

    def eval_condition(self, cond: str) -> z3.BoolRef:
        self._cur_reads.add("FLAGS")
        c, N, Z, C, V = cond.lower(), self.flags["N"], self.flags["Z"], self.flags["C"], self.flags["V"]
        nZ, nC, nN, nV, ge, lt, gt, le = z3.Not(Z), z3.Not(C), z3.Not(N), z3.Not(V), N == V, N != V, z3.And(z3.Not(Z), N == V), z3.Or(Z, N != V)
        table = (
            {"eq": Z, "ne": nZ, "cs": C, "hs": C, "cc": nC, "lo": nC, "mi": N, "pl": nN, "vs": V, "vc": nV, "hi": z3.And(C, nZ), "ls": z3.Or(nC, Z), "ge": ge, "lt": lt, "gt": gt, "le": le, "al": z3.BoolVal(True), "nv": z3.BoolVal(True)}
            if self.arch in ("arm64", "arm", "thumb") else
            {"e": Z, "z": Z, "ne": nZ, "nz": nZ, "b": C, "c": C, "nae": C, "ae": nC, "nb": nC, "nc": nC, "be": z3.Or(C, Z), "na": z3.Or(C, Z), "a": z3.And(nC, nZ), "nbe": z3.And(nC, nZ), "s": N, "ns": nN, "o": V, "no": nV, "l": lt, "nge": lt, "ge": ge, "nl": ge, "le": le, "ng": le, "g": gt, "nle": gt}
        )
        _req(c in table, f"unsupported condition code {cond!r} for {self.arch}")
        return table[c]

    def env_for_constraints(self) -> dict[str, z3.BitVecRef]:
        env = dict(self.regs)
        if self.arch == "arm64":
            env.update({"xzr": z3.BitVecVal(0, 64), "wzr": z3.BitVecVal(0, 32)})
            env.update({f"w{i}": z3.Extract(31, 0, self.regs[f"x{i}"]) for i in range(31) if f"x{i}" in self.regs})
            env.update({a: self.regs[c] for a, c in (("lr", "x30"), ("fp", "x29")) if c in self.regs})
        elif self.arch in ("x86_64", "x86"):
            for alias, (canon, width, off) in (_X86_64_REGS if self.arch == "x86_64" else _X86_32_REGS).items():
                if canon in self.regs and alias not in env:
                    env[alias] = z3.Extract(off + width - 1, off, self.regs[canon])
        else:
            env.update({a: self.regs[c] for a, c in _ARM32_ALIASES.items() if c in self.regs})
        return env

_ARM64_LOGIC_OPS = {"and": operator.and_, "ands": operator.and_, "orr": operator.or_, "eor": operator.xor, "orn": lambda a, b: a | ~b, "bic": lambda a, b: a & ~b, "bics": lambda a, b: a & ~b, "eon": lambda a, b: a ^ ~b}
_SHIFT_OPS = {"lsl": operator.lshift, "lslv": operator.lshift, "shl": operator.lshift, "sal": operator.lshift, "lsr": z3.LShR, "lsrv": z3.LShR, "shr": z3.LShR, "asr": operator.rshift, "asrv": operator.rshift, "sar": operator.rshift, "ror": z3.RotateRight, "rorv": z3.RotateRight, "rol": z3.RotateLeft}
_ARM64_LOAD_SPECS = {"ldr": (0, False), "ldur": (0, False), "ldrb": (1, False), "ldurb": (1, False), "ldrh": (2, False), "ldurh": (2, False), "ldrsw": (4, True), "ldursw": (4, True), "ldrsh": (2, True), "ldursh": (2, True), "ldrsb": (1, True), "ldursb": (1, True)}
_ARM64_STORE_SPECS = {"str": 0, "stur": 0, "strb": 1, "sturb": 1, "strh": 2, "sturh": 2}
_ARM32_ALU_OPS: dict[str, tuple[Callable[[z3.BitVecRef, z3.BitVecRef], z3.BitVecRef], str]] = {
    "add": (operator.add, "add"), "sub": (operator.sub, "sub"), "rsb": (lambda a, b: b - a, "rsb"),
    "and": (operator.and_, "logic"), "orr": (operator.or_, "logic"), "eor": (operator.xor, "logic"),
    "bic": (lambda a, b: a & ~b, "logic"), "mul": (operator.mul, "logic"),
    "lsl": (lambda a, b: a << (b & z3.BitVecVal(31, 32)), "logic"), "lsr": (lambda a, b: z3.LShR(a, b & z3.BitVecVal(31, 32)), "logic"),
    "asr": (lambda a, b: a >> (b & z3.BitVecVal(31, 32)), "logic"), "ror": (lambda a, b: z3.RotateRight(a, b & z3.BitVecVal(31, 32)), "logic"),
}
_X86_ALU_OPS = {"add": (operator.add, "add"), "sub": (operator.sub, "sub"), "and": (operator.and_, "logic"), "or": (operator.or_, "logic"), "xor": (operator.xor, "logic")}
_X86_MEM_SIZES = (("qword ptr", 8), ("dword ptr", 4), ("word ptr", 2), ("byte ptr", 1))

class SymbolicLifter:
    """Lifts bounded Capstone instructions into a SymbolicState."""

    _CALL_MNEMONICS = {"arm64": frozenset({"bl", "blr", "blraa", "blrab", "blraaz", "blrabz"}), "arm": frozenset({"bl", "blx"}), "thumb": frozenset({"bl", "blx"}), "x86": frozenset({"call"}), "x86_64": frozenset({"call"})}
    _SYSCALL_MNEMONICS = frozenset({"svc", "syscall", "sysenter", "int", "swi"})
    _STORE_MNEMONICS = frozenset({"str", "stur", "strb", "sturb", "strh", "sturh", "stp", "stnp", "stlr", "stlrb", "stlrh", "push"})
    _NO_REG_DEST = _STORE_MNEMONICS | frozenset({"cmp", "cmn", "tst", "teq", "fcmp", "fcmpe", "ccmp", "ccmn", "test", "b", "br", "ret", "cbz", "cbnz", "tbz", "tbnz", "jmp"})
    _CALLER_SAVED = {
        "arm64": [f"x{i}" for i in range(19)], "arm": ["r0", "r1", "r2", "r3", "r12", "r14"], "thumb": ["r0", "r1", "r2", "r3", "r12", "r14"],
        "x86_64": ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"], "x86": ["eax", "ecx", "edx"],
    }

    def __init__(self, state: SymbolicState) -> None:
        self.state, self.steps, self._cur_step_idx, self._cur_skip_reason = state, [], 0, None

    def _apply_flags(self, fkind: str, a: z3.BitVecRef, b: z3.BitVecRef, res: z3.BitVecRef) -> None:
        st = self.state
        {"add": st.set_flags_add, "sub": st.set_flags_sub, "rsb": lambda x, y, r: st.set_flags_sub(y, x, r)}.get(fkind, lambda _x, _y, r: st.set_flags_logic(r))(a, b, res)

    def step(self, insn: DisasmInsn, idx: int) -> tuple[bool, z3.BoolRef | None]:
        st = self.state
        self._cur_step_idx, self._cur_skip_reason = idx, None
        st._cur_reads, st._cur_writes, st._cur_reads_mem, st._cur_writes_mem = set(), set(), False, False
        st.regs[{"x86_64": "rip", "x86": "eip", "arm": "r15", "thumb": "r15"}.get(st.arch, "pc")] = z3.BitVecVal(insn.address + insn.size, st.ptr_bits)
        lift = self._lift_arm64 if st.arch == "arm64" else (self._lift_arm32 if st.arch in ("arm", "thumb") else self._lift_x86)
        is_branch, pred, supported = lift(insn)
        self._post_step_soundness(insn, supported)
        self.steps.append(TraceStep(idx, insn.address, insn.mnemonic, insn.op_str, set(st._cur_reads), set(st._cur_writes), st._cur_reads_mem, st._cur_writes_mem, supported, self._cur_skip_reason))
        return is_branch, pred

    def _post_step_soundness(self, insn: DisasmInsn, supported: bool) -> None:
        st = self.state
        m = insn.mnemonic.lower().split(".")[0] if st.arch in ("arm", "thumb") else insn.mnemonic.lower()
        if (is_sys := m in self._SYSCALL_MNEMONICS) or m in self._CALL_MNEMONICS.get(st.arch, frozenset()):
            st.saw_unknown_call, st.unknown_call_count = True, st.unknown_call_count + 1
            for reg in self._CALLER_SAVED[st.arch]:
                st.fresh_havoc_reg(reg, f"{'sys' if is_sys else 'call'}{self._cur_step_idx}")
            st.havoc_flags()
            if is_sys:
                st.havoc_memory()
            return
        if supported:
            return
        ops = _split_operands(insn.op_str)
        self._cur_skip_reason = self._cur_skip_reason or "unsupported_instruction"
        dests = ops[:2] if m in ("ldp", "ldnp", "ldpsw", "ldaxp", "ldxp", "xchg", "xadd", "cmpxchg") else ([] if (m in self._NO_REG_DEST or not ops) else [ops[0]])
        for d in dests:
            if st._reg_info(d)[0] is not None:
                st.fresh_havoc_reg(d, f"havoc{self._cur_step_idx}")
        if m in self._STORE_MNEMONICS or (ops and "[" in ops[0] and st.arch in ("x86", "x86_64")):
            st.havoc_memory()
        st.havoc_flags()
        if m in ("push", "pop", "ldm", "stm", "ldmia", "stmdb", "stmia", "ldmdb"):
            st.fresh_havoc_reg("sp" if st.arch in ("arm64", "arm", "thumb") else ("rsp" if st.arch == "x86_64" else "esp"), f"havoc{self._cur_step_idx}")

    def _arm_imm(self, tok: str) -> int:
        return int(tok.strip().lstrip("#"), 0)

    def _arm64_read(self, tok: str, width: int, mod: str | None = None) -> z3.BitVecRef:
        t = tok.strip()
        val = z3.BitVecVal(self._arm_imm(t), width) if (t.startswith("#") or _SIGNED_INT_RE.match(t)) else self.state.read_reg(t)
        if not mod or not (parts := mod.strip().lower().split()):
            return _to_bv(val, width)
        op, amt = parts[0], (self._arm_imm(parts[1]) if len(parts) > 1 else 0)
        if op in ("lsl", "lsr", "asr", "ror"):
            v = _to_bv(val, width)
            return _SHIFT_OPS[op](v, z3.BitVecVal(amt, width)) if amt else v
        if len(op) == 4 and op[:3] in ("uxt", "sxt") and op[3] in "bhwx":
            ext = z3.Extract(min({"b": 8, "h": 16, "w": 32, "x": 64}[op[3]], val.size()) - 1, 0, val)
            v = (z3.ZeroExt if op[0] == "u" else z3.SignExt)(width - ext.size(), ext) if width > ext.size() else _to_bv(ext, width)
            return (v << z3.BitVecVal(amt, width)) if amt else v
        return _to_bv(val, width)

    def _arm64_mem(self, ops: list[str], mem_idx: int) -> tuple[z3.BitVecRef, tuple[str, z3.BitVecRef] | None]:
        mem_tok = ops[mem_idx].strip()
        pre, inner = mem_tok.endswith("!"), mem_tok.rstrip("!").strip()
        _req(inner.startswith("[") and inner.endswith("]"), f"invalid ARM64 memory operand: {mem_tok}")
        inner_ops = _split_operands(inner[1:-1])
        base_reg, base_val = inner_ops[0].strip(), self.state.read_reg(inner_ops[0].strip())
        addr = base_val + self._arm64_read(inner_ops[1], 64, mod=inner_ops[2] if len(inner_ops) >= 3 else None) if len(inner_ops) >= 2 else base_val
        if not pre and mem_idx + 1 < len(ops) and ((post := ops[mem_idx + 1].strip()).startswith("#") or _SIGNED_INT_RE.match(post)):
            return addr, (base_reg, base_val + z3.BitVecVal(self._arm_imm(post), 64))
        return addr, ((base_reg, addr) if pre else None)

    def _lift_arm64(self, insn: DisasmInsn) -> tuple[bool, z3.BoolRef | None, bool]:
        st, m, ops = self.state, insn.mnemonic, _split_operands(insn.op_str)
        if m in ("nop", "hint", "dmb", "dsb", "isb", "paciasp", "autiasp", "bti", "ret", "br", "blr", "bl"):
            if m in ("br", "blr") and ops:
                st.read_reg(ops[0])
            return False, None, True
        if m == "b" or m.startswith("b."):
            return True, (z3.BoolVal(True) if m == "b" else st.eval_condition(m[2:])), True
        if m in ("cbz", "cbnz", "tbz", "tbnz") and len(ops) >= (3 if m[0] == "t" else 2):
            v = st.read_reg(ops[0]) if m[0] == "c" else z3.Extract(bit := self._arm_imm(ops[1]), bit, st.read_reg(ops[0]))
            return True, (v == 0 if m in ("cbz", "tbz") else v != 0), True
        if not ops:
            return False, None, False

        if simd := _find_arm64_simd_fp_regs(ops):
            self._cur_skip_reason = f"unsupported_simd_fp_register:{','.join(simd)}"
            dc, dw, _ = st._reg_info(ops[0])
            if dc is not None and dc not in ("xzr", "wzr") and m not in ("str", "stur", "strb", "sturb", "strh", "sturh", "stp", "cmp", "cmn", "tst", "fcmp", "fcmpe"):
                st.write_reg(ops[0], z3.BitVec(f"havoc_{dc}_{self._cur_step_idx}", dw or 64))
            elif m in ("ldr", "ldur", "str", "stur", "ldp", "stp") and len(ops) > (mi := 2 if m in ("ldp", "stp") else 1) and "[" in ops[mi]:
                try:
                    if wb := self._arm64_mem(ops, mi)[1]:
                        st.write_reg(*wb)
                except SymExecInputError:
                    pass
            return False, None, False

        w = st._reg_info(ops[0])[1] or 64
        if m in ("mov", "movz", "movn", "mvn") and len(ops) >= 2:
            val = self._arm64_read(ops[1], w, mod=ops[2] if len(ops) >= 3 and m != "mov" else None)
            st.write_reg(ops[0], ~val if m in ("movn", "mvn") else val)
        elif m == "movk" and len(ops) >= 2:
            imm, sh = self._arm_imm(ops[1]) & 0xFFFF, (self._arm_imm(ops[2].split()[-1]) if len(ops) >= 3 and ops[2].lower().startswith("lsl") else 0)
            st.write_reg(ops[0], (st.read_reg(ops[0]) & z3.BitVecVal(~(0xFFFF << sh), w)) | z3.BitVecVal(imm << sh, w))
        elif m in ("adr", "adrp") and len(ops) >= 2:
            t = self._arm_imm(ops[1])
            st.write_reg(ops[0], z3.BitVecVal(t & ~0xFFF if m == "adrp" else t, 64))
        elif m in ("add", "adds", "sub", "subs", "neg", "negs") and len(ops) >= (2 if m.startswith("neg") else 3):
            is_add = m.startswith("add")
            a = z3.BitVecVal(0, w) if m.startswith("neg") else self._arm64_read(ops[1], w)
            b = self._arm64_read(ops[1], w, mod=ops[2] if len(ops) >= 3 else None) if m.startswith("neg") else self._arm64_read(ops[2], w, mod=ops[3] if len(ops) >= 4 else None)
            res = (a + b) if is_add else (a - b)
            st.write_reg(ops[0], res)
            if m.endswith("s"):
                self._apply_flags("add" if is_add else "sub", a, b, res)
        elif m in ("mul", "madd", "msub") and len(ops) >= (3 if m == "mul" else 4):
            prod = self._arm64_read(ops[1], w) * self._arm64_read(ops[2], w)
            st.write_reg(ops[0], prod if m == "mul" else (self._arm64_read(ops[3], w) + prod if m == "madd" else self._arm64_read(ops[3], w) - prod))
        elif m in ("umull", "smull") and len(ops) >= 3:
            a, b, ext = st.read_reg(ops[1]), st.read_reg(ops[2]), (z3.ZeroExt if m == "umull" else z3.SignExt)
            st.write_reg(ops[0], ext(64 - a.size(), a) * ext(64 - b.size(), b))
        elif m in ("udiv", "sdiv") and len(ops) >= 3:
            a, b, z0 = self._arm64_read(ops[1], w), self._arm64_read(ops[2], w), z3.BitVecVal(0, w)
            st.write_reg(ops[0], z3.If(b == z0, z0, z3.UDiv(a, b) if m == "udiv" else (a / b)))
        elif m in _ARM64_LOGIC_OPS and len(ops) >= 3:
            res = _ARM64_LOGIC_OPS[m](self._arm64_read(ops[1], w), self._arm64_read(ops[2], w, mod=ops[3] if len(ops) >= 4 else None))
            st.write_reg(ops[0], res)
            if m in ("ands", "bics"):
                st.set_flags_logic(res)
        elif m in ("lsl", "lsr", "asr", "ror", "lslv", "lsrv", "asrv", "rorv") and len(ops) >= 3:
            st.write_reg(ops[0], _SHIFT_OPS[m](self._arm64_read(ops[1], w), self._arm64_read(ops[2], w) & z3.BitVecVal(w - 1, w)))
        elif m in ("uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw") and len(ops) >= 2:
            src = st.read_reg(ops[1])
            low = z3.Extract(min({"b": 8, "h": 16, "w": 32}[m[-1]], src.size()) - 1, 0, src)
            st.write_reg(ops[0], (z3.ZeroExt if m[0] == "u" else z3.SignExt)(w - low.size(), low))
        elif m in ("ubfx", "sbfx", "ubfm", "sbfm", "bfm", "bfi") and len(ops) >= 4:
            src, p2, p3 = self._arm64_read(ops[1], w), self._arm_imm(ops[2]), self._arm_imm(ops[3])
            if m in ("ubfx", "sbfx"):
                fb = z3.Extract(min(w - 1, p2 + p3 - 1), p2, src)
                res = (z3.ZeroExt if m == "ubfx" else z3.SignExt)(w - fb.size(), fb)
            elif m == "bfi":
                fb = z3.Extract(p3 - 1, 0, src)
                res = (st.read_reg(ops[0]) & z3.BitVecVal(~(((1 << p3) - 1) << p2), w)) | (z3.ZeroExt(w - p3, fb) << z3.BitVecVal(p2, w))
            elif (imms := p3 % w) >= (immr := p2 % w):
                fb = z3.Extract(imms, immr, src)
                res = ((st.read_reg(ops[0]) & z3.BitVecVal(~((1 << fb.size()) - 1), w)) | z3.ZeroExt(w - fb.size(), fb)) if m == "bfm" else (((z3.ZeroExt if m == "ubfm" else z3.SignExt)(w - fb.size(), fb)) if fb.size() < w else fb)
            else:
                wbf, lsb = imms + 1, (w - immr) % w
                sh = (z3.SignExt if m == "sbfm" else z3.ZeroExt)(w - wbf, z3.Extract(wbf - 1, 0, src)) << z3.BitVecVal(lsb, w)
                res = ((st.read_reg(ops[0]) & z3.BitVecVal(~(((1 << wbf) - 1) << lsb), w)) | sh) if m == "bfm" else sh
            st.write_reg(ops[0], res)
        elif m in ("cmp", "cmn", "tst") and len(ops) >= 2:
            a = st.read_reg(ops[0])
            b = self._arm64_read(ops[1], a.size(), mod=ops[2] if len(ops) >= 3 else None)
            self._apply_flags("sub" if m == "cmp" else ("add" if m == "cmn" else "logic"), a, b, (a - b) if m == "cmp" else ((a + b) if m == "cmn" else (a & b)))
        elif m in ("csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg") and len(ops) >= (4 if m.startswith("cs") and m not in ("cset", "csetm") else (2 if m in ("cset", "csetm") else 3)):
            if m in ("cset", "csetm"):
                st.write_reg(ops[0], z3.If(st.eval_condition(ops[1]), z3.BitVecVal(1 if m == "cset" else -1, w), z3.BitVecVal(0, w)))
            elif m in ("cinc", "cinv", "cneg"):
                a = self._arm64_read(ops[1], w)
                st.write_reg(ops[0], z3.If(st.eval_condition(ops[2]), {"cinc": a + 1, "cinv": ~a, "cneg": -a}[m], a))
            else:
                a, b = self._arm64_read(ops[1], w), self._arm64_read(ops[2], w)
                st.write_reg(ops[0], z3.If(st.eval_condition(ops[3]), a, {"csel": b, "csinc": b + 1, "csinv": ~b, "csneg": -b}[m]))
        elif (m in _ARM64_LOAD_SPECS or m in _ARM64_STORE_SPECS or m in ("ldp", "stp")) and len(ops) >= (3 if m in ("ldp", "stp") else 2):
            addr, wb = self._arm64_mem(ops, 2 if m in ("ldp", "stp") else 1)
            if m in _ARM64_LOAD_SPECS:
                nb, signed = _ARM64_LOAD_SPECS[m]
                raw = st.read_mem(addr, nb or w // 8)
                st.write_reg(ops[0], ((z3.SignExt if signed else z3.ZeroExt)(w - raw.size(), raw)) if raw.size() < w else raw)
            elif m in _ARM64_STORE_SPECS:
                st.write_mem(addr, val := st.read_reg(ops[0]), _ARM64_STORE_SPECS[m] or val.size() // 8)
            else:
                nb = (w if m == "ldp" else st.read_reg(ops[0]).size()) // 8
                for k, op in enumerate(ops[:2]):
                    ea = addr + z3.BitVecVal(k * nb, 64) if k else addr
                    st.write_reg(op, st.read_mem(ea, nb)) if m == "ldp" else st.write_mem(ea, st.read_reg(op), nb)
            if wb:
                st.write_reg(*wb)
        else:
            return False, None, False
        return False, None, True

    def _arm32_read(self, tok: str, shift_tok: str | None = None) -> z3.BitVecRef:
        t = tok.strip()
        val = z3.BitVecVal(self._arm_imm(t), 32) if (t.startswith("#") or _SIGNED_INT_RE.match(t)) else self.state.read_reg(t)
        if shift_tok and len(parts := shift_tok.strip().lower().split()) >= 2 and parts[0] in ("lsl", "lsr", "asr", "ror"):
            return _SHIFT_OPS[parts[0]](val, self._arm32_read(parts[1]) & z3.BitVecVal(31, 32))
        return _to_bv(val, 32)

    def _lift_arm32(self, insn: DisasmInsn) -> tuple[bool, z3.BoolRef | None, bool]:
        st, m, ops = self.state, insn.mnemonic.split(".")[0], _split_operands(insn.op_str)
        if m in ("nop", "it", "ite", "itt", "bx", "bl", "blx"):
            return False, None, True
        if m == "b" or (len(m) == 3 and m[0] == "b" and m[1:] in _ARM_COND_NAMES):
            return True, (z3.BoolVal(True) if m == "b" else st.eval_condition(m[1:])), True
        if m in ("cbz", "cbnz") and len(ops) >= 2:
            rv = st.read_reg(ops[0])
            return True, (rv == 0 if m == "cbz" else rv != 0), True
        if not ops:
            return False, None, False

        set_flags = m.endswith("s") and m not in ("rsb", "bls")
        bm = m[:-1] if set_flags and m not in ("cmp", "cmn", "tst", "teq") else m
        if bm in ("mov", "mvn") and len(ops) >= 2:
            res = self._arm32_read(ops[1], ops[2] if len(ops) >= 3 else None)
            res = ~res if bm == "mvn" else res
            st.write_reg(ops[0], res)
            if set_flags:
                st.set_flags_logic(res)
        elif bm in ("movw", "movt") and len(ops) >= 2:
            imm = self._arm_imm(ops[1]) & 0xFFFF
            st.write_reg(ops[0], z3.BitVecVal(imm, 32) if bm == "movw" else ((st.read_reg(ops[0]) & z3.BitVecVal(0xFFFF, 32)) | z3.BitVecVal(imm << 16, 32)))
        elif bm in _ARM32_ALU_OPS and len(ops) >= 2:
            a, b = (self._arm32_read(ops[0]), self._arm32_read(ops[1])) if len(ops) == 2 else (self._arm32_read(ops[1]), self._arm32_read(ops[2], ops[3] if len(ops) >= 4 else None))
            fn, fkind = _ARM32_ALU_OPS[bm]
            res = fn(a, b)
            st.write_reg(ops[0], res)
            if set_flags:
                self._apply_flags(fkind, a, b, res)
        elif m in ("cmp", "cmn", "tst", "teq") and len(ops) >= 2:
            a, b = self._arm32_read(ops[0]), self._arm32_read(ops[1], ops[2] if len(ops) >= 3 else None)
            self._apply_flags("sub" if m == "cmp" else ("add" if m == "cmn" else "logic"), a, b, (a - b) if m == "cmp" else ((a + b) if m == "cmn" else ((a & b) if m == "tst" else (a ^ b))))
        elif m in ("ldr", "ldrb", "ldrh", "str", "strb", "strh") and len(ops) >= 2 and (mt := ops[1].rstrip("!").strip()).startswith("[") and mt.endswith("]"):
            inner = _split_operands(mt[1:-1])
            addr = self._arm32_read(inner[0]) + (self._arm32_read(inner[1], inner[2] if len(inner) >= 3 else None) if len(inner) >= 2 else 0)
            nb = 1 if m.endswith("b") else (2 if m.endswith("h") else 4)
            if m.startswith("ldr"):
                raw = st.read_mem(addr, nb)
                st.write_reg(ops[0], z3.ZeroExt(32 - raw.size(), raw) if raw.size() < 32 else raw)
            else:
                st.write_mem(addr, st.read_reg(ops[0]), nb)
        else:
            return False, None, False
        return False, None, True

    def _x86_mem_ref(self, tok: str, default_bytes: int) -> tuple[z3.BitVecRef, int]:
        st, acc = self.state, z3.BitVecVal(0, self.state.ptr_bits)
        for part in re.findall(r"[+-]?[^+-]+", tok[tok.index("[") + 1 : tok.rindex("]")].strip()):
            if not (t := part.strip()):
                continue
            neg, t = t.startswith("-"), t.lstrip("+-").strip()
            if "*" in t:
                ps = [p.strip() for p in t.split("*")]
                _req(len(ps) == 2, f"unsupported x86 scale term: {t}")
                scale, reg = (int(ps[0], 0), ps[1]) if _UNSIGNED_INT_RE.match(ps[0]) else (int(ps[1], 0), ps[0])
                term = _to_bv(st.read_reg(reg), st.ptr_bits) * z3.BitVecVal(scale, st.ptr_bits)
            else:
                term = z3.BitVecVal(int(t, 0), st.ptr_bits) if _UNSIGNED_INT_RE.match(t) else _to_bv(st.read_reg(t), st.ptr_bits)
            acc = (acc - term) if neg else (acc + term)
        return acc, next((sz for kw, sz in _X86_MEM_SIZES if kw in tok.lower()), default_bytes)

    def _x86_op_width(self, tok: str) -> int:
        if "[" in tok and "]" in tok:
            return next((sz for kw, sz in _X86_MEM_SIZES if kw in tok.lower()), self.state.ptr_bits // 8) * 8
        canon, width, _ = self.state._reg_info(tok)
        return width if canon else self.state.ptr_bits

    def _x86_read(self, tok: str, width: int) -> z3.BitVecRef:
        t = tok.strip()
        if "[" in t and "]" in t:
            return _to_bv(self.state.read_mem(*self._x86_mem_ref(t, width // 8)), width)
        return z3.BitVecVal(int(t, 0), width) if _SIGNED_INT_RE.match(t) else _to_bv(self.state.read_reg(t), width)

    def _x86_write(self, tok: str, val: z3.BitVecRef, width: int) -> None:
        t = tok.strip()
        if "[" in t and "]" in t:
            addr, nb = self._x86_mem_ref(t, width // 8)
            self.state.write_mem(addr, val, nb)
        else:
            self.state.write_reg(t, _to_bv(val, width))

    def _lift_x86(self, insn: DisasmInsn) -> tuple[bool, z3.BoolRef | None, bool]:
        st, m, ops = self.state, insn.mnemonic, _split_operands(insn.op_str)
        if m in ("nop", "endbr64", "endbr32", "ret", "call", "leave"):
            return False, None, True
        if m == "jmp" or (m.startswith("j") and m[1:] in _X86_COND_NAMES):
            return True, (z3.BoolVal(True) if m == "jmp" else st.eval_condition(m[1:])), True
        if not ops:
            return False, None, False
        w = self._x86_op_width(ops[0])
        if m == "mov" and len(ops) == 2:
            self._x86_write(ops[0], self._x86_read(ops[1], w), w)
        elif m in ("movzx", "movsx", "movsxd") and len(ops) == 2:
            src = self._x86_read(ops[1], self._x86_op_width(ops[1]))
            self._x86_write(ops[0], ((z3.ZeroExt if m == "movzx" else z3.SignExt)(w - src.size(), src)) if src.size() < w else _to_bv(src, w), w)
        elif m == "lea" and len(ops) == 2 and "[" in ops[1] and "]" in ops[1]:
            self._x86_write(ops[0], _to_bv(self._x86_mem_ref(ops[1], st.ptr_bits // 8)[0], w), w)
        elif m == "xchg" and len(ops) == 2:
            a, b = self._x86_read(ops[0], w), self._x86_read(ops[1], w)
            self._x86_write(ops[0], b, w)
            self._x86_write(ops[1], a, w)
        elif m in _X86_ALU_OPS and len(ops) == 2:
            a, b = self._x86_read(ops[0], w), self._x86_read(ops[1], w)
            fn, fkind = _X86_ALU_OPS[m]
            res = fn(a, b)
            self._x86_write(ops[0], res, w)
            self._apply_flags(fkind, a, b, res)
        elif m in ("inc", "dec", "neg", "not") and len(ops) == 1:
            a, one = self._x86_read(ops[0], w), z3.BitVecVal(1, w)
            res = ~a if m == "not" else ((a + one) if m == "inc" else ((a - one) if m == "dec" else -a))
            self._x86_write(ops[0], res, w)
            if m != "not":
                self._apply_flags("add" if m == "inc" else "sub", a if m != "neg" else z3.BitVecVal(0, w), one if m != "neg" else a, res)
        elif m == "imul" and len(ops) in (2, 3):
            a, b = (self._x86_read(ops[0], w), self._x86_read(ops[1], w)) if len(ops) == 2 else (self._x86_read(ops[1], w), self._x86_read(ops[2], w))
            self._x86_write(ops[0], a * b, w)
        elif m in ("shl", "sal", "shr", "sar", "rol", "ror") and len(ops) == 2:
            res = _SHIFT_OPS[m](self._x86_read(ops[0], w), self._x86_read(ops[1], w) & z3.BitVecVal(63 if w == 64 else 31, w))
            self._x86_write(ops[0], res, w)
            st.set_flags_logic(res)
        elif m in ("cmp", "test") and len(ops) == 2:
            a, b = self._x86_read(ops[0], w), self._x86_read(ops[1], w)
            self._apply_flags("sub" if m == "cmp" else "logic", a, b, (a - b) if m == "cmp" else (a & b))
        elif m.startswith("cmov") and len(ops) == 2:
            self._x86_write(ops[0], z3.If(st.eval_condition(m[4:]), self._x86_read(ops[1], w), self._x86_read(ops[0], w)), w)
        elif m.startswith("set") and len(ops) == 1:
            self._x86_write(ops[0], z3.If(st.eval_condition(m[3:]), z3.BitVecVal(1, 8), z3.BitVecVal(0, 8)), 8)
        elif m in ("push", "pop") and len(ops) == 1:
            sp_reg, nb = ("rsp" if st.arch == "x86_64" else "esp"), st.ptr_bits // 8
            sp, step_bv = st.read_reg(sp_reg), z3.BitVecVal(nb, st.ptr_bits)
            if m == "push":
                st.write_reg(sp_reg, sp - step_bv)
                st.write_mem(sp - step_bv, self._x86_read(ops[0], st.ptr_bits), nb)
            else:
                self._x86_write(ops[0], st.read_mem(sp, nb), st.ptr_bits)
                st.write_reg(sp_reg, sp + step_bv)
        else:
            return False, None, False
        return False, None, True

# Shared payload helpers

def _payload_regs(payload: dict[str, Any]) -> Any:
    merged: dict[str, Any] = {}
    for key in ("initial_regs", "concrete_state"):
        if isinstance(val := payload.get(key), dict):
            merged.update(val)
        elif val is not None:
            return val
    return merged or None

def _payload_mem(payload: dict[str, Any]) -> Any:
    items: list[Any] = []
    for key in ("initial_memory", "memory_writes"):
        if isinstance(val := payload.get(key), dict):
            items.extend({"address": k, **({"hex": v} if isinstance(v, str) else {"value": v})} for k, v in val.items())
        elif isinstance(val, list):
            items.extend(val)
        elif val is not None:
            return val
    return items or None

def _disasm_payload(payload: dict[str, Any], max_insns: int = MAX_SOLVE_PATH_INSNS) -> tuple[list[DisasmInsn], str]:
    code_bytes = _parse_hex_bytes(payload.get("code_hex"), name="code_hex", max_bytes=MAX_CODE_BYTES)
    arch, base_addr = _normalize_arch(payload.get("arch")), _parse_int(payload.get("base_addr", 0), name="base_addr")
    insns = disassemble_code(code_bytes, arch, base_addr=base_addr, max_insns=max_insns)
    _req(insns, "no instructions decoded from code_hex")
    return insns, arch

def _extract_witness(model: z3.ModelRef, state: SymbolicState) -> dict[str, str]:
    return {name: _fmt_hex(_model_bv_int(model, state.init_vars[name]), state.init_vars[name].size()) for name in sorted(state.init_vars)}

def _run_block(
    arch: str, insns: list[DisasmInsn], regs: Any, mem: Any,
    table_base: int | None = None, table_bytes: bytes | None = None,
    sym_vars: list[str] | None = None, target_reg: str | None = None,
) -> tuple[SymbolicState, SymbolicLifter, str]:
    st = SymbolicState(arch, regs, mem, sym_vars)
    canon = ""
    if target_reg is not None:
        _req((canon := st._reg_info(target_reg)[0]) is not None, f"unsupported target_reg {target_reg!r} for arch {arch!r}; expected a supported scalar register for {arch}")
    if table_bytes is not None and table_base is not None:
        st.load_concrete_bytes(table_base, table_bytes)
    lifter = SymbolicLifter(st)
    for idx, insn in enumerate(insns):
        lifter.step(insn, idx)
    return st, lifter, canon

# Action 2: prove_opaque

def prove_opaque(payload: dict[str, Any]) -> dict[str, Any]:
    """Prove whether a branch predicate is ALWAYS_TAKEN, NEVER_TAKEN, or INPUT_DEPENDENT."""
    insns, arch = _disasm_payload(payload)
    branch_addr = _parse_int(payload["branch_addr"], name="branch_addr") if payload.get("branch_addr") is not None else None
    predicate_expr, timeout_ms = payload.get("predicate_expr"), _clamp_timeout_ms(payload.get("timeout_ms"))
    state = SymbolicState(arch, _payload_regs(payload), _payload_mem(payload))
    lifter, target_pred, target_insn, executed = SymbolicLifter(state), None, None, 0
    for idx, insn in enumerate(insns):
        is_branch, pred = lifter.step(insn, idx)
        executed += 1
        if (branch_addr is not None and insn.address == branch_addr) or (branch_addr is None and is_branch and predicate_expr is None):
            target_pred, target_insn = pred, insn
            break

    if predicate_expr is not None:
        env = state.env_for_constraints()
        parsed = SafeASTZ3Parser(env, default_bitwidth=state.ptr_bits, auto_create=True).parse(predicate_expr)
        state.init_vars.update({k: v for k, v in env.items() if k not in state.regs and k not in state.init_vars and z3.is_const(v)})
        target_pred = _to_bool(parsed)

    out: dict[str, Any] = {
        "ok": True, "verdict": "UNKNOWN", "predicate": None, "taken_witness": None, "not_taken_witness": None, "insns_executed": executed,
        "branch_addr": hex(target_insn.address) if target_insn else (hex(branch_addr) if branch_addr is not None else None),
        "branch_insn": f"{target_insn.mnemonic} {target_insn.op_str}".strip() if target_insn else None,
    }
    if target_pred is None:
        return {**out, "reason": "no conditional branch or predicate_expr found in decoded block"}
    pred_simp = z3.simplify(target_pred)
    s_taken, s_not = _make_solver(timeout_ms), _make_solver(timeout_ms)
    s_taken.add(pred_simp)
    s_not.add(z3.Not(pred_simp))
    verdict = {("sat", "unsat"): "ALWAYS_TAKEN", ("unsat", "sat"): "NEVER_TAKEN", ("sat", "sat"): "INPUT_DEPENDENT"}.get((str(s_taken.check()), str(s_not.check())), "UNKNOWN")
    return {
        **out, "verdict": verdict, "predicate": _strip_outer_parens(z3_to_infix(pred_simp)),
        "taken_witness": _extract_witness(s_taken.model(), state) if verdict in ("ALWAYS_TAKEN", "INPUT_DEPENDENT") else None,
        "not_taken_witness": _extract_witness(s_not.model(), state) if verdict in ("NEVER_TAKEN", "INPUT_DEPENDENT") else None,
        "saw_unknown_call": state.saw_unknown_call, "unknown_call_count": state.unknown_call_count, "havoc_count": state.havoc_count,
        "confidence": "medium" if verdict in ("ALWAYS_TAKEN", "NEVER_TAKEN") and (state.saw_unknown_call or state.havoc_count) else ("high" if verdict != "UNKNOWN" else "low"),
    }

# Action 3: solve_path

_CONSTRAINT_OP_KEYS = {"equals": operator.eq, "eq": operator.eq, "not_equals": operator.ne, "ne": operator.ne, "lt": operator.lt, "le": operator.le, "gt": operator.gt, "ge": operator.ge, "ult": z3.ULT, "ule": z3.ULE, "ugt": z3.UGT, "uge": z3.UGE}

def _compile_constraint_item(item: Any, env: dict[str, z3.BitVecRef], default_bw: int) -> z3.BoolRef:
    if isinstance(item, str):
        return _to_bool(SafeASTZ3Parser(env, default_bitwidth=default_bw, auto_create=True).parse(item))
    _req(isinstance(item, dict) and isinstance(reg := item.get("reg"), str) and reg.strip(), "target_constraint must be a string or dict with 'reg'")
    _req((r_low := reg.strip().lower()) in env, f"register {reg!r} not present in symbolic state")
    lhs = env[r_low]
    clauses = [fn(lhs, z3.BitVecVal(_parse_int(item[k], name=f"constraint.{k}"), lhs.size())) for k, fn in _CONSTRAINT_OP_KEYS.items() if k in item]
    _req(clauses, "dict constraint must specify an operator such as 'equals'")
    return clauses[0] if len(clauses) == 1 else z3.And(*clauses)

def solve_path(payload: dict[str, Any]) -> dict[str, Any]:
    """Symbolically execute bounded machine code and solve target register constraints."""
    insns, arch = _disasm_payload(payload)
    sym_vars, target_constraints = payload.get("symbolic_vars"), payload.get("target_constraints")
    _req(sym_vars is None or isinstance(sym_vars, list), "symbolic_vars must be a list of register names")
    _req(isinstance(target_constraints, list) and target_constraints, "solve_path requires a non-empty 'target_constraints' list")
    state = SymbolicState(arch, _payload_regs(payload), _payload_mem(payload), sym_vars)
    lifter, executed = SymbolicLifter(state), 0
    for idx, insn in enumerate(insns):
        lifter.step(insn, idx)
        executed += 1
        if insn.mnemonic in ("ret", "b", "jmp"):
            break
    env, solver = state.env_for_constraints(), _make_solver(_clamp_timeout_ms(payload.get("timeout_ms")))
    solver.add(*[_compile_constraint_item(item, env, state.ptr_bits) for item in target_constraints])
    res = solver.check()
    return {
        "ok": True, "verdict": "SAT" if res == z3.sat else ("UNSAT" if res == z3.unsat else "TIMEOUT"),
        "witness": _extract_witness(solver.model(), state) if res == z3.sat else None,
        "final_exprs": {r: _strip_outer_parens(z3_to_infix(z3.simplify(state.regs[r]))) for r in sorted(state.regs) if r not in _PC_CANONS},
        "insns_executed": executed,
    }

# Action 4: slice_trace

def _parse_trace_input(payload: dict[str, Any]) -> tuple[list[DisasmInsn], str]:
    max_insns = _clamp_int(payload.get("max_insns"), DEFAULT_TRACE_INSNS, 1, MAX_TRACE_INSNS, "max_insns")
    if (trace := payload.get("trace")) is not None:
        _req(isinstance(trace, list) and trace, "trace must be a non-empty list of instruction dicts")
        arch, insns = _normalize_arch(payload.get("arch", "arm64")), []
        for idx, entry in enumerate(trace[:max_insns]):
            _req(isinstance(entry, dict), f"trace[{idx}] must be a dict")
            addr = _parse_int(entry.get("address", entry.get("pc", entry.get("addr", idx * 4))), name=f"trace[{idx}].address")
            mnemonic, op_str = str(entry.get("mnemonic", "")).strip().lower(), str(entry.get("op_str", "")).strip()
            if not mnemonic and isinstance(text := entry.get("insn", entry.get("disasm", entry.get("text"))), str) and text.strip():
                parts = text.strip().split(None, 1)
                mnemonic, op_str = parts[0].lower(), (parts[1].strip() if len(parts) > 1 else "")
            _req(mnemonic, f"trace[{idx}] missing mnemonic")
            bx, size = entry.get("bytes_hex", entry.get("bytes")), 4
            if isinstance(bx, str) and bx.strip() and 1 <= (nb := len(bx.strip().replace(" ", "").removeprefix("0x")) // 2) <= 15:
                size = nb
            elif isinstance(entry.get("size"), int) and 1 <= entry["size"] <= 15:
                size = entry["size"]
            insns.append(DisasmInsn(addr, mnemonic, op_str, size))
        return insns, arch
    _req(payload.get("code_hex") is not None, "slice_trace requires either 'trace' or 'code_hex' + 'arch'")
    return _disasm_payload(payload, max_insns=max_insns)

def slice_trace(payload: dict[str, Any]) -> dict[str, Any]:
    """Symbolically execute a trace, backward-slice to target_reg, and simplify."""
    _req(isinstance(raw_reg := payload.get("target_reg"), str) and raw_reg.strip(), "slice_trace requires a non-empty 'target_reg'")
    target_reg, timeout_ms = raw_reg.strip(), _clamp_timeout_ms(payload.get("timeout_ms"))
    insns, arch = _parse_trace_input(payload)
    state, lifter, canon_target = _run_block(arch, insns, _payload_regs(payload), _payload_mem(payload), target_reg=target_reg)

    live_regs, need_mem, sliced_indices = {canon_target}, False, []
    for step in reversed(lifter.steps):
        if (step.writes & live_regs) or (need_mem and step.writes_mem):
            sliced_indices.append(step.index)
            live_regs, need_mem = (live_regs - step.writes) | step.reads, need_mem or step.reads_mem
    sliced_indices.reverse()

    target_bv = state.read_reg(target_reg, track=False)
    target_simp = z3.simplify(target_bv)
    raw_expr, depends_on = _strip_outer_parens(z3_to_infix(target_simp)), _collect_z3_vars(target_simp)
    try:
        mba = _simplify_mba_bv(target_simp, raw_expr, target_bv.size(), depends_on, {v: z3.BitVec(v, target_bv.size()) for v in depends_on}, timeout_ms)
        simplified_expr, proved_eq = mba["simplified"], mba["proved_equivalent"]
    except SymExecInputError:
        simplified_expr, proved_eq = raw_expr, False

    skipped_instructions = [{"index": s.index, "address": hex(s.address), "mnemonic": s.mnemonic, "op_str": s.op_str, "reason": s.skip_reason or "unsupported_instruction"} for s in lifter.steps if not s.supported]
    ind_steps = [
        s for s in lifter.steps if (
            (s.mnemonic in _ARM64_INDIRECT_BRANCH_MNEMONICS) if arch == "arm64" else (
                (s.mnemonic in ("bx", "blx") and s.op_str.strip().lower() != "lr") if arch in ("arm", "thumb")
                else (s.mnemonic in ("jmp", "call") and bool(s.op_str.strip()) and not _UNSIGNED_INT_RE.match(s.op_str.strip()))
            )
        )
    ]
    warnings = [f"Encountered computed indirect branch '{s.mnemonic} {s.op_str}' at {hex(s.address)} in linear_window mode; PC advances linearly and window-end PC is NOT the branch target" for s in ind_steps]
    if state.saw_unknown_call:
        warnings.append(f"Encountered {state.unknown_call_count} call instruction(s); caller-saved registers were clobbered with fresh symbolic values (memory side effects of callees are not modelled)")
    if skipped_instructions:
        warnings.append(f"Skipped {len(skipped_instructions)} unsupported/SIMD/FP instruction(s); inspect skipped_instructions for details")
    if ind_steps and canon_target in _PC_CANONS:
        warnings.append("target_reg is the program counter; in linear_window mode after a computed indirect branch, window-end PC reflects linear fallthrough rather than the dynamic branch target")

    return {
        "ok": True, "mode": "linear_window", "length_unit": "bytes", "target_reg": target_reg,
        "expression": raw_expr, "simplified": simplified_expr, "proved_equivalent": proved_eq,
        "depends_on": depends_on, "slice_length": len(sliced_indices), "total_insns": len(lifter.steps),
        "sliced_insns": [{"index": lifter.steps[i].index, "address": hex(lifter.steps[i].address), "mnemonic": lifter.steps[i].mnemonic, "op_str": lifter.steps[i].op_str} for i in sliced_indices],
        "skipped_instructions": skipped_instructions, "saw_unknown_call": state.saw_unknown_call, "warnings": warnings,
    }

# Action 5: solve_indirect

def solve_indirect(payload: dict[str, Any]) -> dict[str, Any]:
    """Resolve arithmetic indirect jump / switch table targets symbolically/concolically."""
    insns, arch = _disasm_payload(payload)
    _req(isinstance(raw_reg := payload.get("target_reg"), str) and raw_reg.strip(), "solve_indirect requires a non-empty 'target_reg'")
    target_reg, timeout_ms = raw_reg.strip(), _clamp_timeout_ms(payload.get("timeout_ms"))
    table_base = _parse_int(payload["table_base"], name="table_base") if payload.get("table_base") is not None else None
    table_bytes = _parse_hex_bytes(payload["table_hex"], name="table_hex", max_bytes=MAX_TABLE_BYTES) if payload.get("table_hex") is not None else None
    _req(table_bytes is None or table_base is not None, "table_base is required when table_hex is provided")
    entry_size = int(payload.get("entry_size", 4))
    _req(entry_size in (1, 2, 4, 8), "entry_size must be 1, 2, 4, or 8")

    index_reg, index_range = payload.get("index_reg"), payload.get("index_range")
    base_regs, base_mem = _payload_regs(payload), _payload_mem(payload)
    sym_vars = [index_reg] if isinstance(index_reg, str) and index_reg.strip() else None
    state, _, _ = _run_block(arch, insns, base_regs, base_mem, table_base, table_bytes, sym_vars, target_reg=target_reg)
    target_bv = z3.simplify(state.read_reg(target_reg, track=False))
    cases, targets_set, seen_targets, proved_complete, truncated = [], [], set(), False, False

    def _record(idx_val: int, bv_val: z3.BitVecRef) -> None:
        t_hex = _fmt_hex(bv_val.as_long(), bv_val.size())
        cases.append({"index": idx_val, "target": t_hex})
        if t_hex not in seen_targets:
            seen_targets.add(t_hex)
            targets_set.append(t_hex)

    if index_reg and index_range is None and table_bytes is not None:
        full_entries = len(table_bytes) // entry_size
        truncated = full_entries > MAX_INDEX_ENTRIES
        if (n_ent := min(MAX_INDEX_ENTRIES, full_entries)) > 0:
            index_range = [0, n_ent - 1]

    if index_reg and index_range is not None:
        _req(isinstance(index_range, (list, tuple)) and len(index_range) == 2, "index_range must be a [min, max] 2-element list")
        lo, hi = _parse_int(index_range[0], name="index_range[0]"), _parse_int(index_range[1], name="index_range[1]")
        _req(hi >= lo and hi - lo + 1 <= MAX_INDEX_ENTRIES, f"invalid index_range (max {MAX_INDEX_ENTRIES} entries)")
        _req(idx_canon := state._reg_info(index_reg)[0], f"unknown index_reg {index_reg!r} for arch {arch}")
        idx_var, all_resolved = state.init_vars.get(idx_canon), True
        for i in range(lo, hi + 1):
            run_st, _, _ = _run_block(arch, insns, {**(base_regs or {}), index_reg: i}, base_mem, table_base, table_bytes)
            if z3.is_bv_value(val := z3.simplify(run_st.read_reg(target_reg, track=False))):
                _record(i, val)
                continue
            s = _make_solver(timeout_ms) if idx_var is not None else None
            if s is not None:
                s.add(idx_var == z3.BitVecVal(i, idx_var.size()))
            ev = s.model().eval(target_bv, model_completion=True) if (s is not None and s.check() == z3.sat) else None
            if ev is not None and z3.is_bv_value(ev) and s is not None:
                s.add(target_bv != ev)
                _record(i, ev)
                all_resolved = all_resolved and (s.check() == z3.unsat)
            else:
                all_resolved = False
        proved_complete = all_resolved and len(cases) == (hi - lo + 1) and not truncated
    elif z3.is_bv_value(target_bv):
        _record(0, target_bv)
        proved_complete = True
    else:
        s = _make_solver(timeout_ms)
        for i in range(MAX_ENUM_TARGETS):
            if (r := s.check()) != z3.sat:
                proved_complete = r == z3.unsat
                break
            if not z3.is_bv_value(ev := s.model().eval(target_bv, model_completion=True)):
                break
            if _fmt_hex(ev.as_long(), ev.size()) not in seen_targets:
                _record(i, ev)
            s.add(target_bv != ev)
        else:
            proved_complete = s.check() == z3.unsat
            truncated = not proved_complete

    return {
        "ok": True, "target_reg": target_reg, "resolved_targets": targets_set, "cases": cases,
        "expression": _strip_outer_parens(z3_to_infix(target_bv)), "proved_complete": proved_complete,
        "complete": proved_complete, "exhaustive": proved_complete, "truncated": truncated, "max_index_entries": MAX_INDEX_ENTRIES,
    }

# Action 6: solve_constraints

def solve_constraints(payload: dict[str, Any]) -> dict[str, Any]:
    """General bounded Z3 BitVec constraint solver."""
    default_bw, timeout_ms = _validate_bitwidth(payload.get("bitwidth"), default=64), _clamp_timeout_ms(payload.get("timeout_ms"))
    max_solutions = _clamp_int(payload.get("max_solutions"), 1, 1, MAX_SOLUTIONS, "max_solutions")
    env, var_order = _build_var_env(payload.get("vars"), default_bw, allow_dict=True)
    _req(isinstance(constraints := payload.get("constraints"), list) and constraints, "solve_constraints requires a non-empty 'constraints' list")
    parser, solver = SafeASTZ3Parser(env, default_bitwidth=default_bw, auto_create=True, var_order=var_order), _make_solver(timeout_ms)
    for c in constraints:
        _req(isinstance(c, str) and c.strip(), "each constraint must be a non-empty string")
        solver.add(_to_bool(parser.parse(c)))

    solutions, verdict = [], "UNSAT"
    for _ in range(max_solutions):
        if (res := solver.check()) == z3.sat:
            verdict, model = "SAT", solver.model()
            solutions.append({name: _fmt_hex(_model_bv_int(model, env[name]), env[name].size()) for name in var_order})
            if len(solutions) >= max_solutions or not var_order:
                break
            solver.add(z3.Or(*[env[name] != z3.BitVecVal(_model_bv_int(model, env[name]), env[name].size()) for name in var_order]))
        else:
            verdict = "TIMEOUT" if (not solutions and res != z3.unsat) else verdict
            break
    return {"ok": True, "verdict": verdict, "solutions": solutions, "count": len(solutions)}

# Action 7: flip_branch (single-path concolic branch flipping)

_FLIP_NON_COND_MNEMONICS = frozenset({"b", "jmp", "bl", "blx", "bx", "br", "blr", "call", "ret", "svc"})

def flip_branch(payload: dict[str, Any]) -> dict[str, Any]:
    """Symbolically replay a concrete trace and solve for inputs flipping one branch."""
    _req(payload.get("trace") is not None, "flip_branch requires a 'trace' list")
    timeout_ms, (insns, arch) = _clamp_timeout_ms(payload.get("timeout_ms")), _parse_trace_input(payload)
    sym_regs_raw, sym_mem_raw = payload.get("symbolic_regs") or [], payload.get("symbolic_memory") or []
    _req(isinstance(sym_regs_raw, list) and all(isinstance(r, str) and r.strip() for r in sym_regs_raw), "symbolic_regs must be a list of register names")
    _req(isinstance(sym_mem_raw, list), "symbolic_memory must be a list of {address, size} objects")
    sym_ranges = []
    for i, item in enumerate(sym_mem_raw):
        _req(isinstance(item, dict), f"symbolic_memory[{i}] must be an object")
        a, n = _parse_int(item.get("address"), name=f"symbolic_memory[{i}].address"), _parse_int(item.get("size", 1), name=f"symbolic_memory[{i}].size")
        sym_ranges.append((a, n))
        _req(n >= 1 and sum(sz for _, sz in sym_ranges) <= MAX_FLIP_SYMBOLIC_MEM_BYTES, f"symbolic_memory size invalid or exceeds {MAX_FLIP_SYMBOLIC_MEM_BYTES} bytes")
    branch_addr = _parse_int(payload["branch_address"], name="branch_address") if payload.get("branch_address") is not None else None
    state = SymbolicState(arch, _payload_regs(payload), _payload_mem(payload), [r.strip() for r in sym_regs_raw])
    mem0, pm = z3.Array("mem", z3.BitVecSort(state.ptr_bits), z3.BitVecSort(8)), _mask(state.ptr_bits)
    for a, n in sym_ranges:
        for k in range(n):
            state.concrete_mem.pop(ba := (a + k) & pm, None)
            state.mem = z3.Store(state.mem, av := z3.BitVecVal(ba, state.ptr_bits), z3.Select(mem0, av))
    sym_canon = list(dict.fromkeys(c for r in sym_regs_raw for c in (state._reg_info(r.strip())[0],) if (_req(c is not None, f"unknown symbolic register for arch {arch}") or True)))

    lifter, branches = SymbolicLifter(state), []
    for idx, insn in enumerate(insns):
        is_branch, pred = lifter.step(insn, idx)
        if is_branch and pred is not None and insn.mnemonic not in _FLIP_NON_COND_MNEMONICS and not z3.is_true(pred) and idx + 1 < len(insns):
            taken = insns[idx + 1].address != insn.address + insn.size
            branches.append((idx, insn.address, taken, pred if taken else z3.Not(pred)))

    def _result(status: str, **extra: Any) -> dict[str, Any]:
        return {"ok": True, "status": status, "branch_address": None, "original_taken": None, "flipped_taken": None, "model_regs": {}, "model_memory": [], "suggested_pre_state": {"registers": {}, "memory_writes": []}, "path_constraints_count": 0, "saw_unknown_call": bool(state.saw_unknown_call), **extra}

    if not (matches := branches if branch_addr is None else [b for b in branches if b[1] == branch_addr]):
        return _result("no_branch", branch_address=_fmt_hex(branch_addr, 64) if branch_addr is not None else None)
    target = matches[-1]
    prior = [b[3] for b in branches[: branches.index(target)]]
    solver = _make_solver(timeout_ms)
    solver.add(*prior, z3.Not(target[3]))
    info = {"branch_address": _fmt_hex(target[1], 64), "original_taken": target[2], "path_constraints_count": len(prior)}
    if (res := solver.check()) != z3.sat:
        return _result("unsat" if res == z3.unsat else "timeout", **info)
    model = solver.model()
    regs_out = {c: _fmt_hex(_model_bv_int(model, state.init_vars[c]), state.ptr_bits) for c in sym_canon if c in state.init_vars}
    mem_out = [{"address": _fmt_hex(a, state.ptr_bits), "value_hex": bytes(model.eval(z3.Select(mem0, z3.BitVecVal((a + k) & pm, state.ptr_bits)), model_completion=True).as_long() & 0xFF for k in range(n)).hex()} for a, n in sym_ranges]
    return _result("sat", flipped_taken=not target[2], model_regs=regs_out, model_memory=mem_out, suggested_pre_state={"registers": dict(regs_out), "memory_writes": [{"address": m["address"], "hex": m["value_hex"]} for m in mem_out]}, **info)

# Dispatcher & Health Info

_ACTION_DISPATCH = {"simplify_mba": simplify_mba, "prove_opaque": prove_opaque, "solve_path": solve_path, "slice_trace": slice_trace, "solve_indirect": solve_indirect, "solve_constraints": solve_constraints, "flip_branch": flip_branch}

def dispatch_action(action: str, payload: dict[str, Any]) -> dict[str, Any]:
    _req(isinstance(action, str) and action in _ACTION_DISPATCH, f"unsupported action {action!r}; expected one of {SUPPORTED_ACTIONS}")
    _req(isinstance(payload, dict), "payload must be a JSON object")
    return _ACTION_DISPATCH[action](payload)

def engine_health() -> dict[str, Any]:
    return {"status": "ok", "engine": "z3+capstone+sympy", "z3_version": z3.get_version_string(), "capstone_version": getattr(cs, "__version__", ".".join(str(x) for x in cs.cs_version())), "sympy_version": getattr(sp, "__version__", "unknown"), "actions": list(SUPPORTED_ACTIONS)}
