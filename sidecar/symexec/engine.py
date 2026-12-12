"""Bounded Symbolic Execution & MBA/VM Deobfuscator Engine.

General-purpose, deterministic static symbolic analysis powered by:
- Z3 (z3-solver) for SMT proving, BitVec constraint solving, and equivalence checks
- Capstone (capstone) for ARM64 / ARM32 / Thumb / x86_64 / x86 disassembly
- SymPy (sympy) for algebraic simplification fallback

SECURITY INVARIANT:
- All user-supplied expressions and constraints are parsed strictly via Python's
  ``ast.parse(..., mode="eval")`` with an explicit node/function whitelist and
  depth/size bounds. Python ``eval()`` / ``exec()`` is NEVER used anywhere.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

import capstone as cs
import sympy as sp
import z3

# ---------------------------------------------------------------------------
# Hard resource bounds
# ---------------------------------------------------------------------------

DEFAULT_TIMEOUT_MS = 10_000
MIN_TIMEOUT_MS = 50
MAX_TIMEOUT_MS = 30_000

MAX_CODE_BYTES = 4096
MAX_SOLVE_PATH_INSNS = 512
DEFAULT_TRACE_INSNS = 512
MAX_TRACE_INSNS = 2048
MAX_INDEX_ENTRIES = 256
MAX_TABLE_BYTES = 65536
MAX_ENUM_TARGETS = 64
MAX_FLIP_SYMBOLIC_MEM_BYTES = 256
MAX_SOLUTIONS = 16
MAX_AST_NODES = 512
MAX_AST_DEPTH = 48

SUPPORTED_BITWIDTHS = (8, 16, 32, 64)
SUPPORTED_ARCHES = ("arm64", "arm", "thumb", "x86_64", "x86")
SUPPORTED_ACTIONS = (
    "simplify_mba",
    "prove_opaque",
    "solve_path",
    "slice_trace",
    "solve_indirect",
    "solve_constraints",
    "flip_branch",
)

_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")


class SymExecInputError(ValueError):
    """Raised when caller input fails validation or bounds checks."""


# ---------------------------------------------------------------------------
# Helpers: clamping, integer parsing, Z3 solver factory
# ---------------------------------------------------------------------------


def _clamp_timeout_ms(value: Any) -> int:
    if value is None:
        return DEFAULT_TIMEOUT_MS
    try:
        ms = int(value)
    except (TypeError, ValueError) as exc:
        raise SymExecInputError("timeout_ms must be an integer") from exc
    return max(MIN_TIMEOUT_MS, min(MAX_TIMEOUT_MS, ms))


def _validate_bitwidth(value: Any, default: int = 64) -> int:
    if value is None:
        return default
    try:
        bw = int(value)
    except (TypeError, ValueError) as exc:
        raise SymExecInputError("bitwidth must be an integer (8, 16, 32, or 64)") from exc
    if bw not in SUPPORTED_BITWIDTHS:
        raise SymExecInputError(f"unsupported bitwidth {bw}; expected one of {SUPPORTED_BITWIDTHS}")
    return bw


def _parse_int(value: Any, name: str = "value") -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            raise SymExecInputError(f"{name} cannot be empty")
        try:
            return int(s, 0)
        except ValueError as exc:
            raise SymExecInputError(f"invalid integer for {name}: {value!r}") from exc
    raise SymExecInputError(f"{name} must be an integer or hex string")


def _parse_hex_bytes(value: Any, name: str = "code_hex", max_bytes: int = MAX_CODE_BYTES) -> bytes:
    if not isinstance(value, str):
        raise SymExecInputError(f"{name} must be a hex string")
    cleaned = re.sub(r"[\s_]+", "", value.strip())
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned:
        raise SymExecInputError(f"{name} cannot be empty")
    if len(cleaned) % 2 != 0:
        raise SymExecInputError(f"{name} must have an even number of hex digits")
    if len(cleaned) // 2 > max_bytes:
        raise SymExecInputError(f"{name} exceeds maximum length of {max_bytes} bytes")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise SymExecInputError(f"{name} contains invalid hex characters") from exc


def _make_solver(timeout_ms: int) -> z3.Solver:
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    return solver


def _mask(bitwidth: int) -> int:
    return (1 << bitwidth) - 1


def _to_signed(val: int, bitwidth: int) -> int:
    m = val & _mask(bitwidth)
    sign = 1 << (bitwidth - 1)
    return m - (1 << bitwidth) if (m & sign) else m


def _fmt_hex(val: int, bitwidth: int = 64) -> str:
    return hex(val & _mask(bitwidth))


def _model_bv_int(model: z3.ModelRef, var: z3.BitVecRef) -> int:
    evaluated = model.eval(var, model_completion=True)
    if z3.is_bv_value(evaluated):
        return evaluated.as_long()
    return 0


# ---------------------------------------------------------------------------
# Safe AST -> Z3 BitVec / Bool parser (NO eval()!)
# ---------------------------------------------------------------------------


def _coerce_bv(a: Any, b: Any, default_bw: int) -> tuple[z3.BitVecRef, z3.BitVecRef]:
    if isinstance(a, bool):
        a = int(a)
    if isinstance(b, bool):
        b = int(b)
    if isinstance(a, z3.BoolRef):
        a = z3.If(a, z3.BitVecVal(1, default_bw), z3.BitVecVal(0, default_bw))
    if isinstance(b, z3.BoolRef):
        b = z3.If(b, z3.BitVecVal(1, default_bw), z3.BitVecVal(0, default_bw))

    if isinstance(a, int) and isinstance(b, int):
        return z3.BitVecVal(a, default_bw), z3.BitVecVal(b, default_bw)
    if isinstance(a, int) and z3.is_bv(b):
        return z3.BitVecVal(a, b.size()), b
    if z3.is_bv(a) and isinstance(b, int):
        return a, z3.BitVecVal(b, a.size())
    if z3.is_bv(a) and z3.is_bv(b):
        if a.size() == b.size():
            return a, b
        if a.size() < b.size():
            return z3.ZeroExt(b.size() - a.size(), a), b
        return a, z3.ZeroExt(a.size() - b.size(), b)
    raise SymExecInputError(f"unsupported operand types in expression: {type(a).__name__}, {type(b).__name__}")


def _to_bv(val: Any, bw: int) -> z3.BitVecRef:
    if isinstance(val, bool):
        return z3.BitVecVal(1 if val else 0, bw)
    if isinstance(val, int):
        return z3.BitVecVal(val, bw)
    if isinstance(val, z3.BoolRef):
        return z3.If(val, z3.BitVecVal(1, bw), z3.BitVecVal(0, bw))
    if z3.is_bv(val):
        if val.size() == bw:
            return val
        if val.size() < bw:
            return z3.ZeroExt(bw - val.size(), val)
        return z3.Extract(bw - 1, 0, val)
    raise SymExecInputError(f"cannot convert {type(val).__name__} to BitVec({bw})")


def _to_bool(val: Any) -> z3.BoolRef:
    if isinstance(val, z3.BoolRef):
        return val
    if isinstance(val, bool):
        return z3.BoolVal(val)
    if isinstance(val, int):
        return z3.BoolVal(val != 0)
    if z3.is_bv(val):
        return val != z3.BitVecVal(0, val.size())
    raise SymExecInputError(f"cannot convert {type(val).__name__} to Bool")


def _extract_const_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return int(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _extract_const_int(node.operand)
        return -inner if inner is not None else None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd):
        return _extract_const_int(node.operand)
    return None


class SafeASTZ3Parser:
    """Strictly whitelisted AST-to-Z3 compiler (never calls eval)."""

    def __init__(
        self,
        env: dict[str, z3.BitVecRef],
        default_bitwidth: int = 64,
        *,
        auto_create: bool = False,
        var_order: list[str] | None = None,
    ) -> None:
        self.env = env
        self.default_bitwidth = default_bitwidth
        self.auto_create = auto_create
        self.var_order: list[str] = var_order if var_order is not None else []
        self._node_count = 0

    def parse(self, expr: str) -> Any:
        if not isinstance(expr, str) or not expr.strip():
            raise SymExecInputError("expression must be a non-empty string")
        if len(expr) > 16_384:
            raise SymExecInputError("expression exceeds maximum length (16384 chars)")
        try:
            tree = ast.parse(expr.strip(), mode="eval")
        except SyntaxError as exc:
            raise SymExecInputError(f"invalid expression syntax: {exc.msg}") from exc
        self._node_count = 0
        return self._visit(tree.body, depth=0)

    def _visit(self, node: ast.AST, depth: int) -> Any:
        self._node_count += 1
        if self._node_count > MAX_AST_NODES:
            raise SymExecInputError(f"expression exceeds maximum AST node limit ({MAX_AST_NODES})")
        if depth > MAX_AST_DEPTH:
            raise SymExecInputError(f"expression exceeds maximum nesting depth ({MAX_AST_DEPTH})")

        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                return z3.BoolVal(node.value)
            if isinstance(node.value, int):
                return int(node.value)
            raise SymExecInputError(f"unsupported literal type: {type(node.value).__name__}")

        if isinstance(node, ast.Name):
            name = node.id
            if name in ("True", "true"):
                return z3.BoolVal(True)
            if name in ("False", "false"):
                return z3.BoolVal(False)
            if name in self.env:
                return self.env[name]
            low = name.lower()
            if low in self.env:
                return self.env[low]
            if self.auto_create:
                if not _IDENT_RE.match(name):
                    raise SymExecInputError(f"invalid variable name: {name!r}")
                bv = z3.BitVec(name, self.default_bitwidth)
                self.env[name] = bv
                if name not in self.var_order:
                    self.var_order.append(name)
                return bv
            raise SymExecInputError(f"unknown variable {name!r}")

        if isinstance(node, ast.UnaryOp):
            operand = self._visit(node.operand, depth + 1)
            if isinstance(node.op, ast.Invert):
                if isinstance(operand, int):
                    return ~operand
                return ~_to_bv(operand, self.default_bitwidth)
            if isinstance(node.op, ast.USub):
                if isinstance(operand, int):
                    return -operand
                return -_to_bv(operand, self.default_bitwidth)
            if isinstance(node.op, ast.UAdd):
                return operand
            if isinstance(node.op, ast.Not):
                return z3.Not(_to_bool(operand))
            raise SymExecInputError(f"unsupported unary operator: {type(node.op).__name__}")

        if isinstance(node, ast.BinOp):
            left = self._visit(node.left, depth + 1)
            right = self._visit(node.right, depth + 1)
            return self._eval_binop(node.op, left, right)

        if isinstance(node, ast.BoolOp):
            vals = [_to_bool(self._visit(v, depth + 1)) for v in node.values]
            if isinstance(node.op, ast.And):
                return z3.And(*vals)
            if isinstance(node.op, ast.Or):
                return z3.Or(*vals)
            raise SymExecInputError(f"unsupported boolean operator: {type(node.op).__name__}")

        if isinstance(node, ast.Compare):
            left = self._visit(node.left, depth + 1)
            clauses: list[z3.BoolRef] = []
            cur_left = left
            for op, comp_node in zip(node.ops, node.comparators):
                cur_right = self._visit(comp_node, depth + 1)
                clauses.append(self._eval_compare(op, cur_left, cur_right))
                cur_left = cur_right
            return clauses[0] if len(clauses) == 1 else z3.And(*clauses)

        if isinstance(node, ast.IfExp):
            cond = _to_bool(self._visit(node.test, depth + 1))
            tval = self._visit(node.body, depth + 1)
            fval = self._visit(node.orelse, depth + 1)
            if isinstance(tval, z3.BoolRef) and isinstance(fval, z3.BoolRef):
                return z3.If(cond, tval, fval)
            tbv, fbv = _coerce_bv(tval, fval, self.default_bitwidth)
            return z3.If(cond, tbv, fbv)

        if isinstance(node, ast.Call):
            return self._eval_call(node, depth + 1)

        raise SymExecInputError(f"unsupported AST construct: {type(node).__name__}")

    def _eval_binop(self, op: ast.operator, left: Any, right: Any) -> Any:
        if isinstance(op, ast.Pow):
            if isinstance(right, int):
                exp = right
            elif z3.is_bv_value(right):
                exp = right.as_long()
            else:
                raise SymExecInputError("exponent must be a small non-negative integer constant")
            if exp < 0 or exp > 16:
                raise SymExecInputError("exponent must be between 0 and 16")
            if isinstance(left, int):
                return left ** exp
            lbv = _to_bv(left, self.default_bitwidth)
            if exp == 0:
                return z3.BitVecVal(1, lbv.size())
            acc = lbv
            for _ in range(exp - 1):
                acc = acc * lbv
            return acc

        a, b = _coerce_bv(left, right, self.default_bitwidth)
        if isinstance(op, ast.Add):
            return a + b
        if isinstance(op, ast.Sub):
            return a - b
        if isinstance(op, ast.Mult):
            return a * b
        if isinstance(op, (ast.Div, ast.FloorDiv)):
            return a / b
        if isinstance(op, ast.Mod):
            return z3.SRem(a, b)
        if isinstance(op, ast.BitAnd):
            return a & b
        if isinstance(op, ast.BitOr):
            return a | b
        if isinstance(op, ast.BitXor):
            return a ^ b
        if isinstance(op, ast.LShift):
            return a << b
        if isinstance(op, ast.RShift):
            return a >> b
        raise SymExecInputError(f"unsupported binary operator: {type(op).__name__}")

    def _eval_compare(self, op: ast.cmpop, left: Any, right: Any) -> z3.BoolRef:
        if isinstance(left, z3.BoolRef) and isinstance(right, z3.BoolRef):
            if isinstance(op, ast.Eq):
                return left == right
            if isinstance(op, ast.NotEq):
                return left != right
        a, b = _coerce_bv(left, right, self.default_bitwidth)
        if isinstance(op, ast.Eq):
            return a == b
        if isinstance(op, ast.NotEq):
            return a != b
        if isinstance(op, ast.Lt):
            return a < b
        if isinstance(op, ast.LtE):
            return a <= b
        if isinstance(op, ast.Gt):
            return a > b
        if isinstance(op, ast.GtE):
            return a >= b
        raise SymExecInputError(f"unsupported comparison operator: {type(op).__name__}")

    def _eval_call(self, node: ast.Call, depth: int) -> Any:
        if not isinstance(node.func, ast.Name):
            raise SymExecInputError("only direct whitelisted helper function calls are allowed")
        if node.keywords:
            raise SymExecInputError("keyword arguments are not supported in expressions")
        fname = node.func.id.lower()
        args = [self._visit(a, depth + 1) for a in node.args]

        if fname in ("udiv", "urem", "sdiv", "srem", "ashr", "lshr", "shl", "rol", "ror",
                     "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge"):
            if len(args) != 2:
                raise SymExecInputError(f"{fname}() requires exactly 2 arguments")
            a, b = _coerce_bv(args[0], args[1], self.default_bitwidth)
            if fname == "udiv":
                return z3.UDiv(a, b)
            if fname == "urem":
                return z3.URem(a, b)
            if fname == "sdiv":
                return a / b
            if fname == "srem":
                return z3.SRem(a, b)
            if fname == "ashr":
                return a >> b
            if fname == "lshr":
                return z3.LShR(a, b)
            if fname == "shl":
                return a << b
            if fname == "rol":
                return z3.RotateLeft(a, b)
            if fname == "ror":
                return z3.RotateRight(a, b)
            if fname == "ult":
                return z3.ULT(a, b)
            if fname == "ule":
                return z3.ULE(a, b)
            if fname == "ugt":
                return z3.UGT(a, b)
            if fname == "uge":
                return z3.UGE(a, b)
            if fname == "slt":
                return a < b
            if fname == "sle":
                return a <= b
            if fname == "sgt":
                return a > b
            if fname == "sge":
                return a >= b

        if fname in ("zext", "sext"):
            if len(args) != 2:
                raise SymExecInputError(f"{fname}() requires 2 arguments")
            ext_fn = z3.ZeroExt if fname == "zext" else z3.SignExt
            # Support both Z3 style zext(add_bits, x) and target-width style zext(x, target_bits)
            if isinstance(args[0], int) and z3.is_bv(args[1]):
                add_bits = args[0]
                if add_bits < 0 or args[1].size() + add_bits > 256:
                    raise SymExecInputError(f"invalid extension width for {fname}")
                return ext_fn(add_bits, args[1])
            if z3.is_bv(args[0]) and isinstance(args[1], int):
                target = args[1]
                cur = args[0].size()
                if target == cur:
                    return args[0]
                if target > cur and target <= 256:
                    return ext_fn(target - cur, args[0])
                raise SymExecInputError(f"target bitwidth {target} must be >= source bitwidth {cur}")
            raise SymExecInputError(f"{fname}() expects (int, BitVec) or (BitVec, int)")

        if fname == "extract":
            if len(args) != 3:
                raise SymExecInputError("extract() requires 3 arguments: extract(hi, lo, x) or extract(x, hi, lo)")
            if isinstance(args[0], int) and isinstance(args[1], int) and z3.is_bv(args[2]):
                hi, lo, x = args[0], args[1], args[2]
            elif z3.is_bv(args[0]) and isinstance(args[1], int) and isinstance(args[2], int):
                x, hi, lo = args[0], args[1], args[2]
            else:
                raise SymExecInputError("extract() expects (hi:int, lo:int, x:BitVec) or (x:BitVec, hi:int, lo:int)")
            if lo < 0 or hi < lo or hi >= x.size():
                raise SymExecInputError(f"extract bounds [{hi}:{lo}] out of range for BitVec({x.size()})")
            return z3.Extract(hi, lo, x)

        if fname == "concat":
            if len(args) < 2:
                raise SymExecInputError("concat() requires at least 2 arguments")
            bvs = [_to_bv(a, self.default_bitwidth) for a in args]
            return z3.Concat(*bvs)

        if fname in ("ite", "if"):
            if len(args) != 3:
                raise SymExecInputError(f"{fname}() requires 3 arguments: (cond, then_val, else_val)")
            cond = _to_bool(args[0])
            tval, fval = _coerce_bv(args[1], args[2], self.default_bitwidth)
            return z3.If(cond, tval, fval)

        if fname == "bv":
            if len(args) != 2 or not isinstance(args[0], int) or not isinstance(args[1], int):
                raise SymExecInputError("bv() requires (int_value, bitwidth)")
            if args[1] <= 0 or args[1] > 256:
                raise SymExecInputError("bv() bitwidth must be in 1..256")
            return z3.BitVecVal(args[0], args[1])

        if fname == "not":
            if len(args) != 1:
                raise SymExecInputError("not() requires 1 argument")
            return z3.Not(_to_bool(args[0]))

        if fname == "and":
            if len(args) < 1:
                raise SymExecInputError("and() requires at least 1 argument")
            return z3.And(*[_to_bool(a) for a in args])

        if fname == "or":
            if len(args) < 1:
                raise SymExecInputError("or() requires at least 1 argument")
            return z3.Or(*[_to_bool(a) for a in args])

        raise SymExecInputError(f"unsupported function {node.func.id!r}")


# ---------------------------------------------------------------------------
# Z3 AST -> clean C/Python infix pretty-printer
# ---------------------------------------------------------------------------


def z3_to_infix(expr: z3.ExprRef, *, max_depth: int = 40) -> str:
    """Render a Z3 BitVec/Bool expression into clean, re-parseable C/Python syntax."""
    if max_depth <= 0:
        return str(expr)

    if z3.is_bv_value(expr):
        val = expr.as_long()
        bw = expr.size()
        signed = _to_signed(val, bw)
        if -16 <= signed <= 255:
            return str(signed)
        return hex(val)

    if z3.is_true(expr):
        return "True"
    if z3.is_false(expr):
        return "False"

    if z3.is_const(expr) and expr.decl().kind() == z3.Z3_OP_UNINTERPRETED:
        return expr.decl().name()

    kind = expr.decl().kind()
    args = [z3_to_infix(c, max_depth=max_depth - 1) for c in expr.children()]

    if kind == z3.Z3_OP_BNOT:
        return f"~({args[0]})" if " " in args[0] else f"~{args[0]}"
    if kind == z3.Z3_OP_BNEG:
        return f"-({args[0]})" if " " in args[0] else f"-{args[0]}"
    if kind == z3.Z3_OP_NOT:
        return f"not ({args[0]})"

    bin_ops = {
        z3.Z3_OP_BADD: " + ",
        z3.Z3_OP_BSUB: " - ",
        z3.Z3_OP_BMUL: " * ",
        z3.Z3_OP_BAND: " & ",
        z3.Z3_OP_BOR: " | ",
        z3.Z3_OP_BXOR: " ^ ",
        z3.Z3_OP_BSHL: " << ",
        z3.Z3_OP_BASHR: " >> ",
        z3.Z3_OP_EQ: " == ",
        z3.Z3_OP_DISTINCT: " != ",
        z3.Z3_OP_SLT: " < ",
        z3.Z3_OP_SLEQ: " <= ",
        z3.Z3_OP_SGT: " > ",
        z3.Z3_OP_SGEQ: " >= ",
    }
    if kind in bin_ops:
        sep = bin_ops[kind]
        return "(" + sep.join(args) + ")"

    fn_ops = {
        z3.Z3_OP_BLSHR: "lshr",
        z3.Z3_OP_BUDIV: "udiv",
        z3.Z3_OP_BUREM: "urem",
        z3.Z3_OP_BSDIV: "sdiv",
        z3.Z3_OP_BSREM: "srem",
        z3.Z3_OP_ULT: "ult",
        z3.Z3_OP_ULEQ: "ule",
        z3.Z3_OP_UGT: "ugt",
        z3.Z3_OP_UGEQ: "uge",
        z3.Z3_OP_CONCAT: "concat",
    }
    if kind == z3.Z3_OP_CONCAT:
        concat_args: list[str] = []
        for c in expr.children():
            if z3.is_bv_value(c):
                concat_args.append(f"bv({c.as_long()}, {c.size()})")
            else:
                concat_args.append(z3_to_infix(c, max_depth=max_depth - 1))
        return f"concat({', '.join(concat_args)})"
    if kind in fn_ops:
        return f"{fn_ops[kind]}({', '.join(args)})"

    if kind == z3.Z3_OP_EXTRACT:
        hi = expr.params()[0]
        lo = expr.params()[1]
        return f"extract({hi}, {lo}, {args[0]})"
    if kind == z3.Z3_OP_ZERO_EXT:
        return f"zext({expr.params()[0]}, {args[0]})"
    if kind == z3.Z3_OP_SIGN_EXT:
        return f"sext({expr.params()[0]}, {args[0]})"
    if kind == z3.Z3_OP_ITE:
        return f"ite({args[0]}, {args[1]}, {args[2]})"
    if kind == z3.Z3_OP_AND:
        return "(" + " and ".join(args) + ")"
    if kind == z3.Z3_OP_OR:
        return "(" + " or ".join(args) + ")"

    return str(expr)


def _strip_outer_parens(s: str) -> str:
    s = s.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        balanced = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _collect_z3_vars(expr: z3.ExprRef) -> list[str]:
    found: set[str] = set()
    stack = [expr]
    visited: set[int] = set()
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in visited:
            continue
        visited.add(cid)
        if z3.is_const(cur) and cur.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            if not z3.is_array(cur):
                found.add(cur.decl().name())
        else:
            stack.extend(cur.children())
    return sorted(found)


# ---------------------------------------------------------------------------
# Action 1: simplify_mba (SiMBA truth-table synthesis + SymPy + Z3 proof)
# ---------------------------------------------------------------------------


def _eval_bv_concrete(expr: z3.BitVecRef, assignments: dict[str, int], bitwidth: int) -> int | None:
    subs = [(z3.BitVec(k, bitwidth), z3.BitVecVal(v, bitwidth)) for k, v in assignments.items()]
    res = z3.simplify(z3.substitute(expr, *subs))
    if z3.is_bv_value(res):
        return res.as_long()
    return None


def _simba_synthesize(
    orig_bv: z3.BitVecRef,
    var_names: list[str],
    bitwidth: int,
) -> list[str]:
    """SiMBA Möbius-inversion linear MBA synthesis over {0, 1}^n for n <= 4.

    Returns a list of candidate simplified expressions ordered from cleanest to
    most general. Each candidate MUST subsequently be verified by Z3.
    """
    n = len(var_names)
    if n == 0:
        val = _eval_bv_concrete(orig_bv, {}, bitwidth)
        if val is not None:
            signed = _to_signed(val, bitwidth)
            return [str(signed) if -16 <= signed <= 255 else hex(val)]
        return []
    if n > 4:
        return []

    modulus = 1 << bitwidth
    # Evaluate on all 2^n corners in {0, 1}^n
    f_vals: dict[int, int] = {}
    for mask_bits in range(1 << n):
        assign = {var_names[i]: (1 if (mask_bits & (1 << i)) else 0) for i in range(n)}
        val = _eval_bv_concrete(orig_bv, assign, bitwidth)
        if val is None:
            return []
        f_vals[mask_bits] = val % modulus

    # Möbius inversion in Z_{2^w}:
    # f(x) = sum_{S} c_S * AND_{i in S} x_i  (mod 2^w)
    coeffs: dict[int, int] = {}
    for mask_bits in range(1 << n):
        total = f_vals[mask_bits]
        sub = (mask_bits - 1) & mask_bits
        while True:
            if sub != mask_bits:
                total = (total - coeffs[sub]) % modulus
            if sub == 0:
                break
            sub = (sub - 1) & mask_bits
        if mask_bits != 0:
            total = (total - coeffs[0]) % modulus
        coeffs[mask_bits] = total

    signed_coeffs = {k: _to_signed(v, bitwidth) for k, v in coeffs.items()}
    candidates: list[str] = []

    # Constant check
    if all(signed_coeffs[m] == 0 for m in range(1, 1 << n)):
        c0 = signed_coeffs[0]
        candidates.append(str(c0) if -16 <= c0 <= 255 else hex(coeffs[0]))
        return candidates

    # Recognize crisp 1-var canonical forms
    if n == 1:
        x = var_names[0]
        c0, cx = signed_coeffs[0], signed_coeffs[1]
        if c0 == -1 and cx == -1:
            candidates.append(f"~{x}")
        elif c0 == 0 and cx == 1:
            candidates.append(x)
        elif c0 == 0 and cx == -1:
            candidates.append(f"-{x}")

    # Recognize crisp 2-var canonical bitwise/arithmetic forms
    if n == 2:
        x, y = var_names[0], var_names[1]
        c0 = signed_coeffs[0]
        cx = signed_coeffs[1]
        cy = signed_coeffs[2]
        cxy = signed_coeffs[3]
        patterns: dict[tuple[int, int, int, int], str] = {
            (0, 1, 1, 0): f"{x} + {y}",
            (0, 1, -1, 0): f"{x} - {y}",
            (0, -1, 1, 0): f"{y} - {x}",
            (0, 0, 0, 1): f"{x} & {y}",
            (0, 1, 1, -1): f"{x} | {y}",
            (0, 1, 1, -2): f"{x} ^ {y}",
            (-1, 0, 0, -1): f"~({x} & {y})",
            (-1, -1, -1, 1): f"~({x} | {y})",
            (-1, -1, -1, 2): f"~({x} ^ {y})",
            (0, 1, 0, -1): f"{x} & ~{y}",
            (0, 0, 1, -1): f"~{x} & {y}",
            (-1, 0, -1, 1): f"{x} | ~{y}",
            (-1, -1, 0, 1): f"~{x} | {y}",
        }
        if (c0, cx, cy, cxy) in patterns:
            candidates.append(patterns[(c0, cx, cy, cxy)])

    # General linear combination of conjunction basis terms
    terms: list[tuple[int, str]] = []
    if signed_coeffs[0] != 0:
        terms.append((signed_coeffs[0], ""))
    for mask_bits in range(1, 1 << n):
        c = signed_coeffs[mask_bits]
        if c == 0:
            continue
        names = [var_names[i] for i in range(n) if (mask_bits & (1 << i))]
        term_str = names[0] if len(names) == 1 else "(" + " & ".join(names) + ")"
        terms.append((c, term_str))

    if terms:
        parts: list[str] = []
        for idx, (c, t) in enumerate(terms):
            if not t:
                lit = str(c) if -16 <= c <= 255 else hex(c & _mask(bitwidth))
                if idx == 0:
                    parts.append(lit)
                elif c < 0 and -16 <= c:
                    parts.append(f"- {-c}")
                else:
                    parts.append(f"+ {lit}")
            else:
                if idx == 0:
                    if c == 1:
                        parts.append(t)
                    elif c == -1:
                        parts.append(f"-{t}")
                    else:
                        parts.append(f"{c} * {t}")
                else:
                    if c == 1:
                        parts.append(f"+ {t}")
                    elif c == -1:
                        parts.append(f"- {t}")
                    elif c > 0:
                        parts.append(f"+ {c} * {t}")
                    else:
                        parts.append(f"- {-c} * {t}")
        candidates.append(" ".join(parts))

    return candidates


def _sympy_simplify_candidate(expr_str: str, var_names: list[str], bitwidth: int) -> str | None:
    if len(expr_str) > 1024:
        return None
    """Attempt safe SymPy algebraic simplification for arithmetic/polynomial expressions.

    Only runs if the AST contains pure arithmetic (+, -, *, **, unary -) over
    variables and integer constants (never invokes sympy.sympify on raw strings!).
    """
    try:
        tree = ast.parse(expr_str.strip(), mode="eval")
    except SyntaxError:
        return None

    sym_map = {name: sp.Symbol(name, integer=True) for name in var_names}

    def _to_sympy(node: ast.AST, depth: int = 0) -> sp.Expr | None:
        if depth > MAX_AST_DEPTH:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return sp.Integer(node.value)
        if isinstance(node, ast.Name):
            if node.id in sym_map:
                return sym_map[node.id]
            return None
        if isinstance(node, ast.UnaryOp):
            inner = _to_sympy(node.operand, depth + 1)
            if inner is None:
                return None
            if isinstance(node.op, ast.USub):
                return -inner
            if isinstance(node.op, ast.UAdd):
                return inner
            if isinstance(node.op, ast.Invert):
                # ~x == -1 - x in two's complement ring Z_{2^w}
                return sp.Integer(-1) - inner
            return None
        if isinstance(node, ast.BinOp):
            l = _to_sympy(node.left, depth + 1)
            r = _to_sympy(node.right, depth + 1)
            if l is None or r is None:
                return None
            if isinstance(node.op, ast.Add):
                return l + r
            if isinstance(node.op, ast.Sub):
                return l - r
            if isinstance(node.op, ast.Mult):
                return l * r
            if isinstance(node.op, ast.Pow) and isinstance(r, sp.Integer) and 0 <= int(r) <= 16:
                return l ** int(r)
            return None
        return None

    sp_expr = _to_sympy(tree.body)
    if sp_expr is None:
        return None

    expanded = sp.expand(sp_expr)
    # Reduce integer coefficients modulo 2^bitwidth (signed minimal)
    modulus = 1 << bitwidth
    if expanded.is_Add:
        new_terms = []
        for term in expanded.args:
            coeff, rest = term.as_coeff_Mul()
            if coeff.is_Integer:
                c_mod = _to_signed(int(coeff) % modulus, bitwidth)
                if c_mod != 0:
                    new_terms.append(sp.Integer(c_mod) * rest)
            else:
                new_terms.append(term)
        reduced = sp.Add(*new_terms) if new_terms else sp.Integer(0)
    else:
        coeff, rest = expanded.as_coeff_Mul()
        if coeff.is_Integer:
            c_mod = _to_signed(int(coeff) % modulus, bitwidth)
            reduced = sp.Integer(c_mod) * rest if c_mod != 0 else sp.Integer(0)
        else:
            reduced = expanded

    cand = str(sp.simplify(reduced))
    return cand


def _prove_bv_equivalent(
    orig: z3.BitVecRef,
    cand: z3.BitVecRef,
    timeout_ms: int,
) -> bool:
    solver = _make_solver(timeout_ms)
    a, b = _coerce_bv(orig, cand, orig.size())
    solver.add(a != b)
    return solver.check() == z3.unsat


def _simplify_mba_bv(
    orig_bv: z3.BitVecRef,
    orig_str: str,
    bitwidth: int,
    var_order: list[str],
    env: dict[str, z3.BitVecRef],
    timeout_ms: int,
) -> dict[str, Any]:
    # Active variables actually referenced in orig_bv
    referenced = _collect_z3_vars(orig_bv)
    active_vars = [v for v in var_order if v in referenced]
    for v in referenced:
        if v not in active_vars:
            active_vars.append(v)

    candidates: list[str] = []

    # (a) SiMBA linear/bitwise truth-table synthesis (<= 4 vars)
    if len(active_vars) <= 4:
        candidates.extend(_simba_synthesize(orig_bv, active_vars, bitwidth))

    # (b) SymPy algebraic simplification fallback
    sp_cand = _sympy_simplify_candidate(orig_str, active_vars, bitwidth)
    if sp_cand and sp_cand not in candidates:
        candidates.append(sp_cand)

    # (c) Z3 built-in simplify candidate
    z3_simp = z3.simplify(orig_bv)
    z3_cand = _strip_outer_parens(z3_to_infix(z3_simp))
    if z3_cand and z3_cand not in candidates:
        candidates.append(z3_cand)

    # Evaluate and prove equivalence for each candidate, keeping the shortest proved one
    best_expr = orig_str.strip()
    best_len = len(best_expr)
    best_proved = False

    seen: set[str] = set()
    for cand in candidates:
        c_clean = _strip_outer_parens(cand)
        if not c_clean or c_clean in seen:
            continue
        seen.add(c_clean)
        try:
            cand_parser = SafeASTZ3Parser(dict(env), default_bitwidth=bitwidth, auto_create=False)
            cand_bv = _to_bv(cand_parser.parse(c_clean), bitwidth)
        except SymExecInputError:
            continue

        if _prove_bv_equivalent(orig_bv, cand_bv, timeout_ms):
            if not best_proved or len(c_clean) < best_len:
                best_expr = c_clean
                best_len = len(c_clean)
                best_proved = True

    # NOTE: when no candidate was proved, do NOT report proved_equivalent via a trivial
    # self-comparison; the unchanged expression is returned with proved_equivalent=False.

    return {
        "ok": True,
        "original": orig_str.strip(),
        "simplified": best_expr,
        "proved_equivalent": best_proved,
        "bitwidth": bitwidth,
        "vars": active_vars,
    }


def simplify_mba(payload: dict[str, Any]) -> dict[str, Any]:
    """Simplify a Mixed Boolean-Arithmetic (MBA) expression with mandatory Z3 proof."""
    expr_str = payload.get("expr")
    if not isinstance(expr_str, str) or not expr_str.strip():
        raise SymExecInputError("simplify_mba requires a non-empty 'expr' string")

    bitwidth = _validate_bitwidth(payload.get("bitwidth"), default=64)
    timeout_ms = _clamp_timeout_ms(payload.get("timeout_ms"))

    env: dict[str, z3.BitVecRef] = {}
    var_order: list[str] = []
    explicit_vars = payload.get("vars")
    if explicit_vars is not None:
        if not isinstance(explicit_vars, list):
            raise SymExecInputError("vars must be a list of variable names")
        for v in explicit_vars:
            if not isinstance(v, str) or not _IDENT_RE.match(v):
                raise SymExecInputError(f"invalid variable name in vars: {v!r}")
            env[v] = z3.BitVec(v, bitwidth)
            if v not in var_order:
                var_order.append(v)

    parser = SafeASTZ3Parser(env, default_bitwidth=bitwidth, auto_create=True, var_order=var_order)
    parsed = parser.parse(expr_str)
    orig_bv = _to_bv(parsed, bitwidth)

    return _simplify_mba_bv(
        orig_bv=orig_bv,
        orig_str=expr_str,
        bitwidth=bitwidth,
        var_order=var_order,
        env=env,
        timeout_ms=timeout_ms,
    )


# ---------------------------------------------------------------------------
# Capstone Disassembler + Bounded Symbolic Lifter (ARM64 / ARM / Thumb / x86)
# ---------------------------------------------------------------------------


@dataclass
class DisasmInsn:
    address: int
    mnemonic: str
    op_str: str
    size: int = 4


def _normalize_arch(arch: Any) -> str:
    if not isinstance(arch, str) or not arch.strip():
        raise SymExecInputError("arch must be specified (arm64, arm, thumb, x86_64, x86)")
    a = arch.strip().lower().replace("-", "_")
    aliases = {
        "aarch64": "arm64",
        "arm64e": "arm64",
        "arm32": "arm",
        "amd64": "x86_64",
        "x64": "x86_64",
        "i386": "x86",
        "x86_32": "x86",
    }
    a = aliases.get(a, a)
    if a not in SUPPORTED_ARCHES:
        raise SymExecInputError(f"unsupported arch {arch!r}; expected one of {SUPPORTED_ARCHES}")
    return a


def disassemble_code(
    code_bytes: bytes,
    arch: str,
    base_addr: int = 0,
    max_insns: int = MAX_SOLVE_PATH_INSNS,
) -> list[DisasmInsn]:
    arch = _normalize_arch(arch)
    if arch == "arm64":
        md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_ARM)
    elif arch == "arm":
        md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    elif arch == "thumb":
        md = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)
    elif arch == "x86_64":
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    else:
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)

    insns: list[DisasmInsn] = []
    for insn in md.disasm(code_bytes, base_addr):
        insns.append(
            DisasmInsn(
                address=insn.address,
                mnemonic=insn.mnemonic.lower(),
                op_str=insn.op_str.strip(),
                size=insn.size,
            )
        )
        if len(insns) >= max_insns:
            break
    return insns


def _split_operands(op_str: str) -> list[str]:
    """Split comma-separated assembly operands while respecting [...] brackets."""
    if not op_str.strip():
        return []
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in op_str:
        if ch == "[":
            depth += 1
            cur.append(ch)
        elif ch == "]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


# Register metadata tables
_X86_64_REGS = {
    "rax": ("rax", 64, 0), "eax": ("rax", 32, 0), "ax": ("rax", 16, 0), "al": ("rax", 8, 0), "ah": ("rax", 8, 8),
    "rbx": ("rbx", 64, 0), "ebx": ("rbx", 32, 0), "bx": ("rbx", 16, 0), "bl": ("rbx", 8, 0), "bh": ("rbx", 8, 8),
    "rcx": ("rcx", 64, 0), "ecx": ("rcx", 32, 0), "cx": ("rcx", 16, 0), "cl": ("rcx", 8, 0), "ch": ("rcx", 8, 8),
    "rdx": ("rdx", 64, 0), "edx": ("rdx", 32, 0), "dx": ("rdx", 16, 0), "dl": ("rdx", 8, 0), "dh": ("rdx", 8, 8),
    "rsi": ("rsi", 64, 0), "esi": ("rsi", 32, 0), "si": ("rsi", 16, 0), "sil": ("rsi", 8, 0),
    "rdi": ("rdi", 64, 0), "edi": ("rdi", 32, 0), "di": ("rdi", 16, 0), "dil": ("rdi", 8, 0),
    "rbp": ("rbp", 64, 0), "ebp": ("rbp", 32, 0), "bp": ("rbp", 16, 0), "bpl": ("rbp", 8, 0),
    "rsp": ("rsp", 64, 0), "esp": ("rsp", 32, 0), "sp": ("rsp", 16, 0), "spl": ("rsp", 8, 0),
    "rip": ("rip", 64, 0), "eip": ("rip", 32, 0),
}
for _i in range(8, 16):
    _X86_64_REGS[f"r{_i}"] = (f"r{_i}", 64, 0)
    _X86_64_REGS[f"r{_i}d"] = (f"r{_i}", 32, 0)
    _X86_64_REGS[f"r{_i}w"] = (f"r{_i}", 16, 0)
    _X86_64_REGS[f"r{_i}b"] = (f"r{_i}", 8, 0)

_X86_32_REGS = {
    "eax": ("eax", 32, 0), "ax": ("eax", 16, 0), "al": ("eax", 8, 0), "ah": ("eax", 8, 8),
    "ebx": ("ebx", 32, 0), "bx": ("ebx", 16, 0), "bl": ("ebx", 8, 0), "bh": ("ebx", 8, 8),
    "ecx": ("ecx", 32, 0), "cx": ("ecx", 16, 0), "cl": ("ecx", 8, 0), "ch": ("ecx", 8, 8),
    "edx": ("edx", 32, 0), "dx": ("edx", 16, 0), "dl": ("edx", 8, 0), "dh": ("edx", 8, 8),
    "esi": ("esi", 32, 0), "si": ("esi", 16, 0),
    "edi": ("edi", 32, 0), "di": ("edi", 16, 0),
    "ebp": ("ebp", 32, 0), "bp": ("ebp", 16, 0),
    "esp": ("esp", 32, 0), "sp": ("esp", 16, 0),
    "eip": ("eip", 32, 0),
}

_ARM32_ALIASES = {
    "sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12",
    "sp": "r13", "lr": "r14", "pc": "r15",
}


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


_ARM64_SIMD_FP_REG_RE = re.compile(
    r"(?<![a-z0-9_])(?:[qvdshb](?:[0-9]|[12][0-9]|3[01]))(?:\.[0-9a-z]+)?(?:\[\d+\])?(?![a-z0-9_])",
    re.IGNORECASE,
)


def _find_arm64_simd_fp_regs(ops: list[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for op in ops:
        for match in _ARM64_SIMD_FP_REG_RE.finditer(op):
            tok = match.group(0).lower()
            if tok not in seen:
                seen.add(tok)
                found.append(tok)
    return found


_ARM64_INDIRECT_BRANCH_MNEMONICS = frozenset(
    {"br", "blr", "braa", "brab", "blraa", "blrab", "braaz", "brabz", "blraaz", "blrabz"}
)


class SymbolicState:
    """Bounded Z3 BitVec symbolic CPU & memory state."""

    def __init__(
        self,
        arch: str,
        concrete_state: dict[str, Any] | None = None,
        memory_writes: Any = None,
        symbolic_vars: list[str] | None = None,
    ) -> None:
        self.arch = _normalize_arch(arch)
        self.ptr_bits = 64 if self.arch in ("arm64", "x86_64") else 32
        self.regs: dict[str, z3.BitVecRef] = {}
        self.init_vars: dict[str, z3.BitVecRef] = {}
        self.flags: dict[str, z3.BoolRef] = {
            "N": z3.Bool("init_N"),
            "Z": z3.Bool("init_Z"),
            "C": z3.Bool("init_C"),
            "V": z3.Bool("init_V"),
        }
        # Byte-addressed symbolic memory backed by Z3 Array + concrete fast-path cache
        self.mem: z3.ArrayRef = z3.Array("mem", z3.BitVecSort(self.ptr_bits), z3.BitVecSort(8))
        self.concrete_mem: dict[int, int] = {}
        # base_key -> (base_expr, {byte_offset: byte_expr}); exact-alias-safe slot cache
        self.symbolic_slots: dict[str, tuple[z3.BitVecRef, dict[int, z3.BitVecRef]]] = {}
        self.symbolic_mem_written = False
        self.saw_unknown_call = False
        self.unknown_call_count = 0
        self.havoc_count = 0
        self._havoc_serial = 0

        # Tracking for current instruction (used by backward slicer)
        self._cur_reads: set[str] = set()
        self._cur_writes: set[str] = set()
        self._cur_reads_mem = False
        self._cur_writes_mem = False

        # Explicit symbolic vars take precedence (initialized as fresh symbolic BitVecs)
        explicit_sym: set[str] = set()
        if symbolic_vars:
            for r in symbolic_vars:
                if isinstance(r, str) and r.strip():
                    canon, _w, _off = self._reg_info(r.strip())
                    if canon:
                        explicit_sym.add(canon)
                        self._ensure_reg(canon)

        # Apply concrete register overrides (except those explicitly forced symbolic)
        if concrete_state:
            if not isinstance(concrete_state, dict):
                raise SymExecInputError("concrete_state must be a dict mapping register names to values")
            for rname, rval in concrete_state.items():
                val_int = _parse_int(rval, name=f"concrete_state[{rname}]")
                canon, width, _off = self._reg_info(rname)
                if canon and canon not in explicit_sym:
                    self.write_reg(rname, z3.BitVecVal(val_int, width), track=False)

        # Apply initial memory writes
        if memory_writes:
            self.apply_memory_writes(memory_writes)

    def apply_memory_writes(self, memory_writes: Any) -> None:
        if isinstance(memory_writes, dict):
            for addr_k, data_v in memory_writes.items():
                addr = _parse_int(addr_k, name="memory_writes key")
                if isinstance(data_v, str):
                    raw = _parse_hex_bytes(data_v, name=f"memory_writes[{addr_k}]", max_bytes=16_384)
                    self.load_concrete_bytes(addr, raw)
                elif isinstance(data_v, int):
                    self.load_concrete_bytes(addr, (data_v & _mask(self.ptr_bits)).to_bytes(self.ptr_bits // 8, "little"))
                else:
                    raise SymExecInputError(f"unsupported memory_writes value for {addr_k}")
        elif isinstance(memory_writes, list):
            for item in memory_writes:
                if not isinstance(item, dict):
                    raise SymExecInputError("memory_writes list items must be dicts")
                addr = _parse_int(item.get("address", item.get("addr")), name="memory_write.address")
                hex_str = item.get("hex", item.get("data_hex", item.get("bytes_hex")))
                if hex_str is not None:
                    raw = _parse_hex_bytes(hex_str, name="memory_write.hex", max_bytes=16_384)
                    self.load_concrete_bytes(addr, raw)
                elif "value" in item:
                    size = int(item.get("size", self.ptr_bits // 8))
                    val = _parse_int(item["value"], name="memory_write.value")
                    self.load_concrete_bytes(addr, (val & _mask(size * 8)).to_bytes(size, "little"))
                else:
                    raise SymExecInputError("memory_write entry must include 'hex' or 'value'")
        else:
            raise SymExecInputError("memory_writes must be a dict or list")

    def load_concrete_bytes(self, base_addr: int, data: bytes) -> None:
        for i, b in enumerate(data):
            a = (base_addr + i) & _mask(self.ptr_bits)
            self.concrete_mem[a] = b
            self.mem = z3.Store(self.mem, z3.BitVecVal(a, self.ptr_bits), z3.BitVecVal(b, 8))

    def _reg_info(self, name: str) -> tuple[str | None, int, int]:
        """Return (canonical_reg, width_bits, bit_offset) or (None, 0, 0)."""
        r = name.strip().lower()
        if self.arch == "arm64":
            if r in ("xzr", "wzr"):
                return (r, 64 if r == "xzr" else 32, 0)
            if r == "sp":
                return ("sp", 64, 0)
            if r == "wsp":
                return ("sp", 32, 0)
            if r == "lr":
                return ("x30", 64, 0)
            if r == "fp":
                return ("x29", 64, 0)
            if r == "pc":
                return ("pc", 64, 0)
            if len(r) >= 2 and r[0] in ("x", "w") and r[1:].isdigit():
                idx = int(r[1:])
                if 0 <= idx <= 30:
                    return (f"x{idx}", 64 if r[0] == "x" else 32, 0)
            return (None, 0, 0)

        if self.arch in ("arm", "thumb"):
            r = _ARM32_ALIASES.get(r, r)
            if len(r) >= 2 and r[0] == "r" and r[1:].isdigit():
                idx = int(r[1:])
                if 0 <= idx <= 15:
                    return (f"r{idx}", 32, 0)
            return (None, 0, 0)

        if self.arch == "x86_64":
            return _X86_64_REGS.get(r, (None, 0, 0))

        return _X86_32_REGS.get(r, (None, 0, 0))

    def canonical_reg(self, name: str) -> str:
        canon, _w, _off = self._reg_info(name)
        return canon or name.strip().lower()

    def _ensure_reg(self, canon: str) -> z3.BitVecRef:
        if canon not in self.regs:
            bv = z3.BitVec(canon, self.ptr_bits)
            self.regs[canon] = bv
            self.init_vars[canon] = bv
        return self.regs[canon]

    def read_reg(self, name: str, *, track: bool = True) -> z3.BitVecRef:
        r = name.strip().lower()
        if self.arch == "arm64" and r in ("xzr", "wzr"):
            return z3.BitVecVal(0, 64 if r == "xzr" else 32)
        canon, width, offset = self._reg_info(r)
        if canon is None:
            raise SymExecInputError(f"unknown register {name!r} for arch {self.arch}")
        if track:
            self._cur_reads.add(canon)
        full = self._ensure_reg(canon)
        if width == self.ptr_bits and offset == 0:
            return full
        return z3.Extract(offset + width - 1, offset, full)

    def write_reg(self, name: str, val: z3.BitVecRef, *, track: bool = True) -> None:
        r = name.strip().lower()
        if self.arch == "arm64" and r in ("xzr", "wzr"):
            return
        canon, width, offset = self._reg_info(r)
        if canon is None:
            raise SymExecInputError(f"unknown register {name!r} for arch {self.arch}")
        if track:
            self._cur_writes.add(canon)
        v = _to_bv(val, width)
        if width == self.ptr_bits and offset == 0:
            self.regs[canon] = v
        elif self.arch == "arm64" and width == 32:
            # ARM64: writing wN zero-extends into 64-bit xN
            self.regs[canon] = z3.ZeroExt(32, v)
        elif self.arch == "x86_64" and width == 32 and offset == 0:
            # x86_64: writing 32-bit subregister zero-extends into 64-bit
            self.regs[canon] = z3.ZeroExt(32, v)
        else:
            # Partial subregister write (16-bit or 8-bit on x86/x86_64) preserves other bits
            full = self._ensure_reg(canon)
            hi_bits = self.ptr_bits - (offset + width)
            parts: list[z3.BitVecRef] = []
            if hi_bits > 0:
                parts.append(z3.Extract(self.ptr_bits - 1, offset + width, full))
            parts.append(v)
            if offset > 0:
                parts.append(z3.Extract(offset - 1, 0, full))
            self.regs[canon] = z3.Concat(*parts) if len(parts) > 1 else parts[0]

    def read_mem(self, addr: z3.BitVecRef, num_bytes: int, *, track: bool = True) -> z3.BitVecRef:
        if track:
            self._cur_reads_mem = True
        addr_bv = _to_bv(addr, self.ptr_bits)
        simp_addr = z3.simplify(addr_bv)
        if not self.symbolic_mem_written and z3.is_bv_value(simp_addr):
            base = simp_addr.as_long()
            if all(((base + i) & _mask(self.ptr_bits)) in self.concrete_mem for i in range(num_bytes)):
                val = 0
                for i in range(num_bytes):
                    val |= self.concrete_mem[(base + i) & _mask(self.ptr_bits)] << (8 * i)
                return z3.BitVecVal(val, num_bytes * 8)

        # Fast symbolic slot lookup (exact base match; stale/aliased slots are invalidated on write)
        entry = self.symbolic_slots.get(str(simp_addr))
        if entry is not None:
            slot_bytes = [entry[1].get(i) for i in range(num_bytes)]
            if all(b is not None for b in slot_bytes):
                ordered = [b for b in reversed(slot_bytes) if b is not None]
                return ordered[0] if len(ordered) == 1 else z3.Concat(*ordered)

        # Little-endian byte assembly from Z3 Array
        byte_exprs = [
            z3.Select(self.mem, addr_bv + z3.BitVecVal(i, self.ptr_bits))
            for i in range(num_bytes - 1, -1, -1)
        ]
        return byte_exprs[0] if num_bytes == 1 else z3.Concat(*byte_exprs)

    def _invalidate_slots(self, simp_addr: z3.BitVecRef, num_bytes: int) -> None:
        """Drop cached symbolic slots that the write [simp_addr, +num_bytes) overwrites or may alias."""
        for key in list(self.symbolic_slots):
            base_expr, bytes_map = self.symbolic_slots[key]
            delta = z3.simplify(simp_addr - base_expr)
            if not z3.is_bv_value(delta):
                del self.symbolic_slots[key]  # unknown aliasing -> be conservative
                continue
            d = delta.as_long()
            if d >= (1 << (self.ptr_bits - 1)):
                d -= 1 << self.ptr_bits
            # slot byte j lives at base+j; write covers base+d .. base+d+num_bytes-1
            for j in [j for j in bytes_map if d <= j < d + num_bytes]:
                del bytes_map[j]
            if not bytes_map:
                del self.symbolic_slots[key]

    def havoc_memory(self) -> None:
        """Replace memory with a fresh unconstrained array (unknown side effects)."""
        self._havoc_serial += 1
        self.mem = z3.Array(f"mem_havoc_{self._havoc_serial}", z3.BitVecSort(self.ptr_bits), z3.BitVecSort(8))
        self.concrete_mem = {}
        self.symbolic_slots = {}
        self.symbolic_mem_written = True

    def write_mem(self, addr: z3.BitVecRef, val: z3.BitVecRef, num_bytes: int, *, track: bool = True) -> None:
        if track:
            self._cur_writes_mem = True
        addr_bv = _to_bv(addr, self.ptr_bits)
        val_bv = _to_bv(val, num_bytes * 8)
        simp_addr = z3.simplify(addr_bv)
        simp_val = z3.simplify(val_bv)
        self._invalidate_slots(simp_addr, num_bytes)
        if z3.is_bv_value(simp_addr) and z3.is_bv_value(simp_val):
            base = simp_addr.as_long()
            v_int = simp_val.as_long()
            for i in range(num_bytes):
                a = (base + i) & _mask(self.ptr_bits)
                b = (v_int >> (8 * i)) & 0xFF
                self.concrete_mem[a] = b
                self.mem = z3.Store(self.mem, z3.BitVecVal(a, self.ptr_bits), z3.BitVecVal(b, 8))
            return

        self.symbolic_mem_written = True
        entry = self.symbolic_slots.setdefault(str(simp_addr), (simp_addr, {}))
        for i in range(num_bytes):
            byte_val = z3.simplify(z3.Extract(8 * i + 7, 8 * i, simp_val))
            entry[1][i] = byte_val
            self.mem = z3.Store(self.mem, addr_bv + z3.BitVecVal(i, self.ptr_bits), byte_val)

    def fresh_havoc_reg(self, name: str, tag: str) -> None:
        """Write a fresh unconstrained symbolic value to register ``name`` (tracked as a write)."""
        canon, width, _off = self._reg_info(name)
        if canon is None or canon in ("xzr", "wzr", "pc", "rip", "eip", "r15"):
            return
        self.havoc_count += 1
        self.write_reg(name, z3.BitVec(f"{tag}_{canon}_{self._havoc_serial_next()}", width or self.ptr_bits))

    def _havoc_serial_next(self) -> int:
        self._havoc_serial += 1
        return self._havoc_serial

    def havoc_flags(self) -> None:
        for k in ("N", "Z", "C", "V"):
            self.flags[k] = z3.Bool(f"havoc_flag_{k}_{self._havoc_serial_next()}")
        self._cur_writes.add("FLAGS")

    def set_flags_add(self, a: z3.BitVecRef, b: z3.BitVecRef, res: z3.BitVecRef) -> None:
        zero = z3.BitVecVal(0, res.size())
        self.flags["N"] = res < zero
        self.flags["Z"] = res == zero
        self.flags["C"] = z3.ULT(res, a)
        self.flags["V"] = z3.And((a < zero) == (b < zero), (res < zero) != (a < zero))
        self._cur_writes.add("FLAGS")

    def set_flags_sub(self, a: z3.BitVecRef, b: z3.BitVecRef, res: z3.BitVecRef) -> None:
        zero = z3.BitVecVal(0, res.size())
        self.flags["N"] = res < zero
        self.flags["Z"] = res == zero
        if self.arch in ("arm64", "arm", "thumb"):
            # ARM: C = NOT borrow = (a >=_u b)
            self.flags["C"] = z3.UGE(a, b)
        else:
            # x86: CF = borrow = (a <_u b)
            self.flags["C"] = z3.ULT(a, b)
        self.flags["V"] = z3.And((a < zero) != (b < zero), (res < zero) != (a < zero))
        self._cur_writes.add("FLAGS")

    def set_flags_logic(self, res: z3.BitVecRef) -> None:
        zero = z3.BitVecVal(0, res.size())
        self.flags["N"] = res < zero
        self.flags["Z"] = res == zero
        self.flags["C"] = z3.BoolVal(False)
        self.flags["V"] = z3.BoolVal(False)
        self._cur_writes.add("FLAGS")

    def eval_condition(self, cond: str) -> z3.BoolRef:
        self._cur_reads.add("FLAGS")
        c = cond.lower()
        N, Z, C, V = self.flags["N"], self.flags["Z"], self.flags["C"], self.flags["V"]
        if self.arch in ("arm64", "arm", "thumb"):
            table = {
                "eq": Z,
                "ne": z3.Not(Z),
                "cs": C, "hs": C,
                "cc": z3.Not(C), "lo": z3.Not(C),
                "mi": N,
                "pl": z3.Not(N),
                "vs": V,
                "vc": z3.Not(V),
                "hi": z3.And(C, z3.Not(Z)),
                "ls": z3.Or(z3.Not(C), Z),
                "ge": N == V,
                "lt": N != V,
                "gt": z3.And(z3.Not(Z), N == V),
                "le": z3.Or(Z, N != V),
                "al": z3.BoolVal(True),
                "nv": z3.BoolVal(True),
            }
        else:
            # x86 / x86_64: N=SF, Z=ZF, C=CF, V=OF
            table = {
                "e": Z, "z": Z,
                "ne": z3.Not(Z), "nz": z3.Not(Z),
                "b": C, "c": C, "nae": C,
                "ae": z3.Not(C), "nb": z3.Not(C), "nc": z3.Not(C),
                "be": z3.Or(C, Z), "na": z3.Or(C, Z),
                "a": z3.And(z3.Not(C), z3.Not(Z)), "nbe": z3.And(z3.Not(C), z3.Not(Z)),
                "s": N,
                "ns": z3.Not(N),
                "o": V,
                "no": z3.Not(V),
                "l": N != V, "nge": N != V,
                "ge": N == V, "nl": N == V,
                "le": z3.Or(Z, N != V), "ng": z3.Or(Z, N != V),
                "g": z3.And(z3.Not(Z), N == V), "nle": z3.And(z3.Not(Z), N == V),
            }
        if c not in table:
            raise SymExecInputError(f"unsupported condition code {cond!r} for {self.arch}")
        return table[c]

    def env_for_constraints(self) -> dict[str, z3.BitVecRef]:
        """Build expression environment with both canonical and subregister aliases."""
        env = dict(self.regs)
        if self.arch == "arm64":
            env["xzr"] = z3.BitVecVal(0, 64)
            env["wzr"] = z3.BitVecVal(0, 32)
            for i in range(31):
                xn = f"x{i}"
                if xn in self.regs:
                    env[f"w{i}"] = z3.Extract(31, 0, self.regs[xn])
            if "x30" in self.regs:
                env["lr"] = self.regs["x30"]
            if "x29" in self.regs:
                env["fp"] = self.regs["x29"]
        elif self.arch == "x86_64":
            for alias, (canon, width, offset) in _X86_64_REGS.items():
                if canon in self.regs and alias not in env:
                    env[alias] = z3.Extract(offset + width - 1, offset, self.regs[canon])
        elif self.arch == "x86":
            for alias, (canon, width, offset) in _X86_32_REGS.items():
                if canon in self.regs and alias not in env:
                    env[alias] = z3.Extract(offset + width - 1, offset, self.regs[canon])
        elif self.arch in ("arm", "thumb"):
            for alias, canon in _ARM32_ALIASES.items():
                if canon in self.regs:
                    env[alias] = self.regs[canon]
        return env


class SymbolicLifter:
    """Lifts bounded Capstone instructions into a SymbolicState."""

    def __init__(self, state: SymbolicState) -> None:
        self.state = state
        self.steps: list[TraceStep] = []
        self._cur_step_idx: int = 0
        self._cur_skip_reason: str | None = None

    def step(self, insn: DisasmInsn, idx: int) -> tuple[bool, z3.BoolRef | None]:
        """Execute one instruction.

        Returns ``(is_branch, branch_predicate_or_None)``.
        """
        st = self.state
        self._cur_step_idx = idx
        self._cur_skip_reason = None
        st._cur_reads = set()
        st._cur_writes = set()
        st._cur_reads_mem = False
        st._cur_writes_mem = False

        # Keep PC updated
        pc_name = "rip" if st.arch == "x86_64" else ("eip" if st.arch == "x86" else "pc")
        if st.arch in ("arm", "thumb"):
            pc_name = "r15"
        st.regs[pc_name] = z3.BitVecVal(insn.address + insn.size, st.ptr_bits)

        is_branch = False
        pred: z3.BoolRef | None = None
        supported = True

        if st.arch == "arm64":
            is_branch, pred, supported = self._lift_arm64(insn)
        elif st.arch in ("arm", "thumb"):
            is_branch, pred, supported = self._lift_arm32(insn)
        else:
            is_branch, pred, supported = self._lift_x86(insn)

        self._post_step_soundness(insn, supported)

        self.steps.append(
            TraceStep(
                index=idx,
                address=insn.address,
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
                reads=set(st._cur_reads),
                writes=set(st._cur_writes),
                reads_mem=st._cur_reads_mem,
                writes_mem=st._cur_writes_mem,
                supported=supported,
                skip_reason=self._cur_skip_reason,
            )
        )
        return is_branch, pred

    # ---------------- Soundness: calls & unsupported instructions ----------------

    _CALL_MNEMONICS = {
        "arm64": frozenset({"bl", "blr", "blraa", "blrab", "blraaz", "blrabz"}),
        "arm": frozenset({"bl", "blx"}),
        "thumb": frozenset({"bl", "blx"}),
        "x86": frozenset({"call"}),
        "x86_64": frozenset({"call"}),
    }
    _SYSCALL_MNEMONICS = frozenset({"svc", "syscall", "sysenter", "int", "swi"})

    def _caller_saved(self) -> list[str]:
        arch = self.state.arch
        if arch == "arm64":
            return [f"x{i}" for i in range(19)]
        if arch in ("arm", "thumb"):
            return ["r0", "r1", "r2", "r3", "r12", "r14"]
        if arch == "x86_64":
            return ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
        return ["eax", "ecx", "edx"]

    _NO_REG_DEST_MNEMONICS = frozenset(
        {"str", "stur", "strb", "sturb", "strh", "sturh", "stp", "stnp", "stlr", "stlrb", "stlrh",
         "cmp", "cmn", "tst", "teq", "fcmp", "fcmpe", "ccmp", "ccmn", "push", "test", "b", "br", "ret",
         "cbz", "cbnz", "tbz", "tbnz", "jmp"}
    )

    def _post_step_soundness(self, insn: DisasmInsn, supported: bool) -> None:
        st = self.state
        m = insn.mnemonic.lower().split(".")[0] if st.arch in ("arm", "thumb") else insn.mnemonic.lower()
        if m in self._CALL_MNEMONICS.get(st.arch, frozenset()):
            st.saw_unknown_call = True
            st.unknown_call_count += 1
            for reg in self._caller_saved():
                st.fresh_havoc_reg(reg, f"call{self._cur_step_idx}")
            st.havoc_flags()
            return
        if m in self._SYSCALL_MNEMONICS:
            st.saw_unknown_call = True
            st.unknown_call_count += 1
            for reg in self._caller_saved():
                st.fresh_havoc_reg(reg, f"sys{self._cur_step_idx}")
            st.havoc_flags()
            st.havoc_memory()
            return
        if supported:
            return

        # Unrecognized / unsupported instruction: taint every plausible destination
        # with fresh unconstrained values instead of leaving stale pre-instruction state.
        ops = _split_operands(insn.op_str)
        if self._cur_skip_reason is None:
            self._cur_skip_reason = "unsupported_instruction"
        if m in ("ldp", "ldnp", "ldpsw", "ldaxp", "ldxp", "xchg", "xadd", "cmpxchg"):
            dests = [o for o in ops[:2]]
        elif m in self._NO_REG_DEST_MNEMONICS:
            dests = []
        elif ops:
            dests = [ops[0]]
        else:
            dests = []
        for d in dests:
            canon, _w, _o = st._reg_info(d)
            if canon is not None:
                st.fresh_havoc_reg(d, f"havoc{self._cur_step_idx}")
        # Writeback / memory side effects
        is_store = m in ("str", "stur", "strb", "sturb", "strh", "sturh", "stp", "stnp", "stlr", "stlrb", "stlrh", "push")
        if is_store or (ops and ("[" in ops[0] and st.arch in ("x86", "x86_64"))):
            st.havoc_memory()
        # Flags are unknown after any unsupported instruction
        st.havoc_flags()
        # Stack pointer writeback on push/pop-like unknowns
        if m in ("push", "pop", "ldm", "stm", "ldmia", "stmdb", "stmia", "ldmdb"):
            sp = "sp" if st.arch in ("arm64", "arm", "thumb") else ("rsp" if st.arch == "x86_64" else "esp")
            st.fresh_havoc_reg(sp, f"havoc{self._cur_step_idx}")

    # ---------------- ARM64 Lifter ----------------

    def _parse_arm_imm(self, tok: str) -> int:
        s = tok.strip().lstrip("#")
        return int(s, 0)

    def _arm64_apply_modifier(self, val: z3.BitVecRef, mod: str, target_bits: int) -> z3.BitVecRef:
        parts = mod.strip().lower().split()
        if not parts:
            return _to_bv(val, target_bits)
        op = parts[0]
        amt = self._parse_arm_imm(parts[1]) if len(parts) > 1 else 0
        if op == "lsl":
            v = _to_bv(val, target_bits)
            return v << z3.BitVecVal(amt, target_bits) if amt else v
        if op == "lsr":
            v = _to_bv(val, target_bits)
            return z3.LShR(v, z3.BitVecVal(amt, target_bits)) if amt else v
        if op == "asr":
            v = _to_bv(val, target_bits)
            return v >> z3.BitVecVal(amt, target_bits) if amt else v
        if op == "ror":
            v = _to_bv(val, target_bits)
            return z3.RotateRight(v, z3.BitVecVal(amt, target_bits)) if amt else v
        if op in ("uxtb", "uxth", "uxtw", "uxtx"):
            src_bits = {"uxtb": 8, "uxth": 16, "uxtw": 32, "uxtx": 64}[op]
            ext = z3.Extract(min(src_bits, val.size()) - 1, 0, val)
            v = z3.ZeroExt(target_bits - ext.size(), ext) if target_bits > ext.size() else _to_bv(ext, target_bits)
            return v << z3.BitVecVal(amt, target_bits) if amt else v
        if op in ("sxtb", "sxth", "sxtw", "sxtx"):
            src_bits = {"sxtb": 8, "sxth": 16, "sxtw": 32, "sxtx": 64}[op]
            ext = z3.Extract(min(src_bits, val.size()) - 1, 0, val)
            v = z3.SignExt(target_bits - ext.size(), ext) if target_bits > ext.size() else _to_bv(ext, target_bits)
            return v << z3.BitVecVal(amt, target_bits) if amt else v
        return _to_bv(val, target_bits)

    def _arm64_read_operand(self, tok: str, width: int, mod: str | None = None) -> z3.BitVecRef:
        t = tok.strip()
        if t.startswith("#") or re.match(r"^-?(0x[0-9a-fA-F]+|\d+)$", t):
            val = z3.BitVecVal(self._parse_arm_imm(t), width)
        else:
            val = self.state.read_reg(t)
        if mod:
            return self._arm64_apply_modifier(val, mod, width)
        return _to_bv(val, width)

    def _arm64_parse_mem(self, ops: list[str], mem_idx: int) -> tuple[z3.BitVecRef, str | None, z3.BitVecRef | None, bool]:
        """Parse ARM64 memory operand ``[base, ...]`` with optional pre/post-index."""
        mem_tok = ops[mem_idx].strip()
        pre_index = mem_tok.endswith("!")
        inner = mem_tok.rstrip("!").strip()
        if not (inner.startswith("[") and inner.endswith("]")):
            raise SymExecInputError(f"invalid ARM64 memory operand: {mem_tok}")
        inner_ops = _split_operands(inner[1:-1])
        base_reg = inner_ops[0].strip()
        base_val = self.state.read_reg(base_reg)
        addr = base_val
        if len(inner_ops) >= 2:
            off_tok = inner_ops[1].strip()
            mod = inner_ops[2].strip() if len(inner_ops) >= 3 else None
            off_val = self._arm64_read_operand(off_tok, 64, mod=mod)
            addr = base_val + off_val

        # Post-index: [base], #imm
        if not pre_index and mem_idx + 1 < len(ops):
            post_tok = ops[mem_idx + 1].strip()
            if post_tok.startswith("#") or re.match(r"^-?(0x[0-9a-fA-F]+|\d+)$", post_tok):
                post_off = z3.BitVecVal(self._parse_arm_imm(post_tok), 64)
                return addr, base_reg, base_val + post_off, True

        if pre_index:
            return addr, base_reg, addr, True
        return addr, None, None, False

    def _lift_arm64(self, insn: DisasmInsn) -> tuple[bool, z3.BoolRef | None, bool]:
        st = self.state
        m = insn.mnemonic
        ops = _split_operands(insn.op_str)

        if m in ("nop", "hint", "dmb", "dsb", "isb", "paciasp", "autiasp", "bti"):
            return False, None, True

        # Branches
        if m == "b":
            return True, z3.BoolVal(True), True
        if m.startswith("b."):
            return True, st.eval_condition(m[2:]), True
        if m in ("cbz", "cbnz") and len(ops) >= 2:
            rv = st.read_reg(ops[0])
            zero = z3.BitVecVal(0, rv.size())
            return True, (rv == zero if m == "cbz" else rv != zero), True
        if m in ("tbz", "tbnz") and len(ops) >= 3:
            rv = st.read_reg(ops[0])
            bit = self._parse_arm_imm(ops[1])
            bval = z3.Extract(bit, bit, rv)
            return True, (bval == z3.BitVecVal(0, 1) if m == "tbz" else bval != z3.BitVecVal(0, 1)), True
        if m in ("ret", "br", "blr", "bl"):
            if m in ("br", "blr") and ops:
                st.read_reg(ops[0])
            return False, None, True

        if not ops:
            return False, None, False

        # Gracefully skip/havoc ARM64 SIMD/FP instructions (q0..q31, v0..v31, d0..d31, s0..s31, h0..h31, b0..b31)
        # instead of crashing the whole trace with "unknown register 'q0'".
        simd_regs = _find_arm64_simd_fp_regs(ops)
        if simd_regs:
            self._cur_skip_reason = f"unsupported_simd_fp_register:{','.join(simd_regs)}"
            dst_canon_check, dst_w_check, _ = st._reg_info(ops[0])
            if (
                dst_canon_check is not None
                and dst_canon_check not in ("xzr", "wzr")
                and m not in ("str", "stur", "strb", "sturb", "strh", "sturh", "stp", "cmp", "cmn", "tst", "fcmp", "fcmpe")
            ):
                havoc_bv = z3.BitVec(f"havoc_{dst_canon_check}_{self._cur_step_idx}", dst_w_check or 64)
                st.write_reg(ops[0], havoc_bv)
            elif m in ("ldr", "ldur", "str", "stur", "ldp", "stp"):
                mem_idx = 2 if m in ("ldp", "stp") else 1
                if len(ops) > mem_idx and "[" in ops[mem_idx]:
                    try:
                        _, wb_reg, wb_val, _ = self._arm64_parse_mem(ops, mem_idx)
                        if wb_reg is not None and wb_val is not None:
                            st.write_reg(wb_reg, wb_val)
                    except SymExecInputError:
                        pass
            return False, None, False

        # Determine destination width for standard ALU instructions
        dst_canon, dst_w, _ = st._reg_info(ops[0])
        w = dst_w if dst_w else 64

        # Moves & Address calculation
        if m == "mov" and len(ops) >= 2:
            st.write_reg(ops[0], self._arm64_read_operand(ops[1], w))
            return False, None, True
        if m == "movz" and len(ops) >= 2:
            mod = ops[2] if len(ops) >= 3 else None
            st.write_reg(ops[0], self._arm64_read_operand(ops[1], w, mod=mod))
            return False, None, True
        if m == "movn" and len(ops) >= 2:
            mod = ops[2] if len(ops) >= 3 else None
            st.write_reg(ops[0], ~self._arm64_read_operand(ops[1], w, mod=mod))
            return False, None, True
        if m == "movk" and len(ops) >= 2:
            imm = self._parse_arm_imm(ops[1]) & 0xFFFF
            shift = 0
            if len(ops) >= 3 and ops[2].lower().startswith("lsl"):
                shift = self._parse_arm_imm(ops[2].split()[-1])
            cur = st.read_reg(ops[0])
            clear_mask = z3.BitVecVal(~(0xFFFF << shift), w)
            ins_val = z3.BitVecVal(imm << shift, w)
            st.write_reg(ops[0], (cur & clear_mask) | ins_val)
            return False, None, True
        if m == "mvn" and len(ops) >= 2:
            mod = ops[2] if len(ops) >= 3 else None
            st.write_reg(ops[0], ~self._arm64_read_operand(ops[1], w, mod=mod))
            return False, None, True
        if m == "adr" and len(ops) >= 2:
            target = self._parse_arm_imm(ops[1])
            st.write_reg(ops[0], z3.BitVecVal(target, 64))
            return False, None, True
        if m == "adrp" and len(ops) >= 2:
            target = self._parse_arm_imm(ops[1])
            st.write_reg(ops[0], z3.BitVecVal(target & ~0xFFF, 64))
            return False, None, True

        # Arithmetic
        if m in ("add", "adds", "sub", "subs") and len(ops) >= 3:
            a = self._arm64_read_operand(ops[1], w)
            mod = ops[3] if len(ops) >= 4 else None
            b = self._arm64_read_operand(ops[2], w, mod=mod)
            res = (a + b) if m.startswith("add") else (a - b)
            st.write_reg(ops[0], res)
            if m.endswith("s"):
                if m.startswith("add"):
                    st.set_flags_add(a, b, res)
                else:
                    st.set_flags_sub(a, b, res)
            return False, None, True

        if m in ("neg", "negs") and len(ops) >= 2:
            mod = ops[2] if len(ops) >= 3 else None
            b = self._arm64_read_operand(ops[1], w, mod=mod)
            zero = z3.BitVecVal(0, w)
            res = zero - b
            st.write_reg(ops[0], res)
            if m == "negs":
                st.set_flags_sub(zero, b, res)
            return False, None, True

        if m == "mul" and len(ops) >= 3:
            a = self._arm64_read_operand(ops[1], w)
            b = self._arm64_read_operand(ops[2], w)
            st.write_reg(ops[0], a * b)
            return False, None, True

        if m in ("madd", "msub") and len(ops) >= 4:
            a = self._arm64_read_operand(ops[1], w)
            b = self._arm64_read_operand(ops[2], w)
            c = self._arm64_read_operand(ops[3], w)
            res = (c + a * b) if m == "madd" else (c - a * b)
            st.write_reg(ops[0], res)
            return False, None, True

        if m in ("umull", "smull") and len(ops) >= 3:
            a = st.read_reg(ops[1])
            b = st.read_reg(ops[2])
            if m == "umull":
                st.write_reg(ops[0], z3.ZeroExt(64 - a.size(), a) * z3.ZeroExt(64 - b.size(), b))
            else:
                st.write_reg(ops[0], z3.SignExt(64 - a.size(), a) * z3.SignExt(64 - b.size(), b))
            return False, None, True

        if m in ("udiv", "sdiv") and len(ops) >= 3:
            a = self._arm64_read_operand(ops[1], w)
            b = self._arm64_read_operand(ops[2], w)
            zero = z3.BitVecVal(0, w)
            q = z3.UDiv(a, b) if m == "udiv" else (a / b)
            st.write_reg(ops[0], z3.If(b == zero, zero, q))
            return False, None, True

        # Logical
        if m in ("and", "ands", "orr", "eor", "orn", "bic", "bics", "eon") and len(ops) >= 3:
            a = self._arm64_read_operand(ops[1], w)
            mod = ops[3] if len(ops) >= 4 else None
            b = self._arm64_read_operand(ops[2], w, mod=mod)
            if m in ("and", "ands"):
                res = a & b
            elif m == "orr":
                res = a | b
            elif m == "eor":
                res = a ^ b
            elif m == "orn":
                res = a | (~b)
            elif m in ("bic", "bics"):
                res = a & (~b)
            else:  # eon
                res = a ^ (~b)
            st.write_reg(ops[0], res)
            if m in ("ands", "bics"):
                st.set_flags_logic(res)
            return False, None, True

        # Shifts
        if m in ("lsl", "lsr", "asr", "ror", "lslv", "lsrv", "asrv", "rorv") and len(ops) >= 3:
            a = self._arm64_read_operand(ops[1], w)
            sh = self._arm64_read_operand(ops[2], w) & z3.BitVecVal(w - 1, w)
            if m in ("lsl", "lslv"):
                res = a << sh
            elif m in ("lsr", "lsrv"):
                res = z3.LShR(a, sh)
            elif m in ("asr", "asrv"):
                res = a >> sh
            else:
                res = z3.RotateRight(a, sh)
            st.write_reg(ops[0], res)
            return False, None, True

        # Sign/zero extend aliases
        if m in ("uxtb", "uxth", "uxtw", "sxtb", "sxth", "sxtw") and len(ops) >= 2:
            src = st.read_reg(ops[1])
            bits = {"b": 8, "h": 16, "w": 32}[m[-1]]
            low = z3.Extract(min(bits, src.size()) - 1, 0, src)
            ext = z3.ZeroExt(w - low.size(), low) if m.startswith("u") else z3.SignExt(w - low.size(), low)
            st.write_reg(ops[0], ext)
            return False, None, True

        # Bitfield instructions: ubfm, sbfm, bfm, ubfx, sbfx, bfi, bfxil
        if m in ("ubfx", "sbfx") and len(ops) >= 4:
            src = self._arm64_read_operand(ops[1], w)
            lsb = self._parse_arm_imm(ops[2])
            width_bf = self._parse_arm_imm(ops[3])
            hi = min(w - 1, lsb + width_bf - 1)
            field_bits = z3.Extract(hi, lsb, src)
            ext = z3.ZeroExt(w - field_bits.size(), field_bits) if m == "ubfx" else z3.SignExt(w - field_bits.size(), field_bits)
            st.write_reg(ops[0], ext)
            return False, None, True

        if m in ("ubfm", "sbfm", "bfm") and len(ops) >= 4:
            src = self._arm64_read_operand(ops[1], w)
            immr = self._parse_arm_imm(ops[2]) % w
            imms = self._parse_arm_imm(ops[3]) % w
            if imms >= immr:
                # Extract bits [imms:immr]
                fb = z3.Extract(imms, immr, src)
                if m == "ubfm":
                    res = z3.ZeroExt(w - fb.size(), fb) if fb.size() < w else fb
                elif m == "sbfm":
                    res = z3.SignExt(w - fb.size(), fb) if fb.size() < w else fb
                else:
                    dst_cur = st.read_reg(ops[0])
                    mask_val = ((1 << fb.size()) - 1)
                    res = (dst_cur & z3.BitVecVal(~mask_val, w)) | z3.ZeroExt(w - fb.size(), fb)
            else:
                # Left shift / insert: width = imms + 1, lsb = (w - immr) % w
                width_bf = imms + 1
                lsb = (w - immr) % w
                fb = z3.Extract(width_bf - 1, 0, src)
                shifted = z3.ZeroExt(w - width_bf, fb) << z3.BitVecVal(lsb, w)
                if m == "ubfm":
                    res = shifted
                elif m == "sbfm":
                    sign_ext = z3.SignExt(w - width_bf, fb) << z3.BitVecVal(lsb, w)
                    res = sign_ext
                else:
                    dst_cur = st.read_reg(ops[0])
                    mask_val = ((1 << width_bf) - 1) << lsb
                    res = (dst_cur & z3.BitVecVal(~mask_val, w)) | shifted
            st.write_reg(ops[0], res)
            return False, None, True

        if m == "bfi" and len(ops) >= 4:
            dst_cur = st.read_reg(ops[0])
            src = self._arm64_read_operand(ops[1], w)
            lsb = self._parse_arm_imm(ops[2])
            width_bf = self._parse_arm_imm(ops[3])
            mask_val = ((1 << width_bf) - 1) << lsb
            fb = z3.Extract(width_bf - 1, 0, src)
            shifted = z3.ZeroExt(w - width_bf, fb) << z3.BitVecVal(lsb, w)
            st.write_reg(ops[0], (dst_cur & z3.BitVecVal(~mask_val, w)) | shifted)
            return False, None, True

        # Compare & Test
        if m in ("cmp", "cmn", "tst") and len(ops) >= 2:
            a = st.read_reg(ops[0])
            aw = a.size()
            mod = ops[2] if len(ops) >= 3 else None
            b = self._arm64_read_operand(ops[1], aw, mod=mod)
            if m == "cmp":
                st.set_flags_sub(a, b, a - b)
            elif m == "cmn":
                st.set_flags_add(a, b, a + b)
            else:
                st.set_flags_logic(a & b)
            return False, None, True

        # Conditional select
        if m in ("csel", "csinc", "csinv", "csneg") and len(ops) >= 4:
            a = self._arm64_read_operand(ops[1], w)
            b = self._arm64_read_operand(ops[2], w)
            cond = st.eval_condition(ops[3])
            if m == "csinc":
                b = b + z3.BitVecVal(1, w)
            elif m == "csinv":
                b = ~b
            elif m == "csneg":
                b = -b
            st.write_reg(ops[0], z3.If(cond, a, b))
            return False, None, True

        if m in ("cset", "csetm") and len(ops) >= 2:
            cond = st.eval_condition(ops[1])
            true_v = z3.BitVecVal(1 if m == "cset" else -1, w)
            st.write_reg(ops[0], z3.If(cond, true_v, z3.BitVecVal(0, w)))
            return False, None, True

        if m in ("cinc", "cinv", "cneg") and len(ops) >= 3:
            a = self._arm64_read_operand(ops[1], w)
            cond = st.eval_condition(ops[2])
            if m == "cinc":
                alt = a + z3.BitVecVal(1, w)
            elif m == "cinv":
                alt = ~a
            else:
                alt = -a
            st.write_reg(ops[0], z3.If(cond, alt, a))
            return False, None, True

        # Memory loads
        if m in ("ldr", "ldur", "ldrb", "ldurb", "ldrh", "ldurh", "ldrsw", "ldursw", "ldrsh", "ldursh", "ldrsb", "ldursb") and len(ops) >= 2:
            addr, wb_reg, wb_val, _ = self._arm64_parse_mem(ops, 1)
            if m in ("ldrb", "ldurb", "ldrsb", "ldursb"):
                nbytes = 1
            elif m in ("ldrh", "ldurh", "ldrsh", "ldursh"):
                nbytes = 2
            elif m in ("ldrsw", "ldursw"):
                nbytes = 4
            else:
                nbytes = w // 8
            raw = st.read_mem(addr, nbytes)
            signed_load = m in ("ldrsw", "ldursw", "ldrsh", "ldursh", "ldrsb", "ldursb")
            if raw.size() < w:
                val = z3.SignExt(w - raw.size(), raw) if signed_load else z3.ZeroExt(w - raw.size(), raw)
            else:
                val = raw
            st.write_reg(ops[0], val)
            if wb_reg is not None and wb_val is not None:
                st.write_reg(wb_reg, wb_val)
            return False, None, True

        if m == "ldp" and len(ops) >= 3:
            addr, wb_reg, wb_val, _ = self._arm64_parse_mem(ops, 2)
            nbytes = w // 8
            st.write_reg(ops[0], st.read_mem(addr, nbytes))
            st.write_reg(ops[1], st.read_mem(addr + z3.BitVecVal(nbytes, 64), nbytes))
            if wb_reg is not None and wb_val is not None:
                st.write_reg(wb_reg, wb_val)
            return False, None, True

        # Memory stores
        if m in ("str", "stur", "strb", "sturb", "strh", "sturh") and len(ops) >= 2:
            addr, wb_reg, wb_val, _ = self._arm64_parse_mem(ops, 1)
            val = st.read_reg(ops[0])
            if m in ("strb", "sturb"):
                nbytes = 1
            elif m in ("strh", "sturh"):
                nbytes = 2
            else:
                nbytes = val.size() // 8
            st.write_mem(addr, val, nbytes)
            if wb_reg is not None and wb_val is not None:
                st.write_reg(wb_reg, wb_val)
            return False, None, True

        if m == "stp" and len(ops) >= 3:
            addr, wb_reg, wb_val, _ = self._arm64_parse_mem(ops, 2)
            v0 = st.read_reg(ops[0])
            v1 = st.read_reg(ops[1])
            nbytes = v0.size() // 8
            st.write_mem(addr, v0, nbytes)
            st.write_mem(addr + z3.BitVecVal(nbytes, 64), v1, nbytes)
            if wb_reg is not None and wb_val is not None:
                st.write_reg(wb_reg, wb_val)
            return False, None, True

        return False, None, False

    # ---------------- ARM32 / Thumb Lifter ----------------

    def _arm32_read_op(self, tok: str, shift_tok: str | None = None) -> z3.BitVecRef:
        t = tok.strip()
        if t.startswith("#") or re.match(r"^-?(0x[0-9a-fA-F]+|\d+)$", t):
            val = z3.BitVecVal(self._parse_arm_imm(t), 32)
        else:
            val = self.state.read_reg(t)
        if shift_tok:
            parts = shift_tok.strip().lower().split()
            if len(parts) >= 2:
                sop = parts[0]
                sh = self._arm32_read_op(parts[1]) & z3.BitVecVal(31, 32)
                if sop == "lsl":
                    return val << sh
                if sop == "lsr":
                    return z3.LShR(val, sh)
                if sop == "asr":
                    return val >> sh
                if sop == "ror":
                    return z3.RotateRight(val, sh)
        return _to_bv(val, 32)

    def _lift_arm32(self, insn: DisasmInsn) -> tuple[bool, z3.BoolRef | None, bool]:
        st = self.state
        m = insn.mnemonic.split(".")[0]  # strip .w / .n Thumb width suffix
        ops = _split_operands(insn.op_str)

        if m in ("nop", "it", "ite", "itt", "bx", "bl", "blx"):
            return False, None, True

        # Branches
        if m == "b":
            return True, z3.BoolVal(True), True
        if m.startswith("b") and len(m) == 3 and m[1:] in (
            "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al"
        ):
            return True, st.eval_condition(m[1:]), True
        if m in ("cbz", "cbnz") and len(ops) >= 2:
            rv = st.read_reg(ops[0])
            zero = z3.BitVecVal(0, 32)
            return True, (rv == zero if m == "cbz" else rv != zero), True

        if not ops:
            return False, None, False

        set_flags = m.endswith("s") and m not in ("rsb", "bls")
        base_m = m[:-1] if set_flags and m not in ("cmp", "cmn", "tst", "teq") else m

        if base_m == "mov" and len(ops) >= 2:
            res = self._arm32_read_op(ops[1], ops[2] if len(ops) >= 3 else None)
            st.write_reg(ops[0], res)
            if set_flags:
                st.set_flags_logic(res)
            return False, None, True
        if base_m == "movw" and len(ops) >= 2:
            st.write_reg(ops[0], z3.BitVecVal(self._parse_arm_imm(ops[1]) & 0xFFFF, 32))
            return False, None, True
        if base_m == "movt" and len(ops) >= 2:
            cur = st.read_reg(ops[0])
            imm = self._parse_arm_imm(ops[1]) & 0xFFFF
            st.write_reg(ops[0], (cur & z3.BitVecVal(0xFFFF, 32)) | z3.BitVecVal(imm << 16, 32))
            return False, None, True
        if base_m == "mvn" and len(ops) >= 2:
            res = ~self._arm32_read_op(ops[1], ops[2] if len(ops) >= 3 else None)
            st.write_reg(ops[0], res)
            if set_flags:
                st.set_flags_logic(res)
            return False, None, True

        if base_m in ("add", "sub", "rsb", "and", "orr", "eor", "bic", "mul", "lsl", "lsr", "asr", "ror"):
            if len(ops) == 2:
                # 2-operand Thumb form: op Rd, Rm/#imm
                a = self._arm32_read_op(ops[0])
                b = self._arm32_read_op(ops[1])
            elif len(ops) >= 3:
                a = self._arm32_read_op(ops[1])
                b = self._arm32_read_op(ops[2], ops[3] if len(ops) >= 4 else None)
            else:
                return False, None, False

            if base_m == "add":
                res = a + b
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_add(a, b, res)
            elif base_m == "sub":
                res = a - b
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_sub(a, b, res)
            elif base_m == "rsb":
                res = b - a
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_sub(b, a, res)
            elif base_m == "and":
                res = a & b
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            elif base_m == "orr":
                res = a | b
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            elif base_m == "eor":
                res = a ^ b
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            elif base_m == "bic":
                res = a & (~b)
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            elif base_m == "mul":
                res = a * b
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            elif base_m == "lsl":
                res = a << (b & z3.BitVecVal(31, 32))
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            elif base_m == "lsr":
                res = z3.LShR(a, b & z3.BitVecVal(31, 32))
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            elif base_m == "asr":
                res = a >> (b & z3.BitVecVal(31, 32))
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            else:  # ror
                res = z3.RotateRight(a, b & z3.BitVecVal(31, 32))
                st.write_reg(ops[0], res)
                if set_flags:
                    st.set_flags_logic(res)
            return False, None, True

        if m in ("cmp", "cmn", "tst", "teq") and len(ops) >= 2:
            a = self._arm32_read_op(ops[0])
            b = self._arm32_read_op(ops[1], ops[2] if len(ops) >= 3 else None)
            if m == "cmp":
                st.set_flags_sub(a, b, a - b)
            elif m == "cmn":
                st.set_flags_add(a, b, a + b)
            elif m == "tst":
                st.set_flags_logic(a & b)
            else:
                st.set_flags_logic(a ^ b)
            return False, None, True

        if m in ("ldr", "ldrb", "ldrh", "str", "strb", "strh") and len(ops) >= 2:
            mem_tok = ops[1].rstrip("!").strip()
            if mem_tok.startswith("[") and mem_tok.endswith("]"):
                inner = _split_operands(mem_tok[1:-1])
                addr = self._arm32_read_op(inner[0])
                if len(inner) >= 2:
                    addr = addr + self._arm32_read_op(inner[1], inner[2] if len(inner) >= 3 else None)
                nbytes = 1 if m.endswith("b") else (2 if m.endswith("h") else 4)
                if m.startswith("ldr"):
                    raw = st.read_mem(addr, nbytes)
                    st.write_reg(ops[0], z3.ZeroExt(32 - raw.size(), raw) if raw.size() < 32 else raw)
                else:
                    st.write_mem(addr, st.read_reg(ops[0]), nbytes)
                return False, None, True

        return False, None, False

    # ---------------- x86 / x86_64 Lifter ----------------

    def _x86_mem_size(self, tok: str, default_bytes: int) -> int:
        low = tok.lower()
        if "qword ptr" in low:
            return 8
        if "dword ptr" in low:
            return 4
        if "word ptr" in low:
            return 2
        if "byte ptr" in low:
            return 1
        return default_bytes

    def _x86_eval_addr(self, bracket_expr: str) -> z3.BitVecRef:
        """Parse Intel-syntax x86 memory address expression inside [...]."""
        st = self.state
        s = bracket_expr.strip()
        # Tokenize by + and -
        tokens = re.findall(r"[+-]?[^+-]+", s)
        acc = z3.BitVecVal(0, st.ptr_bits)
        for tok in tokens:
            t = tok.strip()
            if not t:
                continue
            neg = False
            if t.startswith("+"):
                t = t[1:].strip()
            elif t.startswith("-"):
                neg = True
                t = t[1:].strip()
            if "*" in t:
                parts = [p.strip() for p in t.split("*")]
                if len(parts) != 2:
                    raise SymExecInputError(f"unsupported x86 scale term: {t}")
                lhs, rhs = parts
                if re.match(r"^(0x[0-9a-fA-F]+|\d+)$", lhs):
                    scale = int(lhs, 0)
                    reg_v = _to_bv(st.read_reg(rhs), st.ptr_bits)
                else:
                    scale = int(rhs, 0)
                    reg_v = _to_bv(st.read_reg(lhs), st.ptr_bits)
                term = reg_v * z3.BitVecVal(scale, st.ptr_bits)
            elif re.match(r"^(0x[0-9a-fA-F]+|\d+)$", t):
                term = z3.BitVecVal(int(t, 0), st.ptr_bits)
            else:
                term = _to_bv(st.read_reg(t), st.ptr_bits)
            acc = (acc - term) if neg else (acc + term)
        return acc

    def _x86_is_mem(self, tok: str) -> bool:
        return "[" in tok and "]" in tok

    def _x86_extract_bracket(self, tok: str) -> str:
        l = tok.index("[")
        r = tok.rindex("]")
        return tok[l + 1 : r]

    def _x86_op_width(self, tok: str) -> int:
        if self._x86_is_mem(tok):
            return self._x86_mem_size(tok, self.state.ptr_bits // 8) * 8
        canon, width, _ = self.state._reg_info(tok)
        if canon:
            return width
        return self.state.ptr_bits

    def _x86_read(self, tok: str, width: int) -> z3.BitVecRef:
        t = tok.strip()
        if self._x86_is_mem(t):
            nbytes = self._x86_mem_size(t, width // 8)
            addr = self._x86_eval_addr(self._x86_extract_bracket(t))
            return _to_bv(self.state.read_mem(addr, nbytes), width)
        if re.match(r"^-?(0x[0-9a-fA-F]+|\d+)$", t):
            return z3.BitVecVal(int(t, 0), width)
        return _to_bv(self.state.read_reg(t), width)

    def _x86_write(self, tok: str, val: z3.BitVecRef, width: int) -> None:
        t = tok.strip()
        if self._x86_is_mem(t):
            nbytes = self._x86_mem_size(t, width // 8)
            addr = self._x86_eval_addr(self._x86_extract_bracket(t))
            self.state.write_mem(addr, val, nbytes)
            return
        self.state.write_reg(t, _to_bv(val, width))

    def _lift_x86(self, insn: DisasmInsn) -> tuple[bool, z3.BoolRef | None, bool]:
        st = self.state
        m = insn.mnemonic
        ops = _split_operands(insn.op_str)

        if m in ("nop", "endbr64", "endbr32", "ret", "call", "leave"):
            return False, None, True

        if m == "jmp":
            return True, z3.BoolVal(True), True
        if m.startswith("j") and len(m) >= 2:
            cond_name = m[1:]
            if cond_name in (
                "e", "z", "ne", "nz", "b", "c", "nae", "ae", "nb", "nc",
                "be", "na", "a", "nbe", "s", "ns", "o", "no",
                "l", "nge", "ge", "nl", "le", "ng", "g", "nle",
            ):
                return True, st.eval_condition(cond_name), True

        if not ops:
            return False, None, False

        w = self._x86_op_width(ops[0])

        if m == "mov" and len(ops) == 2:
            self._x86_write(ops[0], self._x86_read(ops[1], w), w)
            return False, None, True

        if m in ("movzx", "movsx", "movsxd") and len(ops) == 2:
            src_w = self._x86_op_width(ops[1])
            src = self._x86_read(ops[1], src_w)
            if src.size() < w:
                res = z3.ZeroExt(w - src.size(), src) if m == "movzx" else z3.SignExt(w - src.size(), src)
            else:
                res = _to_bv(src, w)
            self._x86_write(ops[0], res, w)
            return False, None, True

        if m == "lea" and len(ops) == 2 and self._x86_is_mem(ops[1]):
            addr = self._x86_eval_addr(self._x86_extract_bracket(ops[1]))
            self._x86_write(ops[0], _to_bv(addr, w), w)
            return False, None, True

        if m == "xchg" and len(ops) == 2:
            a = self._x86_read(ops[0], w)
            b = self._x86_read(ops[1], w)
            self._x86_write(ops[0], b, w)
            self._x86_write(ops[1], a, w)
            return False, None, True

        if m in ("add", "sub", "and", "or", "xor") and len(ops) == 2:
            a = self._x86_read(ops[0], w)
            b = self._x86_read(ops[1], w)
            if m == "add":
                res = a + b
                self._x86_write(ops[0], res, w)
                st.set_flags_add(a, b, res)
            elif m == "sub":
                res = a - b
                self._x86_write(ops[0], res, w)
                st.set_flags_sub(a, b, res)
            elif m == "and":
                res = a & b
                self._x86_write(ops[0], res, w)
                st.set_flags_logic(res)
            elif m == "or":
                res = a | b
                self._x86_write(ops[0], res, w)
                st.set_flags_logic(res)
            else:
                res = a ^ b
                self._x86_write(ops[0], res, w)
                st.set_flags_logic(res)
            return False, None, True

        if m in ("inc", "dec", "neg", "not") and len(ops) == 1:
            a = self._x86_read(ops[0], w)
            if m == "inc":
                res = a + z3.BitVecVal(1, w)
                self._x86_write(ops[0], res, w)
                st.set_flags_add(a, z3.BitVecVal(1, w), res)
            elif m == "dec":
                res = a - z3.BitVecVal(1, w)
                self._x86_write(ops[0], res, w)
                st.set_flags_sub(a, z3.BitVecVal(1, w), res)
            elif m == "neg":
                res = -a
                self._x86_write(ops[0], res, w)
                st.set_flags_sub(z3.BitVecVal(0, w), a, res)
            else:
                self._x86_write(ops[0], ~a, w)
            return False, None, True

        if m == "imul":
            if len(ops) == 2:
                a = self._x86_read(ops[0], w)
                b = self._x86_read(ops[1], w)
                self._x86_write(ops[0], a * b, w)
                return False, None, True
            if len(ops) == 3:
                a = self._x86_read(ops[1], w)
                b = self._x86_read(ops[2], w)
                self._x86_write(ops[0], a * b, w)
                return False, None, True

        if m in ("shl", "sal", "shr", "sar", "rol", "ror") and len(ops) == 2:
            a = self._x86_read(ops[0], w)
            mask_amt = 63 if w == 64 else 31
            sh = self._x86_read(ops[1], w) & z3.BitVecVal(mask_amt, w)
            if m in ("shl", "sal"):
                res = a << sh
            elif m == "shr":
                res = z3.LShR(a, sh)
            elif m == "sar":
                res = a >> sh
            elif m == "rol":
                res = z3.RotateLeft(a, sh)
            else:
                res = z3.RotateRight(a, sh)
            self._x86_write(ops[0], res, w)
            st.set_flags_logic(res)
            return False, None, True

        if m == "cmp" and len(ops) == 2:
            a = self._x86_read(ops[0], w)
            b = self._x86_read(ops[1], w)
            st.set_flags_sub(a, b, a - b)
            return False, None, True

        if m == "test" and len(ops) == 2:
            a = self._x86_read(ops[0], w)
            b = self._x86_read(ops[1], w)
            st.set_flags_logic(a & b)
            return False, None, True

        if m.startswith("cmov") and len(ops) == 2:
            cond = st.eval_condition(m[4:])
            cur = self._x86_read(ops[0], w)
            src = self._x86_read(ops[1], w)
            self._x86_write(ops[0], z3.If(cond, src, cur), w)
            return False, None, True

        if m.startswith("set") and len(ops) == 1:
            cond = st.eval_condition(m[3:])
            self._x86_write(ops[0], z3.If(cond, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8)), 8)
            return False, None, True

        if m == "push" and len(ops) == 1:
            sp_reg = "rsp" if st.arch == "x86_64" else "esp"
            step_bytes = st.ptr_bits // 8
            sp = st.read_reg(sp_reg) - z3.BitVecVal(step_bytes, st.ptr_bits)
            st.write_reg(sp_reg, sp)
            st.write_mem(sp, self._x86_read(ops[0], st.ptr_bits), step_bytes)
            return False, None, True

        if m == "pop" and len(ops) == 1:
            sp_reg = "rsp" if st.arch == "x86_64" else "esp"
            step_bytes = st.ptr_bits // 8
            sp = st.read_reg(sp_reg)
            self._x86_write(ops[0], st.read_mem(sp, step_bytes), st.ptr_bits)
            st.write_reg(sp_reg, sp + z3.BitVecVal(step_bytes, st.ptr_bits))
            return False, None, True

        return False, None, False


# ---------------------------------------------------------------------------
# Action 2: prove_opaque
# ---------------------------------------------------------------------------


def _extract_witness(model: z3.ModelRef, state: SymbolicState) -> dict[str, str]:
    out: dict[str, str] = {}
    for name in sorted(state.init_vars):
        var = state.init_vars[name]
        out[name] = _fmt_hex(_model_bv_int(model, var), var.size())
    return out


def prove_opaque(payload: dict[str, Any]) -> dict[str, Any]:
    """Prove whether a branch predicate is ALWAYS_TAKEN, NEVER_TAKEN, or INPUT_DEPENDENT."""
    code_bytes = _parse_hex_bytes(payload.get("code_hex"), name="code_hex", max_bytes=MAX_CODE_BYTES)
    arch = _normalize_arch(payload.get("arch"))
    base_addr = _parse_int(payload.get("base_addr", 0), name="base_addr")
    branch_addr = _parse_int(payload["branch_addr"], name="branch_addr") if payload.get("branch_addr") is not None else None
    predicate_expr = payload.get("predicate_expr")
    timeout_ms = _clamp_timeout_ms(payload.get("timeout_ms"))

    insns = disassemble_code(code_bytes, arch, base_addr=base_addr, max_insns=MAX_SOLVE_PATH_INSNS)
    if not insns:
        raise SymExecInputError("no instructions decoded from code_hex")

    state = SymbolicState(
        arch=arch,
        concrete_state=_payload_regs(payload),
        memory_writes=_payload_mem(payload),
    )
    lifter = SymbolicLifter(state)

    target_pred: z3.BoolRef | None = None
    target_insn: DisasmInsn | None = None
    executed = 0

    for idx, insn in enumerate(insns):
        is_branch, pred = lifter.step(insn, idx)
        executed += 1
        if branch_addr is not None:
            if insn.address == branch_addr:
                target_pred = pred
                target_insn = insn
                break
        elif is_branch and predicate_expr is None:
            target_pred = pred
            target_insn = insn
            break

    if predicate_expr is not None:
        env = state.env_for_constraints()
        parser = SafeASTZ3Parser(env, default_bitwidth=state.ptr_bits, auto_create=True)
        parsed = parser.parse(predicate_expr)
        # Register any newly auto-created vars into init_vars for witness extraction
        for k, v in env.items():
            if k not in state.regs and k not in state.init_vars and z3.is_const(v):
                state.init_vars[k] = v
        target_pred = _to_bool(parsed)

    if target_pred is None:
        return {
            "ok": True,
            "verdict": "UNKNOWN",
            "reason": "no conditional branch or predicate_expr found in decoded block",
            "branch_addr": hex(branch_addr) if branch_addr is not None else None,
            "branch_insn": None,
            "predicate": None,
            "taken_witness": None,
            "not_taken_witness": None,
            "insns_executed": executed,
        }

    pred_simp = z3.simplify(target_pred)
    s_taken = _make_solver(timeout_ms)
    s_taken.add(pred_simp)
    res_taken = s_taken.check()

    s_not = _make_solver(timeout_ms)
    s_not.add(z3.Not(pred_simp))
    res_not = s_not.check()

    taken_witness: dict[str, str] | None = None
    not_taken_witness: dict[str, str] | None = None

    if res_taken == z3.sat and res_not == z3.unsat:
        verdict = "ALWAYS_TAKEN"
        taken_witness = _extract_witness(s_taken.model(), state)
    elif res_taken == z3.unsat and res_not == z3.sat:
        verdict = "NEVER_TAKEN"
        not_taken_witness = _extract_witness(s_not.model(), state)
    elif res_taken == z3.sat and res_not == z3.sat:
        verdict = "INPUT_DEPENDENT"
        taken_witness = _extract_witness(s_taken.model(), state)
        not_taken_witness = _extract_witness(s_not.model(), state)
    else:
        verdict = "UNKNOWN"

    return {
        "ok": True,
        "verdict": verdict,
        "branch_addr": hex(target_insn.address) if target_insn else (hex(branch_addr) if branch_addr is not None else None),
        "branch_insn": f"{target_insn.mnemonic} {target_insn.op_str}".strip() if target_insn else None,
        "predicate": _strip_outer_parens(z3_to_infix(pred_simp)),
        "taken_witness": taken_witness,
        "not_taken_witness": not_taken_witness,
        "insns_executed": executed,
        "saw_unknown_call": state.saw_unknown_call,
        "unknown_call_count": state.unknown_call_count,
        "havoc_count": state.havoc_count,
        "confidence": (
            "medium"
            if verdict in ("ALWAYS_TAKEN", "NEVER_TAKEN") and (state.saw_unknown_call or state.havoc_count)
            else ("high" if verdict != "UNKNOWN" else "low")
        ),
    }


# ---------------------------------------------------------------------------
# Action 3: solve_path
# ---------------------------------------------------------------------------


def _compile_constraint_item(
    item: Any,
    env: dict[str, z3.BitVecRef],
    default_bw: int,
) -> z3.BoolRef:
    if isinstance(item, str):
        parser = SafeASTZ3Parser(env, default_bitwidth=default_bw, auto_create=True)
        return _to_bool(parser.parse(item))

    if isinstance(item, dict):
        reg = item.get("reg")
        if not isinstance(reg, str) or not reg.strip():
            raise SymExecInputError("dict constraint must include 'reg'")
        r_low = reg.strip().lower()
        if r_low not in env:
            raise SymExecInputError(f"register {reg!r} not present in symbolic state")
        lhs = env[r_low]
        bw = lhs.size()
        op_keys = {
            "equals": lambda a, b: a == b,
            "eq": lambda a, b: a == b,
            "not_equals": lambda a, b: a != b,
            "ne": lambda a, b: a != b,
            "lt": lambda a, b: a < b,
            "le": lambda a, b: a <= b,
            "gt": lambda a, b: a > b,
            "ge": lambda a, b: a >= b,
            "ult": z3.ULT,
            "ule": z3.ULE,
            "ugt": z3.UGT,
            "uge": z3.UGE,
        }
        clauses: list[z3.BoolRef] = []
        for k, fn in op_keys.items():
            if k in item:
                rhs = z3.BitVecVal(_parse_int(item[k], name=f"constraint.{k}"), bw)
                clauses.append(fn(lhs, rhs))
        if not clauses:
            raise SymExecInputError("dict constraint must specify an operator such as 'equals'")
        return clauses[0] if len(clauses) == 1 else z3.And(*clauses)

    raise SymExecInputError("each target_constraint must be an expression string or a dict")


def solve_path(payload: dict[str, Any]) -> dict[str, Any]:
    """Symbolically execute bounded machine code and solve target register constraints."""
    code_bytes = _parse_hex_bytes(payload.get("code_hex"), name="code_hex", max_bytes=MAX_CODE_BYTES)
    arch = _normalize_arch(payload.get("arch"))
    base_addr = _parse_int(payload.get("base_addr", 0), name="base_addr")
    symbolic_vars = payload.get("symbolic_vars")
    if symbolic_vars is not None and not isinstance(symbolic_vars, list):
        raise SymExecInputError("symbolic_vars must be a list of register names")
    target_constraints = payload.get("target_constraints")
    if not isinstance(target_constraints, list) or not target_constraints:
        raise SymExecInputError("solve_path requires a non-empty 'target_constraints' list")
    timeout_ms = _clamp_timeout_ms(payload.get("timeout_ms"))

    insns = disassemble_code(code_bytes, arch, base_addr=base_addr, max_insns=MAX_SOLVE_PATH_INSNS)
    if not insns:
        raise SymExecInputError("no instructions decoded from code_hex")

    state = SymbolicState(
        arch=arch,
        concrete_state=_payload_regs(payload),
        memory_writes=_payload_mem(payload),
        symbolic_vars=symbolic_vars,
    )
    lifter = SymbolicLifter(state)

    executed = 0
    for idx, insn in enumerate(insns):
        lifter.step(insn, idx)
        executed += 1
        if insn.mnemonic in ("ret", "b", "jmp"):
            break

    env = state.env_for_constraints()
    solver = _make_solver(timeout_ms)
    for item in target_constraints:
        clause = _compile_constraint_item(item, env, state.ptr_bits)
        solver.add(clause)

    res = solver.check()
    witness: dict[str, str] | None = None
    if res == z3.sat:
        verdict = "SAT"
        witness = _extract_witness(solver.model(), state)
    elif res == z3.unsat:
        verdict = "UNSAT"
    else:
        verdict = "TIMEOUT"

    final_exprs: dict[str, str] = {}
    for rname in sorted(state.regs):
        if rname in ("pc", "rip", "eip", "r15"):
            continue
        final_exprs[rname] = _strip_outer_parens(z3_to_infix(z3.simplify(state.regs[rname])))

    return {
        "ok": True,
        "verdict": verdict,
        "witness": witness,
        "final_exprs": final_exprs,
        "insns_executed": executed,
    }


# ---------------------------------------------------------------------------
# Action 4: slice_trace
# ---------------------------------------------------------------------------


def _payload_regs(payload: dict[str, Any]) -> Any:
    merged: dict[str, Any] = {}
    for key in ("initial_regs", "concrete_state"):
        val = payload.get(key)
        if isinstance(val, dict):
            merged.update(val)
        elif val is not None:
            return val  # let SymbolicState raise a clear validation error
    return merged or None


def _payload_mem(payload: dict[str, Any]) -> Any:
    items: list[Any] = []
    for key in ("initial_memory", "memory_writes"):
        val = payload.get(key)
        if val is None:
            continue
        if isinstance(val, dict):
            items.extend({"address": k, **({"hex": v} if isinstance(v, str) else {"value": v})} for k, v in val.items())
        elif isinstance(val, list):
            items.extend(val)
        else:
            return val
    return items or None


def _parse_trace_input(payload: dict[str, Any]) -> tuple[list[DisasmInsn], str]:
    max_insns = payload.get("max_insns", DEFAULT_TRACE_INSNS)
    try:
        max_insns = max(1, min(MAX_TRACE_INSNS, int(max_insns)))
    except (TypeError, ValueError) as exc:
        raise SymExecInputError("max_insns must be an integer") from exc

    trace = payload.get("trace")
    if trace is not None:
        if not isinstance(trace, list) or not trace:
            raise SymExecInputError("trace must be a non-empty list of instruction dicts")
        arch = _normalize_arch(payload.get("arch", "arm64"))
        insns: list[DisasmInsn] = []
        for idx, entry in enumerate(trace[:max_insns]):
            if not isinstance(entry, dict):
                raise SymExecInputError(f"trace[{idx}] must be a dict")
            raw_addr = entry.get("address", entry.get("pc", entry.get("addr", idx * 4)))
            addr = _parse_int(raw_addr, name=f"trace[{idx}].address")
            mnemonic = str(entry.get("mnemonic", "")).strip().lower()
            op_str = str(entry.get("op_str", "")).strip()
            if not mnemonic:
                # unidbg trace format: {pc, insn: "mov x0, #1"} or "insn"/"disasm"/"text"
                text = entry.get("insn", entry.get("disasm", entry.get("text")))
                if isinstance(text, str) and text.strip():
                    parts = text.strip().split(None, 1)
                    mnemonic = parts[0].lower()
                    op_str = parts[1].strip() if len(parts) > 1 else ""
            if not mnemonic:
                raise SymExecInputError(f"trace[{idx}] missing mnemonic")
            size = 4
            bx = entry.get("bytes_hex", entry.get("bytes"))
            if isinstance(bx, str) and bx.strip():
                nbytes = len(bx.strip().replace(" ", "").removeprefix("0x")) // 2
                if 1 <= nbytes <= 15:
                    size = nbytes
            elif isinstance(entry.get("size"), int) and 1 <= entry["size"] <= 15:
                size = entry["size"]
            insns.append(DisasmInsn(address=addr, mnemonic=mnemonic, op_str=op_str, size=size))
        return insns, arch

    if payload.get("code_hex") is not None:
        code_bytes = _parse_hex_bytes(payload.get("code_hex"), name="code_hex", max_bytes=MAX_CODE_BYTES)
        arch = _normalize_arch(payload.get("arch"))
        base_addr = _parse_int(payload.get("base_addr", 0), name="base_addr")
        insns = disassemble_code(code_bytes, arch, base_addr=base_addr, max_insns=max_insns)
        if not insns:
            raise SymExecInputError("no instructions decoded from code_hex")
        return insns, arch

    raise SymExecInputError("slice_trace requires either 'trace' or 'code_hex' + 'arch'")


def slice_trace(payload: dict[str, Any]) -> dict[str, Any]:
    """Symbolically execute a trace, backward-slice to target_reg, and simplify."""
    target_reg = payload.get("target_reg")
    if not isinstance(target_reg, str) or not target_reg.strip():
        raise SymExecInputError("slice_trace requires a non-empty 'target_reg'")
    timeout_ms = _clamp_timeout_ms(payload.get("timeout_ms"))

    insns, arch = _parse_trace_input(payload)
    state = SymbolicState(
        arch=arch,
        concrete_state=_payload_regs(payload),
        memory_writes=_payload_mem(payload),
    )

    # Validate target_reg up-front against the arch register model BEFORE lifting
    canon_target, _target_w, _target_off = state._reg_info(target_reg)
    if canon_target is None:
        raise SymExecInputError(
            f"unsupported target_reg {target_reg.strip()!r} for arch {arch!r}; "
            f"expected a supported scalar register for {arch}"
        )

    lifter = SymbolicLifter(state)

    for idx, insn in enumerate(insns):
        lifter.step(insn, idx)

    # Backward data-flow slice from target_reg
    live_regs: set[str] = {canon_target}
    need_mem = False
    sliced_indices: list[int] = []

    for step in reversed(lifter.steps):
        hit_reg = bool(step.writes & live_regs)
        hit_mem = need_mem and step.writes_mem
        if hit_reg or hit_mem:
            sliced_indices.append(step.index)
            live_regs = (live_regs - step.writes) | step.reads
            if step.reads_mem:
                need_mem = True

    sliced_indices.reverse()

    target_bv = state.read_reg(target_reg, track=False)
    target_simp = z3.simplify(target_bv)
    raw_expr = _strip_outer_parens(z3_to_infix(target_simp))
    depends_on = _collect_z3_vars(target_simp)

    # Attempt MBA simplification directly on the Z3 BitVec expression
    simplified_expr = raw_expr
    proved_eq = True
    try:
        mba_res = _simplify_mba_bv(
            orig_bv=target_simp,
            orig_str=raw_expr,
            bitwidth=target_bv.size(),
            var_order=depends_on,
            env={v: z3.BitVec(v, target_bv.size()) for v in depends_on},
            timeout_ms=timeout_ms,
        )
        simplified_expr = mba_res["simplified"]
        proved_eq = mba_res["proved_equivalent"]
    except SymExecInputError:
        simplified_expr = raw_expr
        proved_eq = False

    sliced_insns = [
        {
            "index": lifter.steps[i].index,
            "address": hex(lifter.steps[i].address),
            "mnemonic": lifter.steps[i].mnemonic,
            "op_str": lifter.steps[i].op_str,
        }
        for i in sliced_indices
    ]

    skipped_instructions: list[dict[str, Any]] = []
    warnings: list[str] = []
    saw_indirect_branch = False
    for step in lifter.steps:
        if not step.supported:
            skipped_instructions.append(
                {
                    "index": step.index,
                    "address": hex(step.address),
                    "mnemonic": step.mnemonic,
                    "op_str": step.op_str,
                    "reason": step.skip_reason or "unsupported_instruction",
                }
            )
        if arch == "arm64" and step.mnemonic in _ARM64_INDIRECT_BRANCH_MNEMONICS:
            saw_indirect_branch = True
            warnings.append(
                f"Encountered computed indirect branch '{step.mnemonic} {step.op_str}' at {hex(step.address)} "
                f"in linear_window mode; PC advances linearly and window-end PC is NOT the branch target"
            )
        elif arch in ("arm", "thumb") and step.mnemonic in ("bx", "blx") and step.op_str.strip().lower() != "lr":
            saw_indirect_branch = True
            warnings.append(
                f"Encountered computed indirect branch '{step.mnemonic} {step.op_str}' at {hex(step.address)} "
                f"in linear_window mode; PC advances linearly and window-end PC is NOT the branch target"
            )
        elif arch in ("x86", "x86_64") and step.mnemonic in ("jmp", "call") and step.op_str.strip():
            op0 = step.op_str.strip()
            if not re.match(r"^(?:0x[0-9a-fA-F]+|\d+)$", op0):
                saw_indirect_branch = True
                warnings.append(
                    f"Encountered computed indirect branch '{step.mnemonic} {step.op_str}' at {hex(step.address)} "
                    f"in linear_window mode; PC advances linearly and window-end PC is NOT the branch target"
                )

    if state.saw_unknown_call:
        warnings.append(
            f"Encountered {state.unknown_call_count} call instruction(s); caller-saved registers were "
            f"clobbered with fresh symbolic values (memory side effects of callees are not modelled)"
        )
    if skipped_instructions:
        warnings.append(
            f"Skipped {len(skipped_instructions)} unsupported/SIMD/FP instruction(s); "
            f"inspect skipped_instructions for details"
        )
    if saw_indirect_branch and canon_target in ("pc", "rip", "eip", "r15"):
        warnings.append(
            "target_reg is the program counter; in linear_window mode after a computed indirect branch, "
            "window-end PC reflects linear fallthrough rather than the dynamic branch target"
        )

    return {
        "ok": True,
        "mode": "linear_window",
        "length_unit": "bytes",
        "target_reg": target_reg.strip(),
        "expression": raw_expr,
        "simplified": simplified_expr,
        "proved_equivalent": proved_eq,
        "depends_on": depends_on,
        "slice_length": len(sliced_indices),
        "total_insns": len(lifter.steps),
        "sliced_insns": sliced_insns,
        "skipped_instructions": skipped_instructions,
        "saw_unknown_call": state.saw_unknown_call,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Action 5: solve_indirect
# ---------------------------------------------------------------------------


def solve_indirect(payload: dict[str, Any]) -> dict[str, Any]:
    """Resolve arithmetic indirect jump / switch table targets symbolically/concolically."""
    code_bytes = _parse_hex_bytes(payload.get("code_hex"), name="code_hex", max_bytes=MAX_CODE_BYTES)
    arch = _normalize_arch(payload.get("arch"))
    base_addr = _parse_int(payload.get("base_addr", 0), name="base_addr")
    target_reg = payload.get("target_reg")
    if not isinstance(target_reg, str) or not target_reg.strip():
        raise SymExecInputError("solve_indirect requires a non-empty 'target_reg'")
    timeout_ms = _clamp_timeout_ms(payload.get("timeout_ms"))

    insns = disassemble_code(code_bytes, arch, base_addr=base_addr, max_insns=MAX_SOLVE_PATH_INSNS)
    if not insns:
        raise SymExecInputError("no instructions decoded from code_hex")

    table_base = _parse_int(payload["table_base"], name="table_base") if payload.get("table_base") is not None else None
    table_hex = payload.get("table_hex")
    table_bytes: bytes | None = None
    if table_hex is not None:
        table_bytes = _parse_hex_bytes(table_hex, name="table_hex", max_bytes=MAX_TABLE_BYTES)
        if table_base is None:
            raise SymExecInputError("table_base is required when table_hex is provided")

    entry_size = int(payload.get("entry_size", 4))
    if entry_size not in (1, 2, 4, 8):
        raise SymExecInputError("entry_size must be 1, 2, 4, or 8")

    index_reg = payload.get("index_reg")
    index_range = payload.get("index_range")

    # Build symbolic state for expression extraction
    sym_vars = [index_reg] if isinstance(index_reg, str) and index_reg.strip() else None
    state = SymbolicState(
        arch=arch,
        concrete_state=_payload_regs(payload),
        memory_writes=_payload_mem(payload),
        symbolic_vars=sym_vars,
    )
    target_canon, _tw, _toff = state._reg_info(target_reg)
    if target_canon is None:
        raise SymExecInputError(
            f"unsupported target_reg {target_reg.strip()!r} for arch {arch!r}; "
            f"expected a supported scalar register for {arch}"
        )
    if table_bytes is not None and table_base is not None:
        state.load_concrete_bytes(table_base, table_bytes)

    lifter = SymbolicLifter(state)
    for idx, insn in enumerate(insns):
        lifter.step(insn, idx)

    target_bv = z3.simplify(state.read_reg(target_reg, track=False))
    expr_str = _strip_outer_parens(z3_to_infix(target_bv))

    cases: list[dict[str, Any]] = []
    targets_set: list[str] = []
    seen_targets: set[str] = set()
    proved_complete = False
    truncated = False

    # Infer index_range from table_bytes if index_reg is given without explicit range
    if index_reg and index_range is None and table_bytes is not None:
        full_entries = len(table_bytes) // entry_size
        num_entries = min(MAX_INDEX_ENTRIES, full_entries)
        if full_entries > MAX_INDEX_ENTRIES:
            truncated = True
        if num_entries > 0:
            index_range = [0, num_entries - 1]

    if index_reg and index_range is not None:
        if not isinstance(index_range, (list, tuple)) or len(index_range) != 2:
            raise SymExecInputError("index_range must be a [min, max] 2-element list")
        lo = _parse_int(index_range[0], name="index_range[0]")
        hi = _parse_int(index_range[1], name="index_range[1]")
        if hi < lo:
            raise SymExecInputError("index_range max must be >= min")
        if (hi - lo + 1) > MAX_INDEX_ENTRIES:
            raise SymExecInputError(f"index_range exceeds maximum of {MAX_INDEX_ENTRIES} entries")

        idx_canon, idx_w, _ = state._reg_info(index_reg)
        if not idx_canon:
            raise SymExecInputError(f"unknown index_reg {index_reg!r} for arch {arch}")
        idx_var = state.init_vars.get(idx_canon)

        all_resolved = True
        for i in range(lo, hi + 1):
            # Concolic fast-path: re-run with concrete index if memory reads depend on it
            c_state = dict(payload.get("concrete_state") or {})
            c_state[index_reg] = i
            run_st = SymbolicState(
                arch=arch,
                concrete_state=c_state,
                memory_writes=_payload_mem(payload),
            )
            if table_bytes is not None and table_base is not None:
                run_st.load_concrete_bytes(table_base, table_bytes)
            run_lifter = SymbolicLifter(run_st)
            for step_i, insn in enumerate(insns):
                run_lifter.step(insn, step_i)

            val = z3.simplify(run_st.read_reg(target_reg, track=False))
            if z3.is_bv_value(val):
                t_hex = _fmt_hex(val.as_long(), val.size())
                cases.append({"index": i, "target": t_hex})
                if t_hex not in seen_targets:
                    seen_targets.add(t_hex)
                    targets_set.append(t_hex)
            elif idx_var is not None:
                # Fallback to Z3 solver for this concrete index
                s = _make_solver(timeout_ms)
                s.add(idx_var == z3.BitVecVal(i, idx_var.size()))
                if s.check() == z3.sat:
                    ev = s.model().eval(target_bv, model_completion=True)
                    if z3.is_bv_value(ev):
                        # Verify uniqueness
                        s.add(target_bv != ev)
                        unique = s.check() == z3.unsat
                        t_hex = _fmt_hex(ev.as_long(), ev.size())
                        cases.append({"index": i, "target": t_hex})
                        if t_hex not in seen_targets:
                            seen_targets.add(t_hex)
                            targets_set.append(t_hex)
                        if not unique:
                            all_resolved = False
                    else:
                        all_resolved = False
                else:
                    all_resolved = False
            else:
                all_resolved = False

        proved_complete = all_resolved and len(cases) == (hi - lo + 1) and not truncated
    else:
        # No index_reg/range: check if target_bv is concrete or enumerate via Z3 up to 64 targets
        if z3.is_bv_value(target_bv):
            t_hex = _fmt_hex(target_bv.as_long(), target_bv.size())
            targets_set.append(t_hex)
            cases.append({"index": 0, "target": t_hex})
            proved_complete = True
        else:
            s = _make_solver(timeout_ms)
            max_enum = MAX_ENUM_TARGETS
            for i in range(max_enum):
                r = s.check()
                if r == z3.unsat:
                    proved_complete = True
                    break
                if r != z3.sat:
                    break
                ev = s.model().eval(target_bv, model_completion=True)
                if not z3.is_bv_value(ev):
                    break
                t_hex = _fmt_hex(ev.as_long(), ev.size())
                if t_hex not in seen_targets:
                    seen_targets.add(t_hex)
                    targets_set.append(t_hex)
                    cases.append({"index": i, "target": t_hex})
                s.add(target_bv != ev)
            else:
                # Check if there is one more solution beyond max_enum
                proved_complete = s.check() == z3.unsat
                if not proved_complete:
                    truncated = True

    return {
        "ok": True,
        "target_reg": target_reg.strip(),
        "resolved_targets": targets_set,
        "cases": cases,
        "expression": expr_str,
        "proved_complete": proved_complete,
        "complete": proved_complete,
        "exhaustive": proved_complete,
        "truncated": truncated,
        "max_index_entries": MAX_INDEX_ENTRIES,
    }


# ---------------------------------------------------------------------------
# Action 6: solve_constraints
# ---------------------------------------------------------------------------


def solve_constraints(payload: dict[str, Any]) -> dict[str, Any]:
    """General bounded Z3 BitVec constraint solver."""
    default_bw = _validate_bitwidth(payload.get("bitwidth"), default=64)
    timeout_ms = _clamp_timeout_ms(payload.get("timeout_ms"))

    max_solutions = payload.get("max_solutions", 1)
    try:
        max_solutions = max(1, min(MAX_SOLUTIONS, int(max_solutions)))
    except (TypeError, ValueError) as exc:
        raise SymExecInputError("max_solutions must be an integer") from exc

    raw_vars = payload.get("vars")
    env: dict[str, z3.BitVecRef] = {}
    var_order: list[str] = []

    if isinstance(raw_vars, dict):
        for vname, vbw in raw_vars.items():
            if not isinstance(vname, str) or not _IDENT_RE.match(vname):
                raise SymExecInputError(f"invalid variable name: {vname!r}")
            bw = _validate_bitwidth(vbw, default=default_bw)
            env[vname] = z3.BitVec(vname, bw)
            var_order.append(vname)
    elif isinstance(raw_vars, list):
        for vname in raw_vars:
            if not isinstance(vname, str) or not _IDENT_RE.match(vname):
                raise SymExecInputError(f"invalid variable name: {vname!r}")
            env[vname] = z3.BitVec(vname, default_bw)
            if vname not in var_order:
                var_order.append(vname)
    elif raw_vars is not None:
        raise SymExecInputError("vars must be a dict {name: bitwidth} or a list of names")

    constraints = payload.get("constraints")
    if not isinstance(constraints, list) or not constraints:
        raise SymExecInputError("solve_constraints requires a non-empty 'constraints' list")

    parser = SafeASTZ3Parser(env, default_bitwidth=default_bw, auto_create=True, var_order=var_order)
    solver = _make_solver(timeout_ms)
    for c in constraints:
        if not isinstance(c, str) or not c.strip():
            raise SymExecInputError("each constraint must be a non-empty string")
        solver.add(_to_bool(parser.parse(c)))

    solutions: list[dict[str, str]] = []
    verdict = "UNSAT"

    for _ in range(max_solutions):
        res = solver.check()
        if res == z3.sat:
            verdict = "SAT"
            model = solver.model()
            sol = {name: _fmt_hex(_model_bv_int(model, env[name]), env[name].size()) for name in var_order}
            solutions.append(sol)
            if len(solutions) >= max_solutions or not var_order:
                break
            block = z3.Or(*[env[name] != z3.BitVecVal(_model_bv_int(model, env[name]), env[name].size()) for name in var_order])
            solver.add(block)
        elif res == z3.unsat:
            if not solutions:
                verdict = "UNSAT"
            break
        else:
            if not solutions:
                verdict = "TIMEOUT"
            break

    return {
        "ok": True,
        "verdict": verdict,
        "solutions": solutions,
        "count": len(solutions),
    }


# ---------------------------------------------------------------------------
# Dispatcher & Health Info
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Action 7: flip_branch (single-path concolic branch flipping)
# ---------------------------------------------------------------------------

_FLIP_NON_COND_MNEMONICS = frozenset({"b", "jmp", "bl", "blx", "bx", "br", "blr", "call", "ret", "svc"})


def _hex_bytes_le(val: int, nbytes: int) -> str:
    return (val & _mask(nbytes * 8)).to_bytes(nbytes, "little").hex()


def flip_branch(payload: dict[str, Any]) -> dict[str, Any]:
    """Symbolically replay a concrete trace and solve for inputs flipping one branch."""
    if payload.get("trace") is None:
        raise SymExecInputError("flip_branch requires a 'trace' list")
    timeout_ms = _clamp_timeout_ms(payload.get("timeout_ms"))
    insns, arch = _parse_trace_input(payload)

    sym_regs_raw = payload.get("symbolic_regs") or []
    if not isinstance(sym_regs_raw, list) or any(not isinstance(r, str) or not r.strip() for r in sym_regs_raw):
        raise SymExecInputError("symbolic_regs must be a list of register names")
    sym_mem_raw = payload.get("symbolic_memory") or []
    if not isinstance(sym_mem_raw, list):
        raise SymExecInputError("symbolic_memory must be a list of {address, size} objects")
    sym_ranges: list[tuple[int, int]] = []
    total = 0
    for i, item in enumerate(sym_mem_raw):
        if not isinstance(item, dict):
            raise SymExecInputError(f"symbolic_memory[{i}] must be an object")
        a = _parse_int(item.get("address"), name=f"symbolic_memory[{i}].address")
        n = _parse_int(item.get("size", 1), name=f"symbolic_memory[{i}].size")
        if n < 1:
            raise SymExecInputError("symbolic_memory size must be >= 1")
        total += n
        if total > MAX_FLIP_SYMBOLIC_MEM_BYTES:
            raise SymExecInputError(f"symbolic_memory exceeds maximum of {MAX_FLIP_SYMBOLIC_MEM_BYTES} bytes")
        sym_ranges.append((a, n))
    branch_addr: int | None = None
    if payload.get("branch_address") is not None:
        branch_addr = _parse_int(payload["branch_address"], name="branch_address")

    state = SymbolicState(
        arch=arch,
        concrete_state=_payload_regs(payload),
        memory_writes=_payload_mem(payload),
        symbolic_vars=[r.strip() for r in sym_regs_raw],
    )
    mem0 = z3.Array("mem", z3.BitVecSort(state.ptr_bits), z3.BitVecSort(8))
    pm = _mask(state.ptr_bits)
    for a, n in sym_ranges:
        for k in range(n):
            ba = (a + k) & pm
            state.concrete_mem.pop(ba, None)
            av = z3.BitVecVal(ba, state.ptr_bits)
            state.mem = z3.Store(state.mem, av, z3.Select(mem0, av))
    sym_canon = []
    for r in sym_regs_raw:
        canon, _w, _o = state._reg_info(r.strip())
        if canon is None:
            raise SymExecInputError(f"unknown symbolic register for arch {arch}")
        if canon not in sym_canon:
            sym_canon.append(canon)

    lifter = SymbolicLifter(state)
    # (insn_index, address, taken, constraint_when_taken_as_executed)
    branches: list[tuple[int, int, bool, z3.BoolRef]] = []
    for idx, insn in enumerate(insns):
        is_branch, pred = lifter.step(insn, idx)
        if not is_branch or pred is None or insn.mnemonic in _FLIP_NON_COND_MNEMONICS:
            continue
        if z3.is_true(pred) or idx + 1 >= len(insns):
            continue
        taken = insns[idx + 1].address != insn.address + insn.size
        branches.append((idx, insn.address, taken, pred if taken else z3.Not(pred)))

    def _result(status: str, **extra: Any) -> dict[str, Any]:
        base: dict[str, Any] = {
            "ok": True,
            "status": status,
            "branch_address": None,
            "original_taken": None,
            "flipped_taken": None,
            "model_regs": {},
            "model_memory": [],
            "suggested_pre_state": {"registers": {}, "memory_writes": []},
            "path_constraints_count": 0,
            "saw_unknown_call": bool(state.saw_unknown_call),
        }
        base.update(extra)
        return base

    if branch_addr is None:
        target = branches[-1] if branches else None
    else:
        matches = [b for b in branches if b[1] == branch_addr]
        target = matches[-1] if matches else None
    if target is None:
        return _result("no_branch", branch_address=_fmt_hex(branch_addr, 64) if branch_addr is not None else None)

    t_pos = branches.index(target)
    prior = [b[3] for b in branches[:t_pos]]
    solver = _make_solver(timeout_ms)
    for c in prior:
        solver.add(c)
    solver.add(z3.Not(target[3]))
    res = solver.check()
    info = {
        "branch_address": _fmt_hex(target[1], 64),
        "original_taken": target[2],
        "path_constraints_count": len(prior),
    }
    if res == z3.unsat:
        return _result("unsat", **info)
    if res != z3.sat:
        return _result("timeout", **info)

    model = solver.model()
    regs_out: dict[str, str] = {}
    for canon in sym_canon:
        var = state.init_vars.get(canon)
        if var is None:
            continue
        regs_out[canon] = _fmt_hex(_model_bv_int(model, var), state.ptr_bits)
    mem_out: list[dict[str, str]] = []
    for a, n in sym_ranges:
        bs = bytearray()
        for k in range(n):
            ev = model.eval(z3.Select(mem0, z3.BitVecVal((a + k) & pm, state.ptr_bits)), model_completion=True)
            bs.append(ev.as_long() & 0xFF)
        mem_out.append({"address": _fmt_hex(a, state.ptr_bits), "value_hex": bytes(bs).hex()})
    return _result(
        "sat",
        flipped_taken=not target[2],
        model_regs=regs_out,
        model_memory=mem_out,
        suggested_pre_state={
            "registers": dict(regs_out),
            "memory_writes": [{"address": m["address"], "hex": m["value_hex"]} for m in mem_out],
        },
        **info,
    )


_ACTION_DISPATCH = {
    "simplify_mba": simplify_mba,
    "prove_opaque": prove_opaque,
    "solve_path": solve_path,
    "slice_trace": slice_trace,
    "solve_indirect": solve_indirect,
    "solve_constraints": solve_constraints,
    "flip_branch": flip_branch,
}


def dispatch_action(action: str, payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(action, str) or action not in _ACTION_DISPATCH:
        raise SymExecInputError(f"unsupported action {action!r}; expected one of {SUPPORTED_ACTIONS}")
    if not isinstance(payload, dict):
        raise SymExecInputError("payload must be a JSON object")
    return _ACTION_DISPATCH[action](payload)


def engine_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "engine": "z3+capstone+sympy",
        "z3_version": z3.get_version_string(),
        "capstone_version": getattr(cs, "__version__", ".".join(str(x) for x in cs.cs_version())),
        "sympy_version": getattr(sp, "__version__", "unknown"),
        "actions": list(SUPPORTED_ACTIONS),
    }
