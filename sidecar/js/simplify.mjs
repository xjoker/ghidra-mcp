/** Conservative Babel AST static simplifier with UTF-16 coordinate tracking. */

import { createHash } from "node:crypto";

const unwrapDefault = (v) => { let c = v; while (c?.default && c.default !== c) c = c.default; return c; };

let parser = null, generate = null, traverse = null, t = null, babelLoadError = null;
try {
  [parser, generate, traverse, t] = (await Promise.all([
    import("@babel/parser"), import("@babel/generator"), import("@babel/traverse"), import("@babel/types"),
  ])).map(unwrapDefault);
} catch (err) {
  babelLoadError = err instanceof Error ? err.message : String(err);
}

export const isBabelAvailable = () => Boolean(parser && generate && traverse && t);
export const getBabelLoadError = () => babelLoadError;
export function getBabelToolchain() {
  if (!isBabelAvailable()) throw new Error(`Babel toolchain unavailable${babelLoadError ? `: ${babelLoadError}` : ""}`);
  return { parser, generate, traverse, t };
}

const PARSER_OPTIONS = {
  allowAwaitOutsideFunction: true, allowImportExportEverywhere: true, allowReturnOutsideFunction: true,
  allowSuperOutsideMethod: true, createParenthesizedExpressions: true, sourceType: "unambiguous", errorRecovery: false,
};
const BIN_OPS = {
  "+": (a, b) => a + b, "-": (a, b) => a - b, "*": (a, b) => a * b, "/": (a, b) => a / b,
  "%": (a, b) => a % b, "**": (a, b) => a ** b, "<<": (a, b) => a << b, ">>": (a, b) => a >> b,
  ">>>": (a, b) => a >>> b, "&": (a, b) => a & b, "|": (a, b) => a | b, "^": (a, b) => a ^ b,
  "<": (a, b) => a < b, "<=": (a, b) => a <= b, ">": (a, b) => a > b, ">=": (a, b) => a >= b,
  "==": (a, b) => a == b, "!=": (a, b) => a != b, "===": (a, b) => a === b, "!==": (a, b) => a !== b,
};
const UNARY_OPS = { "!": (a) => !a, "~": (a) => ~a, "+": (a) => +a, "-": (a) => -a };
const BOOL_BIN_OPS = new Set(["<", "<=", ">", ">=", "==", "!=", "===", "!=="]);
const BIT_BIN_OPS = new Set(["<<", ">>", ">>>", "&", "|", "^"]);
const FUNC_BODY_PARENTS = new Set(["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression", "ObjectMethod", "ClassMethod", "ClassPrivateMethod"]);
const TO_STRING_OBJECTS = new Set(["Identifier", "FunctionExpression", "ArrowFunctionExpression", "ClassExpression"]);

export const parseJavaScript = (source) => getBabelToolchain().parser.parse(source, PARSER_OPTIONS);

const partialResult = (source, sha, reason) => ({
  code: source, sha256: sha, source_sha256: sha, transformations: [], transforms_count: 0,
  status: "partial", partial_reason: reason, limitations: [reason], algorithm_certified: false,
});

export function simplifyJavaScript(source) {
  if (typeof source !== "string") throw new TypeError("source must be a string");
  const sha = createHash("sha256").update(source, "utf8").digest("hex");
  if (!isBabelAvailable()) return partialResult(source, sha, `Babel AST toolchain unavailable${babelLoadError ? `: ${babelLoadError}` : ""}`);

  let ast;
  try { ast = parser.parse(source, PARSER_OPTIONS); }
  catch (err) { return partialResult(source, sha, `source could not be parsed safely: ${err instanceof Error ? err.message : "parse error"}`); }

  const hazard = findDynamicScopeHazard(ast);
  if (hazard) return partialResult(source, sha, hazard);

  const transformations = [];
  const limitations = [];
  const poolTransformations = propagateStringPools(ast, source, limitations);

  const fold = (p) => {
    const ev = evaluateLiteral(p.node);
    if (ev.ok) replacePathWithLiteral(p, source, transformations, ev.value, transformationKind(p.node, ev.value));
  };
  traverse(ast, {
    "BinaryExpression|LogicalExpression|ParenthesizedExpression|UnaryExpression": fold,
    StringLiteral(p) { unescapePrintableStringLiteral(p, source, transformations); },
  });
  propagateConstants(ast, source, transformations);

  for (const ch of poolTransformations) {
    if (!transformations.some((o) => o.start <= ch.start && o.end >= ch.end)) transformations.push(ch);
  }
  transformations.sort((a, b) => a.start - b.start || a.end - b.end);

  const kept = [];
  let lastEnd = -1;
  for (const ch of transformations) {
    if (ch.start >= lastEnd) { kept.push(ch); lastEnd = ch.end; }
  }
  let code = source;
  for (let i = kept.length - 1; i >= 0; i -= 1) {
    code = code.slice(0, kept[i].start) + kept[i].replacement + code.slice(kept[i].end);
  }
  return {
    code, sha256: sha, source_sha256: sha, transformations: kept, transforms_count: kept.length,
    status: limitations.length > 0 ? "partial" : "complete",
    partial_reason: limitations.length > 0 ? limitations.join("; ") : null,
    limitations, algorithm_certified: false,
  };
}

const staticMemberName = (n) =>
  n?.type !== "MemberExpression" ? null
    : !n.computed && n.property?.type === "Identifier" ? n.property.name
      : n.computed && n.property?.type === "StringLiteral" ? n.property.value : null;

const isFnProto = (n) =>
  n?.type === "MemberExpression" && staticMemberName(n) === "prototype" && n.object?.type === "Identifier" && n.object.name === "Function";

const isFnReflection = (n) => {
  if (n?.type !== "MemberExpression") return false;
  const p = staticMemberName(n);
  return (p === "toString" && isFnProto(n.object)) ||
    (p === "call" && n.object?.type === "MemberExpression" && staticMemberName(n.object) === "toString" && isFnProto(n.object.object));
};

function findDynamicScopeHazard(ast) {
  let hazard = "";
  const hit = (p, msg) => { hazard = msg; p.stop(); };
  traverse(ast, {
    CallExpression(p) {
      const c = p.node.callee;
      if (c?.type === "Identifier" && c.name === "eval") return hit(p, "direct eval requires preserving the original source");
      if (isFnReflection(c) || (c?.type === "MemberExpression" && staticMemberName(c) === "toString" && TO_STRING_OBJECTS.has(c.object?.type))) {
        hit(p, "source reflection requires preserving the original source");
      }
    },
    MemberExpression(p) { if (isFnReflection(p.node)) hit(p, "source reflection requires preserving the original source"); },
    WithStatement(p) { hit(p, "with requires preserving the original source"); },
  });
  return hazard;
}

const validRange = (n, src, nonEmpty = false) =>
  Number.isInteger(n?.start) && Number.isInteger(n?.end) && n.start >= 0 && (nonEmpty ? n.end > n.start : n.end >= n.start) && n.end <= src.length;

const hasOverlap = (n, list) =>
  !Number.isInteger(n?.start) || !Number.isInteger(n?.end) || list.some((c) => n.start < c.end && c.start < n.end);

function unescapePrintableStringLiteral(p, source, transformations) {
  const n = p.node;
  if (!validRange(n, source, true) || hasOverlap(n, transformations) || p.parentPath?.isJSXAttribute?.() || createsDirective(p, n.value)) return;
  const original = source.slice(n.start, n.end);
  if (!/\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\})/.test(original)) return;
  if (typeof n.value !== "string" || !/^[\x20-\x7e]+$/.test(n.value)) return;
  const replacement = JSON.stringify(n.value);
  if (replacement !== original) {
    transformations.push({ start: n.start, end: n.end, original, replacement, kind: "literal-string-unescape", coord_unit: "utf16" });
  }
}

function replacePathWithLiteral(p, source, transformations, value, kind) {
  const repNode = literalNode(value);
  if (!repNode || createsDirective(p, value) || !validRange(p.node, source)) return;
  const { start, end } = p.node;
  const original = source.slice(start, end);
  const replacement = `(${generate(repNode, {}, source).code})`;
  if (replacement === original) return;
  p.replaceWith(repNode);
  p.skip();
  transformations.push({ start, end, original, replacement, kind, coord_unit: "utf16" });
}

function collectConstBindings(ast) {
  const out = [];
  const seen = new Set();
  traverse(ast, {
    ReferencedIdentifier(p) {
      const b = p.scope.getBinding(p.node.name);
      if (!b || seen.has(b) || b.kind !== "const") return;
      seen.add(b);
      const decl = b.path?.isVariableDeclarator()
        ? b.path
        : b.path?.parentPath?.isVariableDeclarator() && b.path.parentPath.node.id === b.path.node
          ? b.path.parentPath
          : null;
      if (decl?.node.init && decl.node.id.type === "Identifier") {
        let init = decl.node.init;
        while (init?.type === "ParenthesizedExpression") init = init.expression;
        out.push({ binding: b, decl, init });
      }
    },
  });
  return out;
}

const isStringPoolInit = (n) =>
  n?.type === "ArrayExpression" && n.elements.length > 0 && n.elements.every((e) => e?.type === "StringLiteral");

function propagateConstants(ast, source, transformations) {
  for (const { binding, decl, init } of collectConstBindings(ast)) {
    if (binding.constantViolations?.length || isStringPoolInit(init)) continue;
    const lit = evaluateLiteral(init);
    if (!lit.ok || !literalNode(lit.value)) continue;
    const refs = binding.referencePaths ?? [];
    if (refs.some((r) => !isSafeStraightLine(decl, r) || isShorthandRef(r) || isWriteSite(r) || isNonExprRef(r))) continue;
    for (const r of refs) {
      if (!hasOverlap(r.node, transformations)) replacePathWithLiteral(r, source, transformations, lit.value, "constant-propagation");
    }
  }
}

function propagateStringPools(ast, source, limitations) {
  const addLim = (msg) => { if (!limitations.includes(msg)) limitations.push(msg); };
  const transforms = [];
  for (const { binding, decl, init } of collectConstBindings(ast)) {
    if (!isStringPoolInit(init)) continue;
    if (binding.constantViolations?.length) { addLim("string pool binding is mutable; pool reads were not folded"); continue; }
    const candidates = [];
    let lim = null;
    for (const ref of binding.referencePaths ?? []) {
      const par = ref.parentPath;
      const member = par?.isMemberExpression() && par.node.object === ref.node && par.node.computed ? par : null;
      if (!isSafeStraightLine(decl, ref)) { lim = "string pool reference is outside a proven straight-line scope"; break; }
      if (!member) { lim = "string pool is used outside a statically indexed read"; break; }
      if (isUnsafeArrayMemberUse(member)) { lim = "string pool is mutable or escapes; pool reads were not folded"; break; }
      const idx = evaluateLiteral(member.node.property);
      if (!idx.ok || typeof idx.value !== "number" || !Number.isSafeInteger(idx.value) || idx.value < 0) {
        lim = "string pool index is not statically provable"; break;
      }
      if (idx.value >= init.elements.length) { lim = "string pool index is outside the literal pool"; break; }
      candidates.push({ path: member, value: init.elements[idx.value].value });
    }
    if (lim) { addLim(lim); continue; }
    for (const { path: mp, value } of candidates) {
      const repNode = literalNode(value);
      if (!repNode || !validRange(mp.node, source) || createsDirective(mp, value)) continue;
      transforms.push({
        start: mp.node.start, end: mp.node.end, original: source.slice(mp.node.start, mp.node.end),
        replacement: `(${generate(repNode, {}, source).code})`, kind: "constant-string-pool", coord_unit: "utf16",
      });
      mp.replaceWith(repNode);
      mp.skip();
    }
  }
  return transforms;
}

function isSafeStraightLine(declPath, refPath) {
  if (!Number.isInteger(declPath.node.end) || !Number.isInteger(refPath.node.start)) return false;
  if (refPath.node.start <= declPath.node.end) return false;
  if (declPath.getFunctionParent()?.node !== refPath.getFunctionParent()?.node) return false;
  const ds = declPath.getStatementParent(), rs = refPath.getStatementParent();
  return Boolean(ds && rs && ds.parentPath?.node === rs.parentPath?.node);
}

const isShorthandRef = (r) =>
  Boolean(r.parentPath?.isObjectProperty() && r.parentPath.node.shorthand && r.parentPath.node.value === r.node);

function isPatternTargetPath(path) {
  let child = path;
  for (let p = path.parentPath; p; child = p, p = p.parentPath) {
    const n = p.node, cn = child.node;
    if (p.isParenthesizedExpression() && n.expression === cn) continue;
    if (p.isAssignmentPattern()) { if (n.left === cn) continue; return false; }
    if (p.isRestElement()) { if (n.argument === cn) continue; return false; }
    if (p.isArrayPattern()) { if (n.elements.includes(cn)) continue; return false; }
    if (p.isObjectPattern()) { if (n.properties.includes(cn)) continue; return false; }
    if (p.isObjectProperty()) { if (!(n.key === cn && n.computed) && n.value === cn) continue; return false; }
    return Boolean((p.isAssignmentExpression() || p.isForInStatement() || p.isForOfStatement()) && n.left === cn);
  }
  return false;
}

function isWriteSite(path) {
  const p = path.parentPath;
  if (!p) return false;
  return Boolean(
    ((p.isAssignmentExpression() || p.isAssignmentPattern()) && p.node.left === path.node) ||
      p.isUpdateExpression() ||
      (p.isUnaryExpression() && p.node.operator === "delete") ||
      isPatternTargetPath(path),
  );
}

function isUnsafeArrayMemberUse(mp) {
  if (isWriteSite(mp)) return true;
  const p = mp.parentPath;
  if (!p) return false;
  const n = p.node, mn = mp.node;
  return Boolean(
    ((p.isForInStatement() || p.isForOfStatement()) && n.left === mn) ||
      ((p.isCallExpression() || p.isNewExpression()) && n.callee === mn) ||
      (p.isTaggedTemplateExpression() && n.tag === mn),
  );
}

function isNonExprRef(r) {
  const p = r.parentPath;
  if (!p) return true;
  const n = p.node, rn = r.node;
  return Boolean(
    (p.isExportSpecifier() && (n.local === rn || n.exported === rn)) ||
      ((p.isExportDefaultSpecifier() || p.isExportNamespaceSpecifier()) && n.exported === rn) ||
      ((p.isLabeledStatement() || p.isBreakStatement() || p.isContinueStatement()) && n.label === rn) ||
      (p.isMetaProperty() && (n.meta === rn || n.property === rn)) ||
      (p.isPrivateName() && n.id === rn) ||
      (p.isObjectProperty() && n.key === rn && !n.computed),
  );
}

function createsDirective(path, value) {
  if (typeof value !== "string") return false;
  let stmt = path.parentPath;
  while (stmt?.isParenthesizedExpression()) stmt = stmt.parentPath;
  if (!stmt?.isExpressionStatement()) return false;
  const cp = stmt.parentPath, c = cp?.node;
  const isFnBody = cp?.isBlockStatement() && FUNC_BODY_PARENTS.has(cp.parentPath?.node?.type) && cp.parentPath.node.body === c;
  if (!c || (c.type !== "Program" && !isFnBody)) return false;
  const idx = c.body.indexOf(stmt.node);
  if (idx < 0) return false;
  for (let i = 0; i < idx; i += 1) {
    if (c.body[i].type !== "ExpressionStatement" || c.body[i].expression.type !== "StringLiteral") return false;
  }
  return true;
}

function transformationKind(node, value) {
  if (typeof value === "string") return "literal-string";
  if (node.type === "ParenthesizedExpression") return transformationKind(node.expression, value);
  if (node.type === "UnaryExpression" && node.operator === "!") return "literal-boolean";
  if (node.type === "UnaryExpression" && node.operator === "~") return "literal-bitwise";
  if (node.type === "LogicalExpression" || BOOL_BIN_OPS.has(node.operator)) return "literal-boolean";
  return node.type === "BinaryExpression" && BIT_BIN_OPS.has(node.operator) ? "literal-bitwise" : "literal-arithmetic";
}

function evaluateLiteral(node) {
  switch (node?.type) {
    case "NumericLiteral": case "StringLiteral": case "BooleanLiteral": return { ok: true, value: node.value };
    case "NullLiteral": return { ok: true, value: null };
    case "ParenthesizedExpression": return evaluateLiteral(node.expression);
    case "UnaryExpression": {
      const fn = UNARY_OPS[node.operator], arg = fn ? evaluateLiteral(node.argument) : null;
      return arg?.ok ? { ok: true, value: fn(arg.value) } : { ok: false };
    }
    case "BinaryExpression": {
      const fn = BIN_OPS[node.operator];
      if (!fn) return { ok: false };
      const l = evaluateLiteral(node.left), r = l.ok ? evaluateLiteral(node.right) : l;
      if (!l.ok || !r.ok) return { ok: false };
      try { return { ok: true, value: fn(l.value, r.value) }; } catch { return { ok: false }; }
    }
    case "LogicalExpression": {
      const l = evaluateLiteral(node.left);
      if (!l.ok) return { ok: false };
      if ((node.operator === "&&" && !l.value) || (node.operator === "||" && l.value) || (node.operator === "??" && l.value != null)) return l;
      const r = evaluateLiteral(node.right);
      return r.ok ? r : { ok: false };
    }
    default: return { ok: false };
  }
}

function literalNode(v) {
  if (v === null) return t.nullLiteral();
  if (typeof v === "boolean") return t.booleanLiteral(v);
  if (typeof v === "string") return t.stringLiteral(v);
  return typeof v === "number" && Number.isFinite(v) && !Object.is(v, -0) ? t.numericLiteral(v) : null;
}
