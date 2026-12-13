/**
 * Conservative, high-fidelity Babel AST static simplifier for JavaScript.
 *
 * Performs semantics-preserving static simplifications with UTF-16 source
 * coordinate tracking:
 * - Literal arithmetic, bitwise, logical, comparison, unary, and string folding
 * - Printable-ASCII hex/unicode string literal unescaping (outside directives)
 * - Straight-line `const` literal propagation within the same statement list
 * - Non-escaping, read-only `const` string array pool indexing
 * - Dynamic-scope hazard detection (`eval`, `with`, `Function.prototype.toString`
 *   / source reflection) returning `status: "partial"` without mutating original
 *   evidence.
 *
 * Always marks results `algorithm_certified: false`.
 */

import { createHash } from "node:crypto";

function unwrapDefault(value) {
  let cur = value;
  while (cur && cur.default && cur.default !== cur) {
    cur = cur.default;
  }
  return cur;
}

let parser = null;
let generate = null;
let traverse = null;
let t = null;
let babelLoadError = null;

try {
  const [parserMod, generatorMod, traverseMod, typesMod] = await Promise.all([
    import("@babel/parser"),
    import("@babel/generator"),
    import("@babel/traverse"),
    import("@babel/types"),
  ]);
  parser = unwrapDefault(parserMod);
  generate = unwrapDefault(generatorMod);
  traverse = unwrapDefault(traverseMod);
  t = unwrapDefault(typesMod);
} catch (err) {
  babelLoadError = err instanceof Error ? err.message : String(err);
}

export function isBabelAvailable() {
  return Boolean(parser && generate && traverse && t);
}

export function getBabelLoadError() {
  return babelLoadError;
}

export function getBabelToolchain() {
  if (!isBabelAvailable()) {
    throw new Error(
      `Babel toolchain unavailable${babelLoadError ? `: ${babelLoadError}` : ""}`,
    );
  }
  return { parser, generate, traverse, t };
}

const FOLDABLE_BINARY_OPERATORS = new Set([
  "+",
  "-",
  "*",
  "/",
  "%",
  "**",
  "<<",
  ">>",
  ">>>",
  "&",
  "|",
  "^",
  "<",
  "<=",
  ">",
  ">=",
  "==",
  "!=",
  "===",
  "!==",
]);

const PARSER_OPTIONS = {
  allowAwaitOutsideFunction: true,
  allowImportExportEverywhere: true,
  allowReturnOutsideFunction: true,
  allowSuperOutsideMethod: true,
  createParenthesizedExpressions: true,
  sourceType: "unambiguous",
  errorRecovery: false,
};

/**
 * Parse JS source with permissive unambiguous Babel parser options.
 */
export function parseJavaScript(source) {
  const { parser: babelParser } = getBabelToolchain();
  return babelParser.parse(source, PARSER_OPTIONS);
}

/**
 * Run conservative static simplification on a JavaScript source string.
 *
 * @param {string} source - UTF-8/UTF-16 JavaScript source text.
 * @returns {{
 *   code: string,
 *   sha256: string,
 *   source_sha256: string,
 *   transformations: Array<{start: number, end: number, original: string, replacement: string, kind: string, coord_unit: "utf16"}>,
 *   transforms_count: number,
 *   status: "complete" | "partial",
 *   partial_reason: string | null,
 *   limitations: string[],
 *   algorithm_certified: false
 * }}
 */
export function simplifyJavaScript(source) {
  if (typeof source !== "string") {
    throw new TypeError("source must be a string");
  }

  const source_sha256 = createHash("sha256").update(source, "utf8").digest("hex");

  if (!isBabelAvailable()) {
    const reason = `Babel AST toolchain unavailable${babelLoadError ? `: ${babelLoadError}` : ""}`;
    return {
      code: source,
      sha256: source_sha256,
      source_sha256,
      transformations: [],
      transforms_count: 0,
      status: "partial",
      partial_reason: reason,
      limitations: [reason],
      algorithm_certified: false,
    };
  }

  let ast;
  try {
    ast = parser.parse(source, PARSER_OPTIONS);
  } catch (err) {
    const detail = err instanceof Error ? err.message : "parse error";
    const reason = `source could not be parsed safely: ${detail}`;
    return {
      code: source,
      sha256: source_sha256,
      source_sha256,
      transformations: [],
      transforms_count: 0,
      status: "partial",
      partial_reason: reason,
      limitations: [reason],
      algorithm_certified: false,
    };
  }

  const hazard = findDynamicScopeHazard(ast);
  if (hazard) {
    return {
      code: source,
      sha256: source_sha256,
      source_sha256,
      transformations: [],
      transforms_count: 0,
      status: "partial",
      partial_reason: hazard,
      limitations: [hazard],
      algorithm_certified: false,
    };
  }

  const transformations = [];
  const limitations = [];

  // Phase 1: Fold non-escaping, read-only `const` string array pools first so
  // concatenated pool lookups (e.g., _s[0] + _s[1]) fold cleanly in Phase 2.
  const poolTransformations = propagateStringPools(ast, source, limitations);

  // Phase 2: Fold literal arithmetic / bitwise / logical / unary / string expressions
  // and clean up printable-ASCII hex/unicode escaped string literals.
  traverse(ast, {
    BinaryExpression(path) {
      foldPath(path, source, transformations);
    },
    LogicalExpression(path) {
      foldPath(path, source, transformations);
    },
    ParenthesizedExpression(path) {
      foldPath(path, source, transformations);
    },
    UnaryExpression(path) {
      foldPath(path, source, transformations);
    },
    StringLiteral(path) {
      unescapePrintableStringLiteral(path, source, transformations);
    },
  });

  // Phase 3: Straight-line `const` literal propagation.
  propagateConstants(ast, source, transformations);

  // Merge non-covered pool transformations.
  for (const change of poolTransformations) {
    const covered = transformations.some(
      (other) => other.start <= change.start && other.end >= change.end,
    );
    if (!covered) {
      transformations.push(change);
    }
  }

  transformations.sort((a, b) => a.start - b.start || a.end - b.end);

  // Guard against any accidental overlapping edits before slicing UTF-16 source.
  const nonOverlapping = filterNonOverlapping(transformations);
  const code = applyTransformations(source, nonOverlapping);

  const status = limitations.length > 0 ? "partial" : "complete";
  return {
    code,
    sha256: source_sha256,
    source_sha256,
    transformations: nonOverlapping,
    transforms_count: nonOverlapping.length,
    status,
    partial_reason: limitations.length > 0 ? limitations.join("; ") : null,
    limitations,
    algorithm_certified: false,
  };
}

function findDynamicScopeHazard(ast) {
  let hazard = "";
  traverse(ast, {
    CallExpression(path) {
      if (isDirectEval(path.node)) {
        hazard = "direct eval requires preserving the original source";
        path.stop();
        return;
      }
      if (isFunctionSourceReflection(path.node.callee)) {
        hazard = "source reflection requires preserving the original source";
        path.stop();
        return;
      }
      if (isPotentialFunctionToStringCall(path.node)) {
        hazard = "source reflection requires preserving the original source";
        path.stop();
      }
    },
    MemberExpression(path) {
      if (isFunctionSourceReflection(path.node)) {
        hazard = "source reflection requires preserving the original source";
        path.stop();
      }
    },
    WithStatement(path) {
      hazard = "with requires preserving the original source";
      path.stop();
    },
  });
  return hazard;
}

function isDirectEval(node) {
  return (
    node?.type === "CallExpression" &&
    node.callee?.type === "Identifier" &&
    node.callee.name === "eval"
  );
}

function isFunctionSourceReflection(node) {
  if (!node || node.type !== "MemberExpression") return false;
  const property = staticMemberName(node);
  if (property === "toString" && isFunctionPrototype(node.object)) return true;
  return property === "call" && isFunctionToStringMember(node.object);
}

function isPotentialFunctionToStringCall(node) {
  const callee = node?.callee;
  return (
    callee?.type === "MemberExpression" &&
    staticMemberName(callee) === "toString" &&
    [
      "Identifier",
      "FunctionExpression",
      "ArrowFunctionExpression",
      "ClassExpression",
    ].includes(callee.object?.type)
  );
}

function isFunctionToStringMember(node) {
  return (
    node?.type === "MemberExpression" &&
    staticMemberName(node) === "toString" &&
    isFunctionPrototype(node.object)
  );
}

function isFunctionPrototype(node) {
  return (
    node?.type === "MemberExpression" &&
    staticMemberName(node) === "prototype" &&
    node.object?.type === "Identifier" &&
    node.object.name === "Function"
  );
}

function staticMemberName(node) {
  if (!node || node.type !== "MemberExpression") return null;
  if (!node.computed && node.property?.type === "Identifier") {
    return node.property.name;
  }
  if (node.computed && node.property?.type === "StringLiteral") {
    return node.property.value;
  }
  return null;
}

function foldPath(path, source, transformations) {
  const originalNode = path.node;
  const evaluated = evaluateLiteral(originalNode);
  if (!evaluated.ok) return;

  replacePathWithLiteral(
    path,
    source,
    transformations,
    evaluated.value,
    transformationKind(originalNode, evaluated.value),
  );
}

function unescapePrintableStringLiteral(path, source, transformations) {
  const node = path.node;
  const start = node?.start;
  const end = node?.end;
  if (
    !Number.isInteger(start) ||
    !Number.isInteger(end) ||
    start < 0 ||
    end <= start ||
    end > source.length
  ) {
    return;
  }
  if (hasTransformationOverlap(node, transformations)) return;
  if (path.parentPath?.isJSXAttribute?.()) return;
  if (createsDirective(path, node.value)) return;

  const original = source.slice(start, end);
  // Only decode literals that actually contain hex/unicode escapes.
  if (!/\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\})/.test(original)) {
    return;
  }
  // Only unescape when the decoded value is clean printable ASCII (0x20..0x7E).
  const val = node.value;
  if (typeof val !== "string" || !/^[\x20-\x7e]+$/.test(val)) {
    return;
  }

  const replacement = JSON.stringify(val);
  if (replacement === original) return;

  transformations.push({
    start,
    end,
    original,
    replacement,
    kind: "literal-string-unescape",
    coord_unit: "utf16",
  });
}

function replacePathWithLiteral(path, source, transformations, value, kind) {
  const originalNode = path.node;

  const replacementNode = literalNode(value);
  if (!replacementNode || createsDirective(path, value)) return;

  const start = originalNode.start;
  const end = originalNode.end;
  if (
    !Number.isInteger(start) ||
    !Number.isInteger(end) ||
    start < 0 ||
    end < start ||
    end > source.length
  ) {
    return;
  }

  const original = source.slice(start, end);
  const replacement = `(${generate(replacementNode, {}, source).code})`;
  if (replacement === original) return;

  path.replaceWith(replacementNode);
  path.skip();
  transformations.push({
    start,
    end,
    original,
    replacement,
    kind,
    coord_unit: "utf16",
  });
}

function propagateConstants(ast, source, transformations) {
  const bindings = [];
  const seen = new Set();
  traverse(ast, {
    ReferencedIdentifier(path) {
      const binding = path.scope.getBinding(path.node.name);
      if (binding && !seen.has(binding)) {
        seen.add(binding);
        bindings.push(binding);
      }
    },
  });

  for (const binding of bindings) {
    if (binding.kind !== "const" || binding.constantViolations?.length) continue;
    const declaratorPath = variableDeclaratorPath(binding);
    if (
      !declaratorPath ||
      !declaratorPath.node.init ||
      declaratorPath.node.id.type !== "Identifier"
    ) {
      continue;
    }

    const initializer = unwrapParenthesized(declaratorPath.node.init);
    if (isStringPoolInitializer(initializer)) continue;

    const literal = evaluateLiteral(initializer);
    if (literal.ok && literalNode(literal.value)) {
      propagateLiteralBinding(
        binding,
        declaratorPath,
        literal.value,
        source,
        transformations,
      );
    }
  }
}

function propagateStringPools(ast, source, limitations) {
  const bindings = [];
  const seen = new Set();
  traverse(ast, {
    ReferencedIdentifier(path) {
      const binding = path.scope.getBinding(path.node.name);
      if (binding && !seen.has(binding)) {
        seen.add(binding);
        bindings.push(binding);
      }
    },
  });

  const transformations = [];
  for (const binding of bindings) {
    if (binding.kind !== "const") continue;
    const declaratorPath = variableDeclaratorPath(binding);
    if (
      !declaratorPath ||
      !declaratorPath.node.init ||
      declaratorPath.node.id.type !== "Identifier"
    ) {
      continue;
    }

    const initializer = unwrapParenthesized(declaratorPath.node.init);
    if (!isStringPoolInitializer(initializer)) continue;
    if (binding.constantViolations?.length) {
      addLimitation(
        limitations,
        "string pool binding is mutable; pool reads were not folded",
      );
      continue;
    }
    transformations.push(
      ...propagateStringPoolBinding(
        binding,
        declaratorPath,
        initializer.elements,
        source,
        limitations,
      ),
    );
  }
  return transformations;
}

function variableDeclaratorPath(binding) {
  if (binding.path?.isVariableDeclarator()) return binding.path;
  if (
    binding.path?.parentPath?.isVariableDeclarator() &&
    binding.path.parentPath.node.id === binding.path.node
  ) {
    return binding.path.parentPath;
  }
  return null;
}

function propagateLiteralBinding(
  binding,
  declaratorPath,
  value,
  source,
  transformations,
) {
  const references = binding.referencePaths ?? [];
  for (const referencePath of references) {
    if (
      !isSafeStraightLineReference(declaratorPath, referencePath) ||
      isShorthandReference(referencePath) ||
      isBindingWrite(referencePath) ||
      isNonExpressionReference(referencePath)
    ) {
      return;
    }
  }
  for (const referencePath of references) {
    if (!hasTransformationOverlap(referencePath.node, transformations)) {
      replacePathWithLiteral(
        referencePath,
        source,
        transformations,
        value,
        "constant-propagation",
      );
    }
  }
}

function isStringPoolInitializer(node) {
  return (
    node?.type === "ArrayExpression" &&
    node.elements.length > 0 &&
    node.elements.every((element) => element?.type === "StringLiteral")
  );
}

function propagateStringPoolBinding(
  binding,
  declaratorPath,
  elements,
  source,
  limitations,
) {
  const candidates = [];
  for (const referencePath of binding.referencePaths ?? []) {
    if (!isSafeStraightLineReference(declaratorPath, referencePath)) {
      addLimitation(
        limitations,
        "string pool reference is outside a proven straight-line scope",
      );
      return [];
    }
    const memberPath = safeArrayMemberPath(referencePath);
    if (!memberPath) {
      addLimitation(
        limitations,
        "string pool is used outside a statically indexed read",
      );
      return [];
    }
    if (isUnsafeArrayMemberUse(memberPath)) {
      addLimitation(
        limitations,
        "string pool is mutable or escapes; pool reads were not folded",
      );
      return [];
    }
    const index = constantArrayIndex(memberPath.node.property);
    if (index === null) {
      addLimitation(limitations, "string pool index is not statically provable");
      return [];
    }
    if (index >= elements.length) {
      addLimitation(limitations, "string pool index is outside the literal pool");
      return [];
    }
    candidates.push({ path: memberPath, value: elements[index].value });
  }
  const transformations = [];
  for (const candidate of candidates) {
    const change = literalTransformation(
      candidate.path.node,
      source,
      candidate.value,
      "constant-string-pool",
    );
    if (!change || createsDirective(candidate.path, candidate.value)) continue;
    transformations.push(change);
    replacePathWithLiteralNode(candidate.path, candidate.value);
  }
  return transformations;
}

function addLimitation(limitations, message) {
  if (!limitations.includes(message)) limitations.push(message);
}

function literalTransformation(node, source, value, kind) {
  const replacementNode = literalNode(value);
  if (!replacementNode) return null;
  const start = node?.start;
  const end = node?.end;
  if (
    !Number.isInteger(start) ||
    !Number.isInteger(end) ||
    start < 0 ||
    end < start ||
    end > source.length
  ) {
    return null;
  }
  return {
    start,
    end,
    original: source.slice(start, end),
    replacement: `(${generate(replacementNode, {}, source).code})`,
    kind,
    coord_unit: "utf16",
  };
}

function replacePathWithLiteralNode(path, value) {
  const replacementNode = literalNode(value);
  if (!replacementNode) return false;
  path.replaceWith(replacementNode);
  path.skip();
  return true;
}

function unwrapParenthesized(node) {
  let cur = node;
  while (cur?.type === "ParenthesizedExpression") cur = cur.expression;
  return cur;
}

function isSafeStraightLineReference(declaratorPath, referencePath) {
  if (
    !Number.isInteger(declaratorPath.node.end) ||
    !Number.isInteger(referencePath.node.start)
  ) {
    return false;
  }
  if (referencePath.node.start <= declaratorPath.node.end) return false;
  if (
    declaratorPath.getFunctionParent()?.node !==
    referencePath.getFunctionParent()?.node
  ) {
    return false;
  }

  const declarationStatement = declaratorPath.getStatementParent();
  const referenceStatement = referencePath.getStatementParent();
  return Boolean(
    declarationStatement &&
      referenceStatement &&
      declarationStatement.parentPath?.node ===
        referenceStatement.parentPath?.node,
  );
}

function isShorthandReference(referencePath) {
  const parent = referencePath.parentPath;
  return (
    parent?.isObjectProperty() &&
    parent.node.shorthand &&
    parent.node.value === referencePath.node
  );
}

function isBindingWrite(referencePath) {
  const parent = referencePath.parentPath;
  if (!parent) return false;
  if (parent.isAssignmentExpression() && parent.node.left === referencePath.node)
    return true;
  if (parent.isAssignmentPattern() && parent.node.left === referencePath.node)
    return true;
  if (parent.isUpdateExpression()) return true;
  if (parent.isUnaryExpression() && parent.node.operator === "delete")
    return true;
  return isPatternTargetPath(referencePath);
}

function isNonExpressionReference(referencePath) {
  const parent = referencePath.parentPath;
  if (!parent) return true;
  if (
    parent.isExportSpecifier() &&
    (parent.node.local === referencePath.node ||
      parent.node.exported === referencePath.node)
  ) {
    return true;
  }
  if (
    parent.isExportDefaultSpecifier() &&
    parent.node.exported === referencePath.node
  ) {
    return true;
  }
  if (
    parent.isExportNamespaceSpecifier() &&
    parent.node.exported === referencePath.node
  ) {
    return true;
  }
  if (parent.isLabeledStatement() && parent.node.label === referencePath.node)
    return true;
  if (parent.isBreakStatement() && parent.node.label === referencePath.node)
    return true;
  if (parent.isContinueStatement() && parent.node.label === referencePath.node)
    return true;
  if (
    parent.isMetaProperty() &&
    (parent.node.meta === referencePath.node ||
      parent.node.property === referencePath.node)
  ) {
    return true;
  }
  if (parent.isPrivateName() && parent.node.id === referencePath.node)
    return true;
  if (
    parent.isObjectProperty() &&
    parent.node.key === referencePath.node &&
    !parent.node.computed
  ) {
    return true;
  }
  return false;
}

function isPatternTargetPath(path) {
  let child = path;
  let parent = path.parentPath;
  while (parent) {
    if (
      parent.isParenthesizedExpression() &&
      parent.node.expression === child.node
    ) {
      child = parent;
      parent = parent.parentPath;
      continue;
    }
    if (parent.isAssignmentPattern()) {
      if (parent.node.left !== child.node) return false;
      child = parent;
      parent = parent.parentPath;
      continue;
    }
    if (parent.isRestElement()) {
      if (parent.node.argument !== child.node) return false;
      child = parent;
      parent = parent.parentPath;
      continue;
    }
    if (parent.isArrayPattern()) {
      if (!parent.node.elements.includes(child.node)) return false;
      child = parent;
      parent = parent.parentPath;
      continue;
    }
    if (parent.isObjectPattern()) {
      if (!parent.node.properties.includes(child.node)) return false;
      child = parent;
      parent = parent.parentPath;
      continue;
    }
    if (parent.isObjectProperty()) {
      if (parent.node.key === child.node && parent.node.computed) return false;
      if (parent.node.value !== child.node) return false;
      child = parent;
      parent = parent.parentPath;
      continue;
    }
    if (parent.isAssignmentExpression() && parent.node.left === child.node)
      return true;
    if (
      (parent.isForInStatement() || parent.isForOfStatement()) &&
      parent.node.left === child.node
    ) {
      return true;
    }
    return false;
  }
  return false;
}

function safeArrayMemberPath(referencePath) {
  const parent = referencePath.parentPath;
  if (
    !parent?.isMemberExpression() ||
    parent.node.object !== referencePath.node ||
    !parent.node.computed
  ) {
    return null;
  }
  return parent;
}

function constantArrayIndex(node) {
  const evaluated = evaluateLiteral(node);
  if (
    !evaluated.ok ||
    typeof evaluated.value !== "number" ||
    !Number.isSafeInteger(evaluated.value) ||
    evaluated.value < 0
  ) {
    return null;
  }
  return evaluated.value;
}

function isUnsafeArrayMemberUse(memberPath) {
  if (isPatternTargetPath(memberPath)) return true;
  const parent = memberPath.parentPath;
  if (!parent) return false;
  if (parent.isAssignmentExpression() && parent.node.left === memberPath.node)
    return true;
  if (parent.isAssignmentPattern() && parent.node.left === memberPath.node)
    return true;
  if (parent.isUpdateExpression()) return true;
  if (parent.isUnaryExpression() && parent.node.operator === "delete")
    return true;
  if (
    (parent.isForInStatement() || parent.isForOfStatement()) &&
    parent.node.left === memberPath.node
  ) {
    return true;
  }
  if (
    (parent.isCallExpression() || parent.isNewExpression()) &&
    parent.node.callee === memberPath.node
  ) {
    return true;
  }
  return (
    parent.isTaggedTemplateExpression() && parent.node.tag === memberPath.node
  );
}

function hasTransformationOverlap(node, transformations) {
  if (!Number.isInteger(node?.start) || !Number.isInteger(node?.end))
    return true;
  return transformations.some(
    (change) => node.start < change.end && change.start < node.end,
  );
}

function filterNonOverlapping(sortedTransformations) {
  const kept = [];
  let lastEnd = -1;
  for (const change of sortedTransformations) {
    if (change.start >= lastEnd) {
      kept.push(change);
      lastEnd = change.end;
    }
  }
  return kept;
}

function applyTransformations(source, transformations) {
  let code = source;
  for (let i = transformations.length - 1; i >= 0; i -= 1) {
    const change = transformations[i];
    code =
      code.slice(0, change.start) + change.replacement + code.slice(change.end);
  }
  return code;
}

function createsDirective(path, value) {
  if (typeof value !== "string") return false;
  let statementPath = path.parentPath;
  while (statementPath?.isParenthesizedExpression()) {
    statementPath = statementPath.parentPath;
  }
  if (!statementPath?.isExpressionStatement()) return false;
  const containerPath = statementPath.parentPath;
  const container = containerPath?.node;
  if (
    !container ||
    (container.type !== "Program" && !isFunctionBody(containerPath))
  ) {
    return false;
  }

  const index = container.body.indexOf(statementPath.node);
  if (index < 0) return false;
  for (let i = 0; i < index; i += 1) {
    const statement = container.body[i];
    if (
      statement.type !== "ExpressionStatement" ||
      statement.expression.type !== "StringLiteral"
    ) {
      return false;
    }
  }
  return true;
}

function isFunctionBody(path) {
  if (!path?.isBlockStatement()) return false;
  const parent = path.parentPath?.node;
  return (
    [
      "FunctionDeclaration",
      "FunctionExpression",
      "ArrowFunctionExpression",
      "ObjectMethod",
      "ClassMethod",
      "ClassPrivateMethod",
    ].includes(parent?.type) && parent.body === path.node
  );
}

function transformationKind(node, value) {
  if (typeof value === "string") return "literal-string";
  if (node.type === "ParenthesizedExpression") {
    return transformationKind(node.expression, value);
  }
  if (node.type === "UnaryExpression" && node.operator === "!") {
    return "literal-boolean";
  }
  if (node.type === "UnaryExpression" && node.operator === "~") {
    return "literal-bitwise";
  }
  if (
    node.type === "LogicalExpression" ||
    ["<", "<=", ">", ">=", "==", "!=", "===", "!=="].includes(node.operator)
  ) {
    return "literal-boolean";
  }
  if (
    node.type === "BinaryExpression" &&
    ["<<", ">>", ">>>", "&", "|", "^"].includes(node.operator)
  ) {
    return "literal-bitwise";
  }
  return "literal-arithmetic";
}

function evaluateLiteral(node) {
  switch (node?.type) {
    case "NumericLiteral":
    case "StringLiteral":
    case "BooleanLiteral":
      return { ok: true, value: node.value };
    case "NullLiteral":
      return { ok: true, value: null };
    case "ParenthesizedExpression":
      return evaluateLiteral(node.expression);
    case "UnaryExpression": {
      const argument = evaluateLiteral(node.argument);
      if (!argument.ok) return argument;
      switch (node.operator) {
        case "!":
          return { ok: true, value: !argument.value };
        case "~":
          return { ok: true, value: ~argument.value };
        case "+":
          return { ok: true, value: +argument.value };
        case "-":
          return { ok: true, value: -argument.value };
        default:
          return { ok: false };
      }
    }
    case "BinaryExpression":
      if (!FOLDABLE_BINARY_OPERATORS.has(node.operator)) return { ok: false };
      return evaluateBinary(node);
    case "LogicalExpression":
      return evaluateLogical(node);
    default:
      return { ok: false };
  }
}

function evaluateBinary(node) {
  const left = evaluateLiteral(node.left);
  const right = evaluateLiteral(node.right);
  if (!left.ok || !right.ok) return { ok: false };

  try {
    switch (node.operator) {
      case "+":
        return { ok: true, value: left.value + right.value };
      case "-":
        return { ok: true, value: left.value - right.value };
      case "*":
        return { ok: true, value: left.value * right.value };
      case "/":
        return { ok: true, value: left.value / right.value };
      case "%":
        return { ok: true, value: left.value % right.value };
      case "**":
        return { ok: true, value: left.value ** right.value };
      case "<<":
        return { ok: true, value: left.value << right.value };
      case ">>":
        return { ok: true, value: left.value >> right.value };
      case ">>>":
        return { ok: true, value: left.value >>> right.value };
      case "&":
        return { ok: true, value: left.value & right.value };
      case "|":
        return { ok: true, value: left.value | right.value };
      case "^":
        return { ok: true, value: left.value ^ right.value };
      case "<":
        return { ok: true, value: left.value < right.value };
      case "<=":
        return { ok: true, value: left.value <= right.value };
      case ">":
        return { ok: true, value: left.value > right.value };
      case ">=":
        return { ok: true, value: left.value >= right.value };
      case "==":
        return { ok: true, value: left.value == right.value };
      case "!=":
        return { ok: true, value: left.value != right.value };
      case "===":
        return { ok: true, value: left.value === right.value };
      case "!==":
        return { ok: true, value: left.value !== right.value };
      default:
        return { ok: false };
    }
  } catch {
    return { ok: false };
  }
}

function evaluateLogical(node) {
  const left = evaluateLiteral(node.left);
  if (!left.ok) return { ok: false };

  if (node.operator === "&&" && !left.value) return left;
  if (node.operator === "||" && left.value) return left;
  if (
    node.operator === "??" &&
    left.value !== null &&
    left.value !== undefined
  ) {
    return left;
  }

  const right = evaluateLiteral(node.right);
  return right.ok ? right : { ok: false };
}

function literalNode(value) {
  if (value === null) return t.nullLiteral();
  if (typeof value === "boolean") return t.booleanLiteral(value);
  if (typeof value === "string") return t.stringLiteral(value);
  if (
    typeof value === "number" &&
    Number.isFinite(value) &&
    !Object.is(value, -0)
  ) {
    return t.numericLiteral(value);
  }
  return null;
}
