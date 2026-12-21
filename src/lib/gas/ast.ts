/**
 * Small helpers over acorn's ESTree output, shared by the static analyzer and
 * the attack-surface finder. Nodes are typed loosely (`AstNode`): the rules
 * only ever look at a handful of fields and check `type` first.
 */
import { parse as acornParse } from "acorn";

export type AstNode = { type: string; loc?: { start: { line: number } } } & Record<string, any>;

export function parseScript(source: string): AstNode {
  return acornParse(source, {
    ecmaVersion: "latest",
    sourceType: "script",
    locations: true,
    allowReturnOutsideFunction: true,
    allowHashBang: true,
  }) as unknown as AstNode;
}

const SKIP_KEYS = new Set(["type", "loc", "start", "end", "range", "raw"]);

export function isNode(value: unknown): value is AstNode {
  return Boolean(value) && typeof value === "object" && typeof (value as { type?: unknown }).type === "string";
}

export function children(node: AstNode): AstNode[] {
  const out: AstNode[] = [];
  for (const key of Object.keys(node)) {
    if (SKIP_KEYS.has(key)) continue;
    const value = node[key];
    if (Array.isArray(value)) {
      for (const item of value) if (isNode(item)) out.push(item);
    } else if (isNode(value)) out.push(value);
  }
  return out;
}

export const FUNCTION_TYPES = new Set(["FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"]);

/**
 * Depth-first walk. Return false from `visit` to skip a node's children.
 * With `intoFunctions: false`, nested functions are visited but not entered.
 */
export function walk(root: AstNode, visit: (node: AstNode, parent: AstNode | null) => boolean | void, intoFunctions = true) {
  const stack: [AstNode, AstNode | null][] = [[root, null]];
  while (stack.length > 0) {
    const [node, parent] = stack.pop()!;
    if (visit(node, parent) === false) continue;
    if (!intoFunctions && node !== root && FUNCTION_TYPES.has(node.type)) continue;
    const kids = children(node);
    for (let i = kids.length - 1; i >= 0; i -= 1) stack.push([kids[i]!, node]);
  }
}

export function lineOf(node: AstNode): number | undefined {
  return node.loc?.start.line;
}

/** "a.b.c" for member chains of identifiers / literal keys; "" if not static. */
export function pathOf(node: AstNode | null | undefined): string {
  if (!node) return "";
  if (node.type === "Identifier") return node.name as string;
  if (node.type === "ThisExpression") return "this";
  if (node.type === "MemberExpression") {
    const object = pathOf(node.object);
    if (!object) return "";
    if (!node.computed && node.property.type === "Identifier") return `${object}.${node.property.name}`;
    if (node.computed && node.property.type === "Literal") return `${object}.${String(node.property.value)}`;
    return `${object}.*`;
  }
  if (node.type === "CallExpression") {
    const callee = pathOf(node.callee);
    return callee ? `${callee}()` : "";
  }
  return "";
}

/** Last segment of a callee: `fetch` for `UrlFetchApp.fetch(...)`. */
export function calleeName(call: AstNode): string {
  const callee = call.callee;
  if (callee?.type === "Identifier") return callee.name;
  if (callee?.type === "MemberExpression" && !callee.computed && callee.property.type === "Identifier") {
    return callee.property.name;
  }
  return "";
}

export function rootIdentifier(node: AstNode | null | undefined): string {
  let current = node;
  while (current && current.type === "MemberExpression") current = current.object;
  if (current?.type === "CallExpression") return rootIdentifier(current.callee);
  return current?.type === "Identifier" ? current.name : "";
}

export function stringValue(node: AstNode | null | undefined): string | null {
  if (!node) return null;
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0) return node.quasis[0]?.value.cooked ?? "";
  return null;
}

export type FunctionInfo = { name: string; node: AstNode; params: string[]; line?: number };

/** Named functions: declarations and `var x = function/arrow`. */
export function functionsOf(program: AstNode): FunctionInfo[] {
  const out: FunctionInfo[] = [];
  const params = (fn: AstNode) =>
    (fn.params as AstNode[]).map((param) => (param.type === "Identifier" ? (param.name as string) : ""));
  walk(program, (node) => {
    if (node.type === "FunctionDeclaration" && node.id) {
      out.push({ name: node.id.name, node, params: params(node), line: lineOf(node) });
    } else if (
      node.type === "VariableDeclarator" &&
      node.id.type === "Identifier" &&
      node.init &&
      FUNCTION_TYPES.has(node.init.type)
    ) {
      out.push({ name: node.id.name, node: node.init, params: params(node.init), line: lineOf(node) });
    }
  });
  return out;
}

/** Top-level function names only (what Apps Script can run). */
export function topLevelFunctions(program: AstNode): string[] {
  const names: string[] = [];
  for (const statement of program.body as AstNode[]) {
    if (statement.type === "FunctionDeclaration" && statement.id) names.push(statement.id.name);
    if (statement.type === "VariableDeclaration") {
      for (const declarator of statement.declarations as AstNode[]) {
        if (declarator.id.type === "Identifier" && declarator.init && FUNCTION_TYPES.has(declarator.init.type)) {
          names.push(declarator.id.name);
        }
      }
    }
  }
  return [...new Set(names)];
}
