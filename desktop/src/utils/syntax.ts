import type { OriginType, SourceMapStatus, TreeNodeDTO } from '../types/api';

export interface SyntaxToken {
  text: string;
  kind: 'plain' | 'keyword' | 'string' | 'comment' | 'number' | 'tag' | 'sink';
}

const KEYWORDS = new Set([
  'async',
  'await',
  'break',
  'case',
  'catch',
  'class',
  'const',
  'continue',
  'def',
  'default',
  'delete',
  'elif',
  'else',
  'export',
  'extends',
  'false',
  'finally',
  'for',
  'from',
  'function',
  'if',
  'implements',
  'import',
  'in',
  'interface',
  'let',
  'new',
  'None',
  'null',
  'pass',
  'private',
  'protected',
  'public',
  'raise',
  'return',
  'self',
  'static',
  'switch',
  'this',
  'throw',
  'true',
  'True',
  'False',
  'try',
  'typeof',
  'var',
  'void',
  'while',
  'with',
  'yield',
]);

const SECURITY_SINKS = new Set([
  'innerHTML',
  'outerHTML',
  'dangerouslySetInnerHTML',
  'eval',
  'exec',
  'Function',
  'document',
  'fetch',
  'axios',
  'localStorage',
  'sessionStorage',
  'pickle',
  'yaml',
  'subprocess',
  'sql',
  'SELECT',
  'INSERT',
  'UPDATE',
  'DELETE',
]);

export function tokenizeCodeLine(line: string): SyntaxToken[] {
  if (!line) return [{ text: '', kind: 'plain' }];

  const tokens: SyntaxToken[] = [];
  let index = 0;

  while (index < line.length) {
    const rest = line.slice(index);

    // Line comments
    if (rest.startsWith('//') || rest.startsWith('#')) {
      tokens.push({ text: rest, kind: 'comment' });
      break;
    }

    // String literals
    const quote = line[index];
    if (quote === '"' || quote === "'" || quote === '`') {
      let end = index + 1;
      while (end < line.length) {
        if (line[end] === '\\') {
          end += 2;
          continue;
        }
        if (line[end] === quote) {
          end += 1;
          break;
        }
        end += 1;
      }
      tokens.push({ text: line.slice(index, end), kind: 'string' });
      index = end;
      continue;
    }

    // HTML/JSX tags
    if (quote === '<' && /^<\/?[A-Za-z][A-Za-z0-9_-]*/.test(rest)) {
      const match = rest.match(/^<\/?[A-Za-z][A-Za-z0-9_-]*/)!;
      tokens.push({ text: match[0], kind: 'tag' });
      index += match[0].length;
      continue;
    }

    // Numbers
    if (/[0-9]/.test(quote) && (index === 0 || !/[A-Za-z0-9_]/.test(line[index - 1]))) {
      const numMatch = rest.match(/^(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)/);
      if (numMatch) {
        tokens.push({ text: numMatch[0], kind: 'number' });
        index += numMatch[0].length;
        continue;
      }
    }

    // Identifiers / keywords / security sinks
    if (/[A-Za-z_$]/.test(quote)) {
      const idMatch = rest.match(/^[A-Za-z_$][A-Za-z0-9_$]*/);
      if (idMatch) {
        const word = idMatch[0];
        const kind = SECURITY_SINKS.has(word)
          ? 'sink'
          : KEYWORDS.has(word)
            ? 'keyword'
            : 'plain';
        tokens.push({ text: word, kind });
        index += word.length;
        continue;
      }
    }

    // Plain run
    let end = index + 1;
    while (
      end < line.length &&
      !/[A-Za-z0-9_$"'`#<]/.test(line[end]) &&
      !line.slice(end).startsWith('//')
    ) {
      end += 1;
    }
    tokens.push({ text: line.slice(index, end), kind: 'plain' });
    index = end;
  }

  return tokens;
}

export function formatOriginLabel(origin: OriginType): string {
  switch (origin) {
    case 'git':
      return 'Git Repository';
    case 'zip':
      return 'ZIP Archive';
    case 'local_directory':
      return 'Local Directory';
    case 'live_web':
      return 'Live Web Reconstruction';
  }
}

export function formatSourceMapBadge(status: SourceMapStatus | null): {
  label: string;
  tone: 'success' | 'warning' | 'danger' | 'muted';
} {
  switch (status) {
    case 'retrieved_valid':
      return { label: 'SourceMap: Valid', tone: 'success' };
    case 'retrieved_invalid':
      return { label: 'SourceMap: Invalid', tone: 'warning' };
    case 'blocked_by_scope':
      return { label: 'SourceMap: Blocked by Scope', tone: 'warning' };
    case 'referenced_unavailable':
      return { label: 'SourceMap: Unavailable', tone: 'danger' };
    case 'not_referenced':
    default:
      return { label: 'SourceMap: Not Referenced', tone: 'muted' };
  }
}

export function flattenFileNodes(nodes: TreeNodeDTO[]): TreeNodeDTO[] {
  const result: TreeNodeDTO[] = [];
  const visit = (items: TreeNodeDTO[]) => {
    for (const node of items) {
      if (node.node_type === 'file') {
        result.push(node);
      }
      if (node.children?.length) {
        visit(node.children);
      }
    }
  };
  visit(nodes);
  return result;
}
