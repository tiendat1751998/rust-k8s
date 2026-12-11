export const CODE_LANGUAGE = {
  YAML: 'yaml',
  NGINX: 'nginx',
  SQL: 'sql',
  BASH: 'bash',
  JSON: 'json',
  DOCKERFILE: 'dockerfile',
  ENV: 'env',
  INI: 'ini',
  TEXT: 'text',
} as const

export type CodeLanguage = (typeof CODE_LANGUAGE)[keyof typeof CODE_LANGUAGE]

export const CODE_TOKEN_KIND = {
  KEYWORD: 'keyword',
  STRING: 'string',
  NUMBER: 'number',
  COMMENT: 'comment',
  KEY: 'key',
  OPERATOR: 'operator',
} as const

export type CodeTokenKind = (typeof CODE_TOKEN_KIND)[keyof typeof CODE_TOKEN_KIND]

export interface CodeToken {
  kind: CodeTokenKind
  start: number
  end: number
}

export interface CodeMatch {
  start: number
  end: number
}

const MAX_FIND_MATCHES = 2000

const YAML_KEYWORDS = new Set(['true', 'false', 'null', 'yes', 'no', 'on', 'off', '~'])

const NGINX_DIRECTIVES = new Set([
  'server',
  'location',
  'upstream',
  'http',
  'events',
  'stream',
  'listen',
  'server_name',
  'root',
  'index',
  'proxy_pass',
  'proxy_set_header',
  'proxy_http_version',
  'proxy_read_timeout',
  'proxy_connect_timeout',
  'proxy_buffering',
  'proxy_redirect',
  'add_header',
  'ssl_certificate',
  'ssl_certificate_key',
  'ssl_protocols',
  'ssl_ciphers',
  'return',
  'rewrite',
  'try_files',
  'include',
  'error_page',
  'access_log',
  'error_log',
  'client_max_body_size',
  'gzip',
  'gzip_types',
  'if',
  'set',
  'worker_processes',
  'worker_connections',
  'keepalive_timeout',
  'default_type',
  'limit_req',
  'limit_req_zone',
  'deny',
  'allow',
])

const SQL_KEYWORDS = new Set([
  'SELECT',
  'FROM',
  'WHERE',
  'AND',
  'OR',
  'NOT',
  'IN',
  'IS',
  'NULL',
  'TRUE',
  'FALSE',
  'AS',
  'JOIN',
  'INNER',
  'LEFT',
  'RIGHT',
  'OUTER',
  'FULL',
  'CROSS',
  'ON',
  'GROUP',
  'BY',
  'ORDER',
  'ASC',
  'DESC',
  'HAVING',
  'LIMIT',
  'OFFSET',
  'INSERT',
  'INTO',
  'VALUES',
  'UPDATE',
  'SET',
  'DELETE',
  'CREATE',
  'ALTER',
  'DROP',
  'TABLE',
  'INDEX',
  'VIEW',
  'DATABASE',
  'SCHEMA',
  'PRIMARY',
  'KEY',
  'FOREIGN',
  'REFERENCES',
  'UNIQUE',
  'DEFAULT',
  'CHECK',
  'CONSTRAINT',
  'WITH',
  'RECURSIVE',
  'UNION',
  'ALL',
  'DISTINCT',
  'CASE',
  'WHEN',
  'THEN',
  'ELSE',
  'END',
  'EXISTS',
  'BEGIN',
  'COMMIT',
  'ROLLBACK',
  'EXPLAIN',
  'ANALYZE',
  'GRANT',
  'REVOKE',
  'RETURNING',
  'CONFLICT',
  'DO',
  'NOTHING',
  'LIKE',
  'ILIKE',
  'BETWEEN',
  'CAST',
  'COUNT',
  'SUM',
  'AVG',
  'MIN',
  'MAX',
])

const BASH_KEYWORDS = new Set([
  'if',
  'then',
  'else',
  'elif',
  'fi',
  'for',
  'while',
  'until',
  'do',
  'done',
  'case',
  'esac',
  'in',
  'function',
  'return',
  'exit',
  'export',
  'local',
  'readonly',
  'declare',
  'set',
  'unset',
  'shift',
  'source',
  'trap',
  'exec',
  'eval',
  'true',
  'false',
  'break',
  'continue',
])

const DOCKERFILE_INSTRUCTIONS = new Set([
  'FROM',
  'AS',
  'RUN',
  'CMD',
  'LABEL',
  'MAINTAINER',
  'EXPOSE',
  'ENV',
  'ADD',
  'COPY',
  'ENTRYPOINT',
  'VOLUME',
  'USER',
  'WORKDIR',
  'ARG',
  'ONBUILD',
  'STOPSIGNAL',
  'HEALTHCHECK',
  'SHELL',
])

const JSON_KEYWORDS = new Set(['true', 'false', 'null'])

function isDigit(code: number): boolean {
  return code >= 48 && code <= 57
}

function isWordStart(code: number): boolean {
  return (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95
  )
}

function isWordChar(code: number): boolean {
  return isWordStart(code) || isDigit(code) || code === 45
}

function isIdentChar(code: number): boolean {
  return isWordStart(code) || isDigit(code)
}

function isSpaceOrTab(code: number): boolean {
  return code === 32 || code === 9
}

function scanQuoted(text: string, start: number, limit: number, quoteCode: number): number {
  let i = start + 1
  while (i < limit) {
    const c = text.charCodeAt(i)
    if (c === 92 && i + 1 < limit) {
      i += 2
      continue
    }
    if (c === quoteCode) {
      return i + 1
    }
    if (c === 10) {
      return i
    }
    i += 1
  }
  return limit
}

function scanNumber(text: string, start: number, limit: number): number {
  let i = start
  if (text.charCodeAt(i) === 45) {
    i += 1
  }
  while (i < limit && isDigit(text.charCodeAt(i))) {
    i += 1
  }
  if (i < limit && text.charCodeAt(i) === 46 && i + 1 < limit && isDigit(text.charCodeAt(i + 1))) {
    i += 1
    while (i < limit && isDigit(text.charCodeAt(i))) {
      i += 1
    }
  }
  if (i < limit && (text.charCodeAt(i) === 101 || text.charCodeAt(i) === 69)) {
    let e = i + 1
    if (e < limit && (text.charCodeAt(e) === 43 || text.charCodeAt(e) === 45)) {
      e += 1
    }
    if (e < limit && isDigit(text.charCodeAt(e))) {
      i = e + 1
      while (i < limit && isDigit(text.charCodeAt(i))) {
        i += 1
      }
    }
  }
  return i
}

function findLineEnd(text: string, start: number, limit: number): number {
  const nl = text.indexOf('\n', start)
  return nl === -1 || nl > limit ? limit : nl
}

export function detectCodeLanguage(filename?: string | null): CodeLanguage {
  const raw = (filename ?? '').trim().toLowerCase()
  if (!raw) return CODE_LANGUAGE.TEXT
  const slashIdx = Math.max(raw.lastIndexOf('/'), raw.lastIndexOf('\\'))
  const base = slashIdx >= 0 ? raw.slice(slashIdx + 1) : raw

  if (base === 'dockerfile' || base.startsWith('dockerfile.') || base === 'containerfile' || base.startsWith('containerfile.')) {
    return CODE_LANGUAGE.DOCKERFILE
  }
  if (base === '.env' || base.startsWith('.env.') || base.endsWith('.env')) {
    return CODE_LANGUAGE.ENV
  }
  if (base.endsWith('.yml') || base.endsWith('.yaml')) {
    return CODE_LANGUAGE.YAML
  }
  if (base.endsWith('.json') || base.endsWith('.jsonc')) {
    return CODE_LANGUAGE.JSON
  }
  if (base.endsWith('.sql')) {
    return CODE_LANGUAGE.SQL
  }
  if (base.endsWith('.sh') || base.endsWith('.bash') || base.endsWith('.zsh') || base === '.bashrc' || base === '.profile') {
    return CODE_LANGUAGE.BASH
  }
  if (base.includes('nginx') || raw.includes('/nginx/') || base.endsWith('.nginx')) {
    return CODE_LANGUAGE.NGINX
  }
  if (base.endsWith('.conf')) {
    return CODE_LANGUAGE.NGINX
  }
  if (
    base.endsWith('.ini') ||
    base.endsWith('.cfg') ||
    base.endsWith('.service') ||
    base.endsWith('.timer') ||
    base.endsWith('.socket') ||
    base.endsWith('.toml')
  ) {
    return CODE_LANGUAGE.INI
  }
  return CODE_LANGUAGE.TEXT
}

function tokenizeYaml(text: string, start: number, end: number, out: CodeToken[]): void {
  let lineStart = start
  while (lineStart < end) {
    const lineEnd = findLineEnd(text, lineStart, end)
    let i = lineStart
    while (i < lineEnd && isSpaceOrTab(text.charCodeAt(i))) i += 1
    if (i < lineEnd) {
      if (text.charCodeAt(i) === 35) {
        out.push({ kind: CODE_TOKEN_KIND.COMMENT, start: i, end: lineEnd })
      } else {
        // Optional list item dash `- `
        if (text.charCodeAt(i) === 45 && (i + 1 === lineEnd || isSpaceOrTab(text.charCodeAt(i + 1)))) {
          out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: i, end: i + 1 })
          i += 1
          while (i < lineEnd && isSpaceOrTab(text.charCodeAt(i))) i += 1
        }
        // Check for YAML key: `key:` before value
        let colonIdx = -1
        if (i < lineEnd && text.charCodeAt(i) !== 34 && text.charCodeAt(i) !== 39 && text.charCodeAt(i) !== 35) {
          let k = i
          while (k < lineEnd) {
            const c = text.charCodeAt(k)
            if (c === 58 && (k + 1 === lineEnd || isSpaceOrTab(text.charCodeAt(k + 1)))) {
              colonIdx = k
              break
            }
            if (c === 35 && k > i && isSpaceOrTab(text.charCodeAt(k - 1))) break
            if (c === 34 || c === 39) break
            k += 1
          }
        }
        if (colonIdx > i) {
          out.push({ kind: CODE_TOKEN_KIND.KEY, start: i, end: colonIdx })
          out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: colonIdx, end: colonIdx + 1 })
          i = colonIdx + 1
        }
        // Scan remainder of YAML line
        while (i < lineEnd) {
          const c = text.charCodeAt(i)
          if (isSpaceOrTab(c)) {
            i += 1
            continue
          }
          if (c === 35 && (i === lineStart || isSpaceOrTab(text.charCodeAt(i - 1)))) {
            out.push({ kind: CODE_TOKEN_KIND.COMMENT, start: i, end: lineEnd })
            break
          }
          if (c === 34 || c === 39) {
            const stop = scanQuoted(text, i, lineEnd, c)
            out.push({ kind: CODE_TOKEN_KIND.STRING, start: i, end: stop })
            i = stop
            continue
          }
          if (isDigit(c) || (c === 45 && i + 1 < lineEnd && isDigit(text.charCodeAt(i + 1)))) {
            const stop = scanNumber(text, i, lineEnd)
            const next = stop < lineEnd ? text.charCodeAt(stop) : 32
            if (isSpaceOrTab(next) || next === 44 || next === 93 || next === 125 || next === 35 || stop === lineEnd) {
              out.push({ kind: CODE_TOKEN_KIND.NUMBER, start: i, end: stop })
              i = stop
              continue
            }
          }
          if (isWordStart(c) || c === 126) {
            let j = i + 1
            while (j < lineEnd && isWordChar(text.charCodeAt(j))) j += 1
            const word = text.slice(i, j).toLowerCase()
            if (YAML_KEYWORDS.has(word)) {
              out.push({ kind: CODE_TOKEN_KIND.KEYWORD, start: i, end: j })
            }
            i = j
            continue
          }
          if (c === 124 || c === 62 || c === 38 || c === 42) {
            out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: i, end: i + 1 })
          }
          i += 1
        }
      }
    }
    lineStart = lineEnd + 1
  }
}

function tokenizeNginx(text: string, start: number, end: number, out: CodeToken[]): void {
  let i = start
  let lineStart = true
  while (i < end) {
    const c = text.charCodeAt(i)
    if (c === 10) {
      lineStart = true
      i += 1
      continue
    }
    if (isSpaceOrTab(c) || c === 13) {
      i += 1
      continue
    }
    if (c === 35) {
      const stop = findLineEnd(text, i, end)
      out.push({ kind: CODE_TOKEN_KIND.COMMENT, start: i, end: stop })
      i = stop
      continue
    }
    if (c === 34 || c === 39) {
      const stop = scanQuoted(text, i, end, c)
      out.push({ kind: CODE_TOKEN_KIND.STRING, start: i, end: stop })
      lineStart = false
      i = stop
      continue
    }
    if (c === 36) {
      let j = i + 1
      while (j < end && isIdentChar(text.charCodeAt(j))) j += 1
      if (j > i + 1) {
        out.push({ kind: CODE_TOKEN_KIND.KEY, start: i, end: j })
        lineStart = false
        i = j
        continue
      }
    }
    if (isDigit(c)) {
      const stop = scanNumber(text, i, end)
      out.push({ kind: CODE_TOKEN_KIND.NUMBER, start: i, end: stop })
      lineStart = false
      i = stop
      continue
    }
    if (isWordStart(c)) {
      let j = i + 1
      while (j < end && (isIdentChar(text.charCodeAt(j)) || text.charCodeAt(j) === 45)) j += 1
      const word = text.slice(i, j)
      if (NGINX_DIRECTIVES.has(word) || lineStart) {
        out.push({ kind: CODE_TOKEN_KIND.KEYWORD, start: i, end: j })
      }
      lineStart = false
      i = j
      continue
    }
    if (c === 123 || c === 125 || c === 59 || c === 126 || c === 61) {
      out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: i, end: i + 1 })
      lineStart = c === 123 || c === 125 || c === 59
    } else {
      lineStart = false
    }
    i += 1
  }
}

function tokenizeSql(text: string, start: number, end: number, out: CodeToken[]): void {
  let i = start
  while (i < end) {
    const c = text.charCodeAt(i)
    if (c === 45 && i + 1 < end && text.charCodeAt(i + 1) === 45) {
      const stop = findLineEnd(text, i, end)
      out.push({ kind: CODE_TOKEN_KIND.COMMENT, start: i, end: stop })
      i = stop
      continue
    }
    if (c === 47 && i + 1 < end && text.charCodeAt(i + 1) === 42) {
      const closeIdx = text.indexOf('*/', i + 2)
      const stop = closeIdx === -1 || closeIdx + 2 > end ? end : closeIdx + 2
      out.push({ kind: CODE_TOKEN_KIND.COMMENT, start: i, end: stop })
      i = stop
      continue
    }
    if (c === 39 || c === 34) {
      const stop = scanQuoted(text, i, end, c)
      out.push({
        kind: c === 39 ? CODE_TOKEN_KIND.STRING : CODE_TOKEN_KIND.KEY,
        start: i,
        end: stop,
      })
      i = stop
      continue
    }
    if (isDigit(c)) {
      const stop = scanNumber(text, i, end)
      out.push({ kind: CODE_TOKEN_KIND.NUMBER, start: i, end: stop })
      i = stop
      continue
    }
    if (isWordStart(c)) {
      let j = i + 1
      while (j < end && isIdentChar(text.charCodeAt(j))) j += 1
      if (SQL_KEYWORDS.has(text.slice(i, j).toUpperCase())) {
        out.push({ kind: CODE_TOKEN_KIND.KEYWORD, start: i, end: j })
      }
      i = j
      continue
    }
    if (c === 61 || c === 60 || c === 62 || c === 33 || c === 43 || c === 42 || c === 47) {
      let j = i + 1
      if (j < end) {
        const n = text.charCodeAt(j)
        if ((c === 60 || c === 62 || c === 33) && (n === 61 || n === 62)) {
          j += 1
        }
      }
      out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: i, end: j })
      i = j
      continue
    }
    i += 1
  }
}

function tokenizeBash(text: string, start: number, end: number, out: CodeToken[]): void {
  let i = start
  while (i < end) {
    const c = text.charCodeAt(i)
    if (c === 35 && (i === start || isSpaceOrTab(text.charCodeAt(i - 1)) || text.charCodeAt(i - 1) === 10 || text.charCodeAt(i - 1) === 59)) {
      const stop = findLineEnd(text, i, end)
      out.push({ kind: CODE_TOKEN_KIND.COMMENT, start: i, end: stop })
      i = stop
      continue
    }
    if (c === 34 || c === 39) {
      const stop = scanQuoted(text, i, end, c)
      out.push({ kind: CODE_TOKEN_KIND.STRING, start: i, end: stop })
      i = stop
      continue
    }
    if (c === 36) {
      let j = i + 1
      if (j < end && text.charCodeAt(j) === 123) {
        const close = text.indexOf('}', j + 1)
        j = close === -1 || close + 1 > end ? end : close + 1
      } else {
        while (j < end && isIdentChar(text.charCodeAt(j))) j += 1
      }
      if (j > i + 1) {
        out.push({ kind: CODE_TOKEN_KIND.KEY, start: i, end: j })
        i = j
        continue
      }
    }
    if (isDigit(c) && (i === start || !isWordChar(text.charCodeAt(i - 1)))) {
      const stop = scanNumber(text, i, end)
      out.push({ kind: CODE_TOKEN_KIND.NUMBER, start: i, end: stop })
      i = stop
      continue
    }
    if (isWordStart(c)) {
      let j = i + 1
      while (j < end && isIdentChar(text.charCodeAt(j))) j += 1
      const word = text.slice(i, j)
      if (BASH_KEYWORDS.has(word)) {
        out.push({ kind: CODE_TOKEN_KIND.KEYWORD, start: i, end: j })
      } else if (j < end && text.charCodeAt(j) === 61) {
        out.push({ kind: CODE_TOKEN_KIND.KEY, start: i, end: j })
      }
      i = j
      continue
    }
    if (c === 124 || c === 38 || c === 59 || c === 61 || c === 62 || c === 60) {
      let j = i + 1
      if (j < end && text.charCodeAt(j) === c && (c === 124 || c === 38 || c === 62 || c === 60)) {
        j += 1
      }
      out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: i, end: j })
      i = j
      continue
    }
    i += 1
  }
}

function tokenizeJson(text: string, start: number, end: number, out: CodeToken[]): void {
  let i = start
  while (i < end) {
    const c = text.charCodeAt(i)
    if (c === 34) {
      const stop = scanQuoted(text, i, end, 34)
      let probe = stop
      while (probe < end && (isSpaceOrTab(text.charCodeAt(probe)) || text.charCodeAt(probe) === 10 || text.charCodeAt(probe) === 13)) {
        probe += 1
      }
      const isKey = probe < end && text.charCodeAt(probe) === 58
      out.push({
        kind: isKey ? CODE_TOKEN_KIND.KEY : CODE_TOKEN_KIND.STRING,
        start: i,
        end: stop,
      })
      i = stop
      continue
    }
    if (isDigit(c) || (c === 45 && i + 1 < end && isDigit(text.charCodeAt(i + 1)))) {
      const stop = scanNumber(text, i, end)
      out.push({ kind: CODE_TOKEN_KIND.NUMBER, start: i, end: stop })
      i = stop
      continue
    }
    if (isWordStart(c)) {
      let j = i + 1
      while (j < end && isIdentChar(text.charCodeAt(j))) j += 1
      if (JSON_KEYWORDS.has(text.slice(i, j))) {
        out.push({ kind: CODE_TOKEN_KIND.KEYWORD, start: i, end: j })
      }
      i = j
      continue
    }
    if (c === 58) {
      out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: i, end: i + 1 })
    }
    i += 1
  }
}

function tokenizeDockerfile(text: string, start: number, end: number, out: CodeToken[]): void {
  let lineStart = start
  while (lineStart < end) {
    const lineEnd = findLineEnd(text, lineStart, end)
    let i = lineStart
    while (i < lineEnd && isSpaceOrTab(text.charCodeAt(i))) i += 1
    if (i < lineEnd) {
      if (text.charCodeAt(i) === 35) {
        out.push({ kind: CODE_TOKEN_KIND.COMMENT, start: i, end: lineEnd })
      } else {
        if (isWordStart(text.charCodeAt(i))) {
          let j = i + 1
          while (j < lineEnd && isIdentChar(text.charCodeAt(j))) j += 1
          if (DOCKERFILE_INSTRUCTIONS.has(text.slice(i, j).toUpperCase())) {
            out.push({ kind: CODE_TOKEN_KIND.KEYWORD, start: i, end: j })
            i = j
          }
        }
        while (i < lineEnd) {
          const c = text.charCodeAt(i)
          if (c === 34 || c === 39) {
            const stop = scanQuoted(text, i, lineEnd, c)
            out.push({ kind: CODE_TOKEN_KIND.STRING, start: i, end: stop })
            i = stop
            continue
          }
          if (isWordStart(c)) {
            let j = i + 1
            while (j < lineEnd && isIdentChar(text.charCodeAt(j))) j += 1
            const upper = text.slice(i, j).toUpperCase()
            if (upper === 'AS') {
              out.push({ kind: CODE_TOKEN_KIND.KEYWORD, start: i, end: j })
            } else if (j < lineEnd && text.charCodeAt(j) === 61) {
              out.push({ kind: CODE_TOKEN_KIND.KEY, start: i, end: j })
            }
            i = j
            continue
          }
          if (isDigit(c) && (i === lineStart || !isWordChar(text.charCodeAt(i - 1)))) {
            const stop = scanNumber(text, i, lineEnd)
            out.push({ kind: CODE_TOKEN_KIND.NUMBER, start: i, end: stop })
            i = stop
            continue
          }
          if (c === 61) {
            out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: i, end: i + 1 })
          }
          i += 1
        }
      }
    }
    lineStart = lineEnd + 1
  }
}

function tokenizeEnvOrIni(text: string, start: number, end: number, isIni: boolean, out: CodeToken[]): void {
  let lineStart = start
  while (lineStart < end) {
    const lineEnd = findLineEnd(text, lineStart, end)
    let i = lineStart
    while (i < lineEnd && isSpaceOrTab(text.charCodeAt(i))) i += 1
    if (i < lineEnd) {
      const first = text.charCodeAt(i)
      if (first === 35 || (isIni && first === 59)) {
        out.push({ kind: CODE_TOKEN_KIND.COMMENT, start: i, end: lineEnd })
      } else if (isIni && first === 91) {
        const closeBracket = text.indexOf(']', i + 1)
        if (closeBracket > i && closeBracket < lineEnd) {
          out.push({ kind: CODE_TOKEN_KIND.KEYWORD, start: i, end: closeBracket + 1 })
        }
      } else {
        const eq = text.indexOf('=', i)
        if (eq > i && eq < lineEnd) {
          out.push({ kind: CODE_TOKEN_KIND.KEY, start: i, end: eq })
          out.push({ kind: CODE_TOKEN_KIND.OPERATOR, start: eq, end: eq + 1 })
          let v = eq + 1
          while (v < lineEnd && isSpaceOrTab(text.charCodeAt(v))) v += 1
          if (v < lineEnd) {
            const vc = text.charCodeAt(v)
            if (vc === 34 || vc === 39) {
              const stop = scanQuoted(text, v, lineEnd, vc)
              out.push({ kind: CODE_TOKEN_KIND.STRING, start: v, end: stop })
            } else if (isDigit(vc)) {
              const stop = scanNumber(text, v, lineEnd)
              if (stop === lineEnd || isSpaceOrTab(text.charCodeAt(stop))) {
                out.push({ kind: CODE_TOKEN_KIND.NUMBER, start: v, end: stop })
              }
            }
          }
        }
      }
    }
    lineStart = lineEnd + 1
  }
}

export function tokenizeCode(
  text: string,
  lang: CodeLanguage,
  rangeStart = 0,
  rangeEnd = text.length,
): CodeToken[] {
  if (!text || lang === CODE_LANGUAGE.TEXT) return []
  const start = Math.max(0, Math.min(rangeStart, text.length))
  const end = Math.max(start, Math.min(rangeEnd, text.length))
  if (start >= end) return []

  const out: CodeToken[] = []
  switch (lang) {
    case CODE_LANGUAGE.YAML:
      tokenizeYaml(text, start, end, out)
      break
    case CODE_LANGUAGE.NGINX:
      tokenizeNginx(text, start, end, out)
      break
    case CODE_LANGUAGE.SQL:
      tokenizeSql(text, start, end, out)
      break
    case CODE_LANGUAGE.BASH:
      tokenizeBash(text, start, end, out)
      break
    case CODE_LANGUAGE.JSON:
      tokenizeJson(text, start, end, out)
      break
    case CODE_LANGUAGE.DOCKERFILE:
      tokenizeDockerfile(text, start, end, out)
      break
    case CODE_LANGUAGE.ENV:
      tokenizeEnvOrIni(text, start, end, false, out)
      break
    case CODE_LANGUAGE.INI:
      tokenizeEnvOrIni(text, start, end, true, out)
      break
  }
  return out
}

export function findCodeMatches(
  text: string,
  query: string,
  caseSensitive = false,
  maxMatches = MAX_FIND_MATCHES,
): CodeMatch[] {
  if (!query || !text) return []
  const haystack = caseSensitive ? text : text.toLowerCase()
  const needle = caseSensitive ? query : query.toLowerCase()
  const matches: CodeMatch[] = []
  let pos = 0
  while (matches.length < maxMatches) {
    const idx = haystack.indexOf(needle, pos)
    if (idx === -1) break
    matches.push({ start: idx, end: idx + needle.length })
    pos = idx + needle.length
  }
  return matches
}
