import { describe, expect, it } from 'vitest'
import {
  CODE_LANGUAGE,
  CODE_TOKEN_KIND,
  detectCodeLanguage,
  findCodeMatches,
  tokenizeCode,
  type CodeToken,
} from '../codeTokenizer'

function sliceTokens(text: string, tokens: CodeToken[]): Array<{ kind: string; value: string }> {
  return tokens.map((token) => ({
    kind: token.kind,
    value: text.slice(token.start, token.end),
  }))
}

describe('codeTokenizer (Stage 6 Track 3B — zero-dep 60fps pure-TS highlighter)', () => {
  it('detects languages from filenames and extensions deterministically', () => {
    expect(detectCodeLanguage('/etc/nginx/sites-available/api.conf')).toBe(CODE_LANGUAGE.NGINX)
    expect(detectCodeLanguage('docker-compose.yml')).toBe(CODE_LANGUAGE.YAML)
    expect(detectCodeLanguage('values.yaml')).toBe(CODE_LANGUAGE.YAML)
    expect(detectCodeLanguage('Dockerfile.prod')).toBe(CODE_LANGUAGE.DOCKERFILE)
    expect(detectCodeLanguage('Containerfile')).toBe(CODE_LANGUAGE.DOCKERFILE)
    expect(detectCodeLanguage('schema.sql')).toBe(CODE_LANGUAGE.SQL)
    expect(detectCodeLanguage('deploy.sh')).toBe(CODE_LANGUAGE.BASH)
    expect(detectCodeLanguage('package.json')).toBe(CODE_LANGUAGE.JSON)
    expect(detectCodeLanguage('.env.production')).toBe(CODE_LANGUAGE.ENV)
    expect(detectCodeLanguage('/etc/systemd/system/k8s-agent.service')).toBe(CODE_LANGUAGE.INI)
    expect(detectCodeLanguage('notes.txt')).toBe(CODE_LANGUAGE.TEXT)
    expect(detectCodeLanguage('')).toBe(CODE_LANGUAGE.TEXT)
  })

  it('tokenizes YAML keys, strings, booleans, numbers, operators, and comments', () => {
    const yaml = [
      '# Compose service',
      'services:',
      '  web:',
      '    image: "nginx:1.27-alpine"',
      '    replicas: 3',
      '    restart: true',
    ].join('\n')
    const items = sliceTokens(yaml, tokenizeCode(yaml, CODE_LANGUAGE.YAML))
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.COMMENT, value: '# Compose service' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEY, value: 'services' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEY, value: 'image' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.STRING, value: '"nginx:1.27-alpine"' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.NUMBER, value: '3' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'true' })
  })

  it('tokenizes Nginx directives, variables, strings, numbers, and comments', () => {
    const nginx = [
      '# reverse proxy',
      'server {',
      '  listen 443 ssl;',
      '  location /api {',
      '    proxy_pass "http://127.0.0.1:8080";',
      '    proxy_set_header Host $host;',
      '  }',
      '}',
    ].join('\n')
    const items = sliceTokens(nginx, tokenizeCode(nginx, CODE_LANGUAGE.NGINX))
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.COMMENT, value: '# reverse proxy' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'server' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'location' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'proxy_pass' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.NUMBER, value: '443' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.STRING, value: '"http://127.0.0.1:8080"' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEY, value: '$host' })
  })

  it('tokenizes SQL keywords, strings, numbers, operators, and -- / /* */ comments', () => {
    const sql = [
      '-- active nodes query',
      "SELECT id, hostname FROM nodes WHERE status = 'online' AND cpu_pct >= 80.5 LIMIT 25;",
      '/* trailing comment */',
    ].join('\n')
    const items = sliceTokens(sql, tokenizeCode(sql, CODE_LANGUAGE.SQL))
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.COMMENT, value: '-- active nodes query' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'SELECT' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'FROM' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'WHERE' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.STRING, value: "'online'" })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.NUMBER, value: '80.5' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.OPERATOR, value: '>=' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.COMMENT, value: '/* trailing comment */' })
  })

  it('tokenizes Bash keywords, strings, variables, pipes/operators, and comments', () => {
    const bash = [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      'if [ "$COUNT" -gt 10 ]; then',
      '  echo "threshold reached" | tee /tmp/out.log',
      'fi',
    ].join('\n')
    const items = sliceTokens(bash, tokenizeCode(bash, CODE_LANGUAGE.BASH))
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.COMMENT, value: '#!/usr/bin/env bash' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'if' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'then' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'fi' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.STRING, value: '"threshold reached"' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.NUMBER, value: '10' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.OPERATOR, value: '|' })
  })

  it('tokenizes JSON keys vs string values, numbers, booleans, and null', () => {
    const json = '{"name": "api-gw", "port": 8080, "tls": true, "extra": null}'
    const items = sliceTokens(json, tokenizeCode(json, CODE_LANGUAGE.JSON))
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEY, value: '"name"' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.STRING, value: '"api-gw"' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEY, value: '"port"' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.NUMBER, value: '8080' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'true' })
    expect(items).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'null' })
  })

  it('tokenizes Dockerfile instructions, ENV/INI assignments, and plain text safely', () => {
    const dockerfile = [
      '# runtime stage',
      'FROM alpine:3.20 AS runtime',
      'ENV APP_PORT=8080',
      'EXPOSE 8080',
      'CMD ["/bin/app"]',
    ].join('\n')
    const dockerItems = sliceTokens(dockerfile, tokenizeCode(dockerfile, CODE_LANGUAGE.DOCKERFILE))
    expect(dockerItems).toContainEqual({ kind: CODE_TOKEN_KIND.COMMENT, value: '# runtime stage' })
    expect(dockerItems).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'FROM' })
    expect(dockerItems).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: 'EXPOSE' })
    expect(dockerItems).toContainEqual({ kind: CODE_TOKEN_KIND.STRING, value: '"/bin/app"' })

    const envText = '# app env\nPORT=8080\nHOST="0.0.0.0"'
    const envItems = sliceTokens(envText, tokenizeCode(envText, CODE_LANGUAGE.ENV))
    expect(envItems).toContainEqual({ kind: CODE_TOKEN_KIND.KEY, value: 'PORT' })
    expect(envItems).toContainEqual({ kind: CODE_TOKEN_KIND.OPERATOR, value: '=' })
    expect(envItems).toContainEqual({ kind: CODE_TOKEN_KIND.NUMBER, value: '8080' })
    expect(envItems).toContainEqual({ kind: CODE_TOKEN_KIND.STRING, value: '"0.0.0.0"' })

    const iniText = '; systemd unit\n[Service]\nRestart=always\nTimeoutStartSec=30'
    const iniItems = sliceTokens(iniText, tokenizeCode(iniText, CODE_LANGUAGE.INI))
    expect(iniItems).toContainEqual({ kind: CODE_TOKEN_KIND.COMMENT, value: '; systemd unit' })
    expect(iniItems).toContainEqual({ kind: CODE_TOKEN_KIND.KEYWORD, value: '[Service]' })
    expect(iniItems).toContainEqual({ kind: CODE_TOKEN_KIND.KEY, value: 'Restart' })
    expect(iniItems).toContainEqual({ kind: CODE_TOKEN_KIND.NUMBER, value: '30' })

    expect(tokenizeCode('plain text without highlighting', CODE_LANGUAGE.TEXT)).toEqual([])
  })

  it('supports bounded window rangeStart/rangeEnd offsets and case-insensitive findCodeMatches', () => {
    const src = 'alpha: 1\nbeta: 2\ngamma: "alpha"\n'
    const betaStart = src.indexOf('beta')
    const betaEnd = src.indexOf('\ngamma')
    const windowTokens = tokenizeCode(src, CODE_LANGUAGE.YAML, betaStart, betaEnd)
    expect(windowTokens.every((t) => t.start >= betaStart && t.end <= betaEnd)).toBe(true)
    expect(sliceTokens(src, windowTokens)).toContainEqual({ kind: CODE_TOKEN_KIND.KEY, value: 'beta' })

    const matches = findCodeMatches(src, 'ALPHA', false)
    expect(matches).toHaveLength(2)
    expect(src.slice(matches[0].start, matches[0].end)).toBe('alpha')
    expect(findCodeMatches(src, 'ALPHA', true)).toHaveLength(0)
    expect(findCodeMatches(src, '')).toEqual([])
  })

  it('tokenizes 10,000+ lines of YAML within the 100ms 60fps performance budget', () => {
    const block = [
      '# service entry',
      'service_name:',
      '  image: "registry.example.com/app:1.2.3"',
      '  replicas: 4',
      '  enabled: true',
    ].join('\n')
    const tenThousandLines = Array.from({ length: 2000 }, () => block).join('\n')
    expect(tenThousandLines.split('\n').length).toBeGreaterThanOrEqual(10000)

    const startMs = performance.now()
    const tokens = tokenizeCode(tenThousandLines, CODE_LANGUAGE.YAML)
    const elapsedMs = performance.now() - startMs

    expect(tokens.length).toBeGreaterThan(20000)
    expect(elapsedMs).toBeLessThan(100)
  })
})
