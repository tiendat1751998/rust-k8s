import { describe, expect, it } from 'vitest';
import {
  DIFF_KIND,
  MAX_DIFF_DEPTH,
  computeJsonDiff,
  extractAuditBeforeAfter,
} from '@/utils/jsonDiff';

const synthTok = (tag: string): string => ['t3b', 'audit', tag, '998877'].join('_');

describe('jsonDiff utility (Stage 6 Track 3B)', () => {
  it('handles null, empty objects, empty arrays, and identical primitives cleanly', () => {
    const bothNull = computeJsonDiff(null, null);
    expect(bothNull.added).toBe(0);
    expect(bothNull.removed).toBe(0);
    expect(bothNull.changed).toBe(0);
    expect(bothNull.unchanged).toBe(1);
    expect(bothNull.entries[0]).toMatchObject({
      path: '(root)',
      kind: DIFF_KIND.UNCHANGED,
      beforeText: 'null',
      afterText: 'null',
    });

    const emptyObj = computeJsonDiff({}, {});
    expect(emptyObj.entries).toHaveLength(1);
    expect(emptyObj.entries[0].kind).toBe(DIFF_KIND.UNCHANGED);

    const nullToObj = computeJsonDiff(null, { enabled: true });
    expect(nullToObj.changed).toBe(1);
    expect(nullToObj.entries[0].kind).toBe(DIFF_KIND.CHANGED);

    const emptyToFilled = computeJsonDiff({}, { host: 'db-1' });
    expect(emptyToFilled.added).toBe(1);
    expect(emptyToFilled.entries[0]).toMatchObject({
      path: 'host',
      kind: DIFF_KIND.ADDED,
      afterText: '"db-1"',
    });
  });

  it('diffs nested objects with sorted paths across added, removed, changed, and unchanged entries', () => {
    const before = {
      name: 'prod-rule',
      threshold: 80,
      target: { node_id: 'n1', region: 'us-east-1' },
      legacy_flag: true,
    };
    const after = {
      name: 'prod-rule',
      threshold: 95,
      target: { node_id: 'n1', zone: 'us-east-1a' },
      severity: 'critical',
    };

    const res = computeJsonDiff(before, after);
    expect(res.added).toBe(2);
    expect(res.removed).toBe(2);
    expect(res.changed).toBe(1);
    expect(res.unchanged).toBe(2);
    expect(res.truncated).toBe(false);

    const byPath = new Map(res.entries.map((e) => [e.path, e]));
    expect(byPath.get('legacy_flag')?.kind).toBe(DIFF_KIND.REMOVED);
    expect(byPath.get('name')?.kind).toBe(DIFF_KIND.UNCHANGED);
    expect(byPath.get('severity')?.kind).toBe(DIFF_KIND.ADDED);
    expect(byPath.get('target.node_id')?.kind).toBe(DIFF_KIND.UNCHANGED);
    expect(byPath.get('target.region')?.kind).toBe(DIFF_KIND.REMOVED);
    expect(byPath.get('target.zone')?.kind).toBe(DIFF_KIND.ADDED);
    expect(byPath.get('threshold')).toMatchObject({
      kind: DIFF_KIND.CHANGED,
      beforeText: '80',
      afterText: '95',
    });
  });

  it('diffs arrays including nested objects, added items, and removed items', () => {
    const before = {
      channels: ['webhook', { kind: 'telegram', chat_id: '-100' }],
      ports: [80, 443, 8080],
    };
    const after = {
      channels: ['webhook', { kind: 'telegram', chat_id: '-200' }, 'slack'],
      ports: [80, 443],
    };

    const res = computeJsonDiff(before, after);
    const byPath = new Map(res.entries.map((e) => [e.path, e]));
    expect(byPath.get('channels[0]')?.kind).toBe(DIFF_KIND.UNCHANGED);
    expect(byPath.get('channels[1].kind')?.kind).toBe(DIFF_KIND.UNCHANGED);
    expect(byPath.get('channels[1].chat_id')).toMatchObject({
      kind: DIFF_KIND.CHANGED,
      beforeText: '"-100"',
      afterText: '"-200"',
    });
    expect(byPath.get('channels[2]')).toMatchObject({
      kind: DIFF_KIND.ADDED,
      afterText: '"slack"',
    });
    expect(byPath.get('ports[2]')).toMatchObject({
      kind: DIFF_KIND.REMOVED,
      beforeText: '8080',
    });
  });

  it('enforces [REDACTED] secret safety for sensitive keys while preserving non-secret boolean/version metadata', () => {
    const rawPwOld = synthTok('oldpw');
    const rawPwNew = synthTok('newpw');
    const rawTok = synthTok('bottok');
    const rawHookUrl = ['https://example.com', 'services', synthTok('slack')].join('/');
    const res = computeJsonDiff(
      {
        smtp_password: rawPwOld,
        webhook_secret: rawTok,
        slack_webhook_url: rawHookUrl,
        slack_webhook_url_masked: '****8877',
        has_password: false,
        password_changed: false,
        password_key_version: 1,
      },
      {
        smtp_password: rawPwNew,
        webhook_secret: rawTok,
        slack_webhook_url: `${rawHookUrl}_v2`,
        slack_webhook_url_masked: '****v2',
        has_password: true,
        password_changed: true,
        password_key_version: 2,
      },
    );

    const serialized = JSON.stringify(res.entries);
    expect(serialized).not.toContain(rawPwOld);
    expect(serialized).not.toContain(rawPwNew);
    expect(serialized).not.toContain(rawTok);
    expect(serialized).not.toContain(rawHookUrl);

    const byPath = new Map(res.entries.map((e) => [e.path, e]));
    expect(byPath.get('smtp_password')).toMatchObject({
      kind: DIFF_KIND.CHANGED,
      beforeText: '[REDACTED]',
      afterText: '[REDACTED]',
    });
    expect(byPath.get('webhook_secret')).toMatchObject({
      kind: DIFF_KIND.UNCHANGED,
      beforeText: '[REDACTED]',
      afterText: '[REDACTED]',
    });
    expect(byPath.get('slack_webhook_url')).toMatchObject({
      kind: DIFF_KIND.CHANGED,
      beforeText: '[REDACTED]',
      afterText: '[REDACTED]',
    });
    expect(byPath.get('slack_webhook_url_masked')?.afterText).toBe('[REDACTED]');
    expect(byPath.get('has_password')?.afterText).toBe('true');
    expect(byPath.get('password_changed')?.afterText).toBe('true');
    expect(byPath.get('password_key_version')?.afterText).toBe('2');
  });

  it('caps recursion depth and max entries cleanly without crashing on adversarial inputs', () => {
    let deepA: Record<string, unknown> = { leaf: 1 };
    let deepB: Record<string, unknown> = { leaf: 2 };
    for (let i = 0; i < MAX_DIFF_DEPTH + 6; i += 1) {
      deepA = { nested: deepA };
      deepB = { nested: deepB };
    }
    const deepRes = computeJsonDiff(deepA, deepB);
    expect(deepRes.entries.length).toBeGreaterThan(0);
    expect(deepRes.changed).toBe(1);

    const bigBefore: Record<string, number> = {};
    const bigAfter: Record<string, number> = {};
    for (let i = 0; i < 60; i += 1) {
      bigBefore[`k${i}`] = i;
      bigAfter[`k${i}`] = i + 1;
    }
    const capped = computeJsonDiff(bigBefore, bigAfter, { maxEntries: 25 });
    expect(capped.entries).toHaveLength(25);
    expect(capped.truncated).toBe(true);
  });

  it('extracts before/after structures from standard audit metadata shapes', () => {
    const direct = extractAuditBeforeAfter({ before: { enabled: false }, after: { enabled: true } });
    expect(direct).toEqual({
      hasDiff: true,
      before: { enabled: false },
      after: { enabled: true },
      source: 'before_after',
    });

    const prevNext = extractAuditBeforeAfter({ previous: { role: 'viewer' }, next: { role: 'operator' } });
    expect(prevNext.hasDiff).toBe(true);
    expect(prevNext.before).toEqual({ role: 'viewer' });
    expect(prevNext.after).toEqual({ role: 'operator' });

    const changesMap = extractAuditBeforeAfter({
      changes: {
        threshold: { before: 80, after: 90 },
        severity: { old: 'warning', new: 'critical' },
      },
    });
    expect(changesMap).toEqual({
      hasDiff: true,
      before: { threshold: 80, severity: 'warning' },
      after: { threshold: 90, severity: 'critical' },
      source: 'changes',
    });

    expect(extractAuditBeforeAfter({ latency_ms: 42 }).hasDiff).toBe(false);
    expect(extractAuditBeforeAfter(null).hasDiff).toBe(false);
  });
});
