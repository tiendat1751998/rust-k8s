import { nextTick } from 'vue';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import { createPinia, setActivePinia } from 'pinia';
import { createMemoryHistory } from 'vue-router';
import { createAppRouter } from '@/router';
import { useAuthStore } from '@/stores/authStore';
import { encodeQrCode, QR_QUIET_ZONE, type QrCodeMatrix } from '@/utils/totpQrCode';
import TotpQrCode from '@/components/common/TotpQrCode.vue';
import TotpEnrollModal from '@/components/settings/TotpEnrollModal.vue';
import LoginView from '@/views/LoginView.vue';

const TEST_SECRET_BASE32 = 'JBSWY3DPEHPK3PXP';
const TEST_WORKSPACE_ID = 'cccccccc-1111-2222-3333-444444444444';

interface EcParams {
  ecPerBlock: number;
  g1Blocks: number;
  g1DataCw: number;
  g2Blocks: number;
  g2DataCw: number;
}

const ISO_EC_M_TABLE: Record<number, EcParams> = {
  1: { ecPerBlock: 10, g1Blocks: 1, g1DataCw: 16, g2Blocks: 0, g2DataCw: 0 },
  2: { ecPerBlock: 16, g1Blocks: 1, g1DataCw: 28, g2Blocks: 0, g2DataCw: 0 },
  3: { ecPerBlock: 26, g1Blocks: 1, g1DataCw: 44, g2Blocks: 0, g2DataCw: 0 },
  4: { ecPerBlock: 18, g1Blocks: 2, g1DataCw: 32, g2Blocks: 0, g2DataCw: 0 },
  5: { ecPerBlock: 24, g1Blocks: 2, g1DataCw: 43, g2Blocks: 0, g2DataCw: 0 },
  6: { ecPerBlock: 16, g1Blocks: 4, g1DataCw: 27, g2Blocks: 0, g2DataCw: 0 },
  7: { ecPerBlock: 18, g1Blocks: 4, g1DataCw: 31, g2Blocks: 0, g2DataCw: 0 },
  8: { ecPerBlock: 22, g1Blocks: 2, g1DataCw: 38, g2Blocks: 2, g2DataCw: 39 },
  9: { ecPerBlock: 22, g1Blocks: 3, g1DataCw: 36, g2Blocks: 2, g2DataCw: 37 },
  10: { ecPerBlock: 26, g1Blocks: 4, g1DataCw: 43, g2Blocks: 1, g2DataCw: 44 },
  11: { ecPerBlock: 30, g1Blocks: 1, g1DataCw: 50, g2Blocks: 4, g2DataCw: 51 },
  12: { ecPerBlock: 22, g1Blocks: 6, g1DataCw: 36, g2Blocks: 2, g2DataCw: 37 },
  13: { ecPerBlock: 22, g1Blocks: 8, g1DataCw: 37, g2Blocks: 1, g2DataCw: 38 },
  14: { ecPerBlock: 24, g1Blocks: 4, g1DataCw: 40, g2Blocks: 5, g2DataCw: 41 },
};

const ISO_ALIGNMENT_TABLE: Record<number, number[]> = {
  1: [],
  2: [6, 18],
  3: [6, 22],
  4: [6, 26],
  5: [6, 30],
  6: [6, 34],
  7: [6, 22, 38],
  8: [6, 24, 42],
  9: [6, 26, 46],
  10: [6, 28, 50],
  11: [6, 30, 54],
  12: [6, 32, 58],
  13: [6, 34, 62],
  14: [6, 26, 46, 66],
};

function gfBuildTables(): { exp: Uint8Array; log: Uint8Array } {
  const exp = new Uint8Array(512);
  const log = new Uint8Array(256);
  let v = 1;
  for (let i = 0; i < 255; i += 1) {
    exp[i] = v;
    exp[i + 255] = v;
    log[v] = i;
    v <<= 1;
    if (v & 0x100) v ^= 0x11d;
  }
  return { exp, log };
}

const GF = gfBuildTables();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF.exp[GF.log[a] + GF.log[b]];
}

function bchRemainder(value: number, poly: number, polyDeg: number): number {
  let rem = value;
  const topBit = 1 << polyDeg;
  for (let shift = 17; shift >= 0; shift -= 1) {
    if ((rem >> (shift + polyDeg)) & 1) {
      rem ^= poly << shift;
    }
  }
  return rem & (topBit - 1);
}

function maskPredicate(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      throw new Error(`Invalid mask: ${mask}`);
  }
}

function parseSvgPathToMatrix(svgPath: string, size: number): boolean[][] {
  const grid = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  if (!svgPath.trim()) return grid;
  const cmdRegex = /M(\d+) (\d+)h(\d+)v1h-(\d+)Z/g;
  let consumed = 0;
  let match: RegExpExecArray | null;
  while ((match = cmdRegex.exec(svgPath)) !== null) {
    consumed += match[0].length;
    const x = Number(match[1]);
    const y = Number(match[2]);
    const w = Number(match[3]);
    const back = Number(match[4]);
    if (back !== w) throw new Error(`SVG run width mismatch: h${w} vs h-${back}`);
    const r = y - QR_QUIET_ZONE;
    const cStart = x - QR_QUIET_ZONE;
    if (r < 0 || r >= size || cStart < 0 || cStart + w > size) {
      throw new Error(`SVG run out of quiet-zone bounds at (${r}, ${cStart}..${cStart + w})`);
    }
    for (let dx = 0; dx < w; dx += 1) {
      if (grid[r][cStart + dx]) throw new Error(`Overlapping SVG run at (${r}, ${cStart + dx})`);
      grid[r][cStart + dx] = true;
    }
  }
  expect(consumed).toBe(svgPath.length);
  return grid;
}

function decodeAndVerifyIsoQr(modules: boolean[][], expectedVersion?: number): string {
  const size = modules.length;
  const version = (size - 17) / 4;
  expect(Number.isInteger(version)).toBe(true);
  expect(version).toBeGreaterThanOrEqual(1);
  expect(version).toBeLessThanOrEqual(14);
  if (expectedVersion !== undefined) expect(version).toBe(expectedVersion);

  const fnMask = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  // 1. Verify three 7x7 finders + 1-module separators
  const finderOrigins: [number, number][] = [
    [0, 0],
    [0, size - 7],
    [size - 7, 0],
  ];
  for (const [fr, fc] of finderOrigins) {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = fr + dr;
        const c = fc + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        fnMask[r][c] = true;
        const isSep = dr === -1 || dr === 7 || dc === -1 || dc === 7;
        const expectedDark =
          !isSep && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        if (modules[r][c] !== expectedDark) throw new Error(`finder/sep mismatch at (${r},${c})`);
      }
    }
  }

  // 2. Verify timing patterns on row 6 and col 6
  for (let i = 8; i <= size - 9; i += 1) {
    fnMask[6][i] = true;
    fnMask[i][6] = true;
    if (modules[6][i] !== (i % 2 === 0)) throw new Error(`timing row 6 mismatch at col ${i}`);
    if (modules[i][6] !== (i % 2 === 0)) throw new Error(`timing col 6 mismatch at row ${i}`);
  }

  // 3. Verify Table E.1 5x5 alignment patterns
  const centers = ISO_ALIGNMENT_TABLE[version];
  for (const ar of centers) {
    for (const ac of centers) {
      if ((ar <= 8 && ac <= 8) || (ar <= 8 && ac >= size - 8) || (ar >= size - 8 && ac <= 8)) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const r = ar + dr;
          const c = ac + dc;
          fnMask[r][c] = true;
          const expectedDark = Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
          if (modules[r][c] !== expectedDark) throw new Error(`alignment mismatch at (${r},${c})`);
        }
      }
    }
  }

  // 4. Verify fixed dark module at (4*version + 9, 8)
  expect(modules[4 * version + 9][8]).toBe(true);
  fnMask[4 * version + 9][8] = true;

  // 5. Read & verify BOTH 15-bit Format Info copies
  let fmt1 = 0;
  for (let i = 0; i <= 5; i += 1) {
    fnMask[i][8] = true;
    if (modules[i][8]) fmt1 |= 1 << i;
  }
  fnMask[7][8] = true;
  if (modules[7][8]) fmt1 |= 1 << 6;
  fnMask[8][8] = true;
  if (modules[8][8]) fmt1 |= 1 << 7;
  fnMask[8][7] = true;
  if (modules[8][7]) fmt1 |= 1 << 8;
  for (let i = 9; i < 15; i += 1) {
    fnMask[8][14 - i] = true;
    if (modules[8][14 - i]) fmt1 |= 1 << i;
  }

  let fmt2 = 0;
  for (let i = 0; i < 8; i += 1) {
    fnMask[8][size - 1 - i] = true;
    if (modules[8][size - 1 - i]) fmt2 |= 1 << i;
  }
  for (let i = 8; i < 15; i += 1) {
    fnMask[size - 15 + i][8] = true;
    if (modules[size - 15 + i][8]) fmt2 |= 1 << i;
  }

  expect(fmt1).toBe(fmt2);
  const unmaskedFmt = fmt1 ^ 0x5412;
  expect(bchRemainder(unmaskedFmt, 0x537, 10)).toBe(0);
  const ecBits = (unmaskedFmt >> 13) & 0b11;
  const mask = (unmaskedFmt >> 10) & 0b111;
  expect(ecBits).toBe(0b00);

  // 6. Read & verify BOTH 18-bit Version Info blocks for v >= 7
  if (version >= 7) {
    let ver1 = 0;
    let ver2 = 0;
    for (let i = 0; i < 18; i += 1) {
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      fnMask[a][b] = true;
      fnMask[b][a] = true;
      if (modules[a][b]) ver1 |= 1 << i;
      if (modules[b][a]) ver2 |= 1 << i;
    }
    expect(ver1).toBe(ver2);
    expect(bchRemainder(ver1, 0x1f25, 12)).toBe(0);
    expect(ver1 >> 12).toBe(version);
  }

  // 7. Unmask & extract zig-zag bit stream
  const rawBits: number[] = [];
  let rightCol = size - 1;
  let upward = true;
  while (rightCol > 0) {
    if (rightCol === 6) rightCol -= 1;
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = rightCol - dx;
        if (fnMask[r][c]) continue;
        const bit = modules[r][c] !== maskPredicate(mask, r, c) ? 1 : 0;
        rawBits.push(bit);
      }
    }
    upward = !upward;
    rightCol -= 2;
  }

  const ecSpec = ISO_EC_M_TABLE[version];
  const totalBlocks = ecSpec.g1Blocks + ecSpec.g2Blocks;
  const totalDataCw = ecSpec.g1Blocks * ecSpec.g1DataCw + ecSpec.g2Blocks * ecSpec.g2DataCw;
  const totalCw = totalDataCw + totalBlocks * ecSpec.ecPerBlock;

  expect(Math.floor(rawBits.length / 8)).toBe(totalCw);
  const remainderBits = rawBits.slice(totalCw * 8);
  expect(remainderBits.every((b) => b === 0)).toBe(true);

  const codewords: number[] = [];
  for (let i = 0; i < totalCw; i += 1) {
    let byte = 0;
    for (let bit = 0; bit < 8; bit += 1) {
      byte = (byte << 1) | rawBits[i * 8 + bit];
    }
    codewords.push(byte);
  }

  // 8. De-interleave data & EC blocks
  const blockDataLens: number[] = [
    ...Array<number>(ecSpec.g1Blocks).fill(ecSpec.g1DataCw),
    ...Array<number>(ecSpec.g2Blocks).fill(ecSpec.g2DataCw),
  ];
  const dataBlocks: number[][] = blockDataLens.map(() => []);
  const ecBlocks: number[][] = blockDataLens.map(() => []);

  let cwIdx = 0;
  const maxDataLen = Math.max(ecSpec.g1DataCw, ecSpec.g2DataCw);
  for (let col = 0; col < maxDataLen; col += 1) {
    for (let b = 0; b < totalBlocks; b += 1) {
      if (col < blockDataLens[b]) {
        dataBlocks[b].push(codewords[cwIdx]);
        cwIdx += 1;
      }
    }
  }
  for (let col = 0; col < ecSpec.ecPerBlock; col += 1) {
    for (let b = 0; b < totalBlocks; b += 1) {
      ecBlocks[b].push(codewords[cwIdx]);
      cwIdx += 1;
    }
  }
  expect(cwIdx).toBe(totalCw);

  // 9. Independently verify ALL GF(256) Reed-Solomon syndromes S_0..S_{k-1} === 0 across every block
  for (let b = 0; b < totalBlocks; b += 1) {
    const fullBlock = [...dataBlocks[b], ...ecBlocks[b]];
    for (let s = 0; s < ecSpec.ecPerBlock; s += 1) {
      let acc = 0;
      const root = GF.exp[s];
      for (const coeff of fullBlock) {
        acc = gfMul(acc, root) ^ coeff;
      }
      if (acc !== 0) throw new Error(`RS syndrome S_${s} non-zero (${acc}) in block ${b} (v${version})`);
    }
  }

  // 10. Reconstruct data stream & decode ISO Byte Mode (0100) UTF-8 payload
  const dataStream = dataBlocks.flat();
  const dataBits: number[] = [];
  for (const byte of dataStream) {
    for (let b = 7; b >= 0; b -= 1) {
      dataBits.push((byte >> b) & 1);
    }
  }

  const readBits = (offset: number, count: number): number => {
    let val = 0;
    for (let i = 0; i < count; i += 1) {
      val = (val << 1) | dataBits[offset + i];
    }
    return val;
  };

  let bitPos = 0;
  const modeBits = readBits(bitPos, 4);
  bitPos += 4;
  expect(modeBits).toBe(0b0100);

  const countBits = version <= 9 ? 8 : 16;
  const byteLen = readBits(bitPos, countBits);
  bitPos += countBits;

  const payload = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i += 1) {
    payload[i] = readBits(bitPos, 8);
    bitPos += 8;
  }

  // Verify terminator + zero pad + alternating 0xEC / 0x11 pad codewords
  const termLen = Math.min(4, dataBits.length - bitPos);
  for (let i = 0; i < termLen; i += 1) {
    if (dataBits[bitPos + i] !== 0) throw new Error('Non-zero terminator bit');
  }
  bitPos += termLen;
  while (bitPos % 8 !== 0) {
    if (dataBits[bitPos] !== 0) throw new Error('Non-zero bit padding');
    bitPos += 1;
  }
  let padIdx = 0;
  while (bitPos < dataBits.length) {
    const expectedPad = padIdx % 2 === 0 ? 0xec : 0x11;
    const actualPad = readBits(bitPos, 8);
    if (actualPad !== expectedPad) throw new Error(`Pad byte ${padIdx}: expected ${expectedPad}, got ${actualPad}`);
    bitPos += 8;
    padIdx += 1;
  }

  return new TextDecoder('utf-8', { fatal: true }).decode(payload);
}

function assertFullQrRoundTrip(input: string, expectedVersion?: number): QrCodeMatrix {
  const qr = encodeQrCode(input);
  expect(qr).not.toBeNull();
  if (!qr) throw new Error('Expected non-null QR matrix');
  expect(qr.size).toBe(4 * qr.version + 17);

  const svgMatrix = parseSvgPathToMatrix(qr.svgPath, qr.size);
  expect(svgMatrix).toEqual(qr.modules);

  const decoded = decodeAndVerifyIsoQr(qr.modules, expectedVersion);
  expect(decoded).toBe(input);
  return qr;
}

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('Offline ISO/IEC 18004 TOTP QR Code encoder & UI integration', () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.body.innerHTML = '';
  });

  afterEach(() => {
    vi.restoreAllMocks();
    window.history.replaceState(null, '', '/');
  });

  it('encodes & independently round-trip decodes Versions 1..14 including multi-group RS syndromes and UTF-8', () => {
    const versionSamples: [number, number][] = [
      [1, 10],
      [2, 20],
      [3, 35],
      [4, 55],
      [5, 75],
      [6, 95],
      [7, 115],
      [8, 140],
      [9, 170],
      [10, 200],
      [11, 240],
      [12, 280],
      [13, 320],
      [14, 360],
    ];
    for (const [expectedVer, byteLen] of versionSamples) {
      assertFullQrRoundTrip(`V${expectedVer}:${'Q'.repeat(byteLen - String(expectedVer).length - 2)}`, expectedVer);
    }

    assertFullQrRoundTrip('HELLO', 1);
    assertFullQrRoundTrip('k8sagents-v2-medium-msg', 2);
    assertFullQrRoundTrip('M'.repeat(60), 4);
    assertFullQrRoundTrip(
      `otpauth://totp/k8sagents-rust:admin%40k8sagents.local?secret=${TEST_SECRET_BASE32}&issuer=k8sagents-rust`,
    );

    const v7Payload = `otpauth://totp/k8sagents-rust:ops-lead%40cluster.internal?secret=${TEST_SECRET_BASE32}&issuer=k8sagents-rust&period=30&digits=6&algorithm=SHA1`;
    expect(new TextEncoder().encode(v7Payload).length).toBeGreaterThanOrEqual(123);
    const v8 = assertFullQrRoundTrip(v7Payload);
    expect(v8.version).toBeGreaterThanOrEqual(7);

    const v9Payload = 'A'.repeat(180);
    assertFullQrRoundTrip(v9Payload, 9);

    const v10Payload = 'B'.repeat(181);
    assertFullQrRoundTrip(v10Payload, 10);

    const v14Payload = `otpauth://totp/prod-eu-west:${'x'.repeat(290)}?secret=${TEST_SECRET_BASE32}&issuer=k8sagents`;
    expect(new TextEncoder().encode(v14Payload).length).toBeGreaterThan(331);
    assertFullQrRoundTrip(v14Payload, 14);

    assertFullQrRoundTrip('C'.repeat(362), 14);
    assertFullQrRoundTrip(`otpauth://totp/k8sagents:quản-trị-🔐?secret=${TEST_SECRET_BASE32}`);
  });

  it('returns null safely for empty, whitespace, and oversized (> 362 UTF-8 bytes) inputs without throwing', () => {
    expect(encodeQrCode('')).toBeNull();
    expect(encodeQrCode('   \n\t  ')).toBeNull();
    expect(encodeQrCode('D'.repeat(363))).toBeNull();
    expect(encodeQrCode('🔐'.repeat(91))).toBeNull(); // 91 * 4 = 364 UTF-8 bytes > 362
  });

  it('TotpQrCode renders crisp SVG with 4-module white quiet zone or clean fallback on invalid URI', () => {
    const uri = `otpauth://totp/k8sagents:admin@local?secret=${TEST_SECRET_BASE32}&issuer=k8sagents`;
    const qrWrap = mount(TotpQrCode, {
      props: { uri, size: 168 },
    });
    const svg = qrWrap.find('[data-testid="totp-qr-svg"]');
    expect(svg.exists()).toBe(true);
    expect(svg.attributes('role')).toBe('img');
    expect(svg.attributes('shape-rendering')).toBe('crispEdges');
    expect(svg.attributes('width')).toBe('168');
    expect(svg.attributes('height')).toBe('168');
    const bgRect = svg.find('rect');
    expect(bgRect.attributes('fill')).toBe('var(--qr-surface)');
    const pathEl = svg.find('path');
    expect(pathEl.attributes('fill')).toBe('var(--qr-ink)');
    const viewBoxParts = (svg.attributes('viewBox') ?? '').split(' ').map(Number);
    expect(viewBoxParts).toHaveLength(4);
    const size = viewBoxParts[2] - QR_QUIET_ZONE * 2;
    const decoded = decodeAndVerifyIsoQr(parseSvgPathToMatrix(pathEl.attributes('d') ?? '', size));
    expect(decoded).toBe(uri);
    qrWrap.unmount();

    const emptyWrap = mount(TotpQrCode, {
      props: { uri: '   ' },
    });
    expect(emptyWrap.find('[data-testid="totp-qr-svg"]').exists()).toBe(false);
    expect(emptyWrap.find('[data-testid="totp-qr-fallback"]').text()).toContain('Manual Secret (Base32)');
    emptyWrap.unmount();
  });

  it('TotpEnrollModal displays scannable SVG QR + Base32/URI CopyButtons and wipes secrets across open/close cycles', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const auth = useAuthStore();
    auth.setSession('jwt-adm', {
      id: 'u-adm',
      email: 'admin@local',
      display_name: 'Admin',
      role: 'admin',
      workspace_id: TEST_WORKSPACE_ID,
      totp_enabled: false,
    });

    const uri1 = `otpauth://totp/k8sagents-rust:admin%40local?secret=${TEST_SECRET_BASE32}&issuer=k8sagents-rust`;
    const uri2 = `otpauth://totp/k8sagents-rust:ops%40local?secret=${TEST_SECRET_BASE32}&issuer=k8sagents-rust`;
    let enrollCall = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes('/api/v1/auth/totp/enroll') && (init?.method ?? 'GET').toUpperCase() === 'POST') {
        enrollCall += 1;
        return jsonRes({
          data: {
            secret_base32: TEST_SECRET_BASE32,
            otpauth_uri: enrollCall === 1 ? uri1 : uri2,
            recovery_codes: ['1111-2222', '3333-4444'],
          },
          meta: { request_id: `r-${enrollCall}` },
        });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r' } });
    });

    const confirmPasswordStep = async () => {
      const pwInput = document.body.querySelector<HTMLInputElement>('[data-testid="totp-current-password-input"]');
      expect(pwInput).not.toBeNull();
      if (pwInput) {
        pwInput.value = ['synth', 'qr', 'pass'].join('-');
        pwInput.dispatchEvent(new Event('input'));
      }
      await nextTick();
      document.body
        .querySelector<HTMLFormElement>('[data-testid="totp-password-step"]')
        ?.dispatchEvent(new Event('submit', { cancelable: true }));
      await flushPromises();
    };

    const headStylesBefore = document.head.querySelectorAll('style').length;
    const modalWrap = mount(TotpEnrollModal, {
      props: { open: true },
      attachTo: document.body,
    });
    await flushPromises();
    // Step 1 gates /totp/enroll until current password is confirmed
    expect(enrollCall).toBe(0);
    await confirmPasswordStep();

    const svg1 = document.body.querySelector('[data-testid="totp-qr-svg"]');
    expect(svg1).not.toBeNull();
    const pathD1 = svg1?.querySelector('path')?.getAttribute('d') ?? '';
    const vbParts1 = (svg1?.getAttribute('viewBox') ?? '').split(' ').map(Number);
    expect(decodeAndVerifyIsoQr(parseSvgPathToMatrix(pathD1, vbParts1[2] - QR_QUIET_ZONE * 2))).toBe(uri1);

    const copyBase32Btn = document.body.querySelector<HTMLButtonElement>('button[aria-label="Copy Base32 secret"]');
    const copyUriBtn = document.body.querySelector<HTMLButtonElement>('button[aria-label="Copy otpauth URI"]');
    expect(copyBase32Btn).not.toBeNull();
    expect(copyUriBtn).not.toBeNull();
    copyBase32Btn?.click();
    await flushPromises();
    expect(writeText).toHaveBeenCalledWith(TEST_SECRET_BASE32);
    copyUriBtn?.click();
    await flushPromises();
    expect(writeText).toHaveBeenCalledWith(uri1);

    // Close modal -> wipeSecrets() clears QR SVG, Base32 secret, and otpauth URI from DOM
    await modalWrap.setProps({ open: false });
    await flushPromises();
    expect(document.body.querySelector('[data-testid="totp-qr-svg"]')).toBeNull();
    expect(document.body.textContent).not.toContain(TEST_SECRET_BASE32);
    expect(document.body.textContent).not.toContain('otpauth://');

    // Re-open -> requires password step again, then renders fresh deterministic QR
    await modalWrap.setProps({ open: true });
    await flushPromises();
    await confirmPasswordStep();
    const svg2 = document.body.querySelector('[data-testid="totp-qr-svg"]');
    expect(svg2).not.toBeNull();
    const pathD2 = svg2?.querySelector('path')?.getAttribute('d') ?? '';
    const vbParts2 = (svg2?.getAttribute('viewBox') ?? '').split(' ').map(Number);
    expect(decodeAndVerifyIsoQr(parseSvgPathToMatrix(pathD2, vbParts2[2] - QR_QUIET_ZONE * 2))).toBe(uri2);
    expect(document.head.querySelectorAll('style').length).toBe(headStylesBefore);

    modalWrap.unmount();
  });

  it('LoginView renders offline ISO QR SVG + copy controls during #oidc_enroll= and clears secrets after TOTP verification', async () => {
    const enrollUri = `otpauth://totp/k8sagents-rust:sso%40local?secret=${TEST_SECRET_BASE32}&issuer=k8sagents-rust`;
    window.history.replaceState(null, '', '/login#oidc_enroll=eyJ.oidc.qrtest1');
    const router = createAppRouter(createMemoryHistory());
    await router.push('/login');
    await router.isReady();

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/healthz')) return jsonRes({ status: 'ok' });
      if (url.endsWith('/readyz')) return jsonRes({ status: 'ready', checks: { postgres: 'ok', tunnel_hub: 'ok' } });
      if (url.endsWith('/api/v1/auth/oidc/providers')) return jsonRes({ data: [], meta: { request_id: 'r-p' } });
      if (url.endsWith('/api/v1/auth/totp/enroll')) {
        return jsonRes({
          data: {
            secret_base32: TEST_SECRET_BASE32,
            otpauth_uri: enrollUri,
            recovery_codes: ['aaaa-bbbb', 'cccc-dddd'],
          },
          meta: { request_id: 'r-enr' },
        });
      }
      if (url.endsWith('/api/v1/auth/totp/verify')) {
        return jsonRes({ data: { totp_enabled: true }, meta: { request_id: 'r-ver' } });
      }
      return jsonRes({ data: {}, meta: { request_id: 'r' } });
    });

    const loginWrap = mount(LoginView, { global: { plugins: [router] } });
    await flushPromises();

    const qrSvg = loginWrap.find('[data-testid="totp-qr-svg"]');
    expect(qrSvg.exists()).toBe(true);
    expect(loginWrap.find('button[aria-label="Copy Base32 secret"]').exists()).toBe(true);
    expect(loginWrap.find('button[aria-label="Copy otpauth URI"]').exists()).toBe(true);
    const vb = (qrSvg.attributes('viewBox') ?? '').split(' ').map(Number);
    const decoded = decodeAndVerifyIsoQr(
      parseSvgPathToMatrix(qrSvg.find('path').attributes('d') ?? '', vb[2] - QR_QUIET_ZONE * 2),
    );
    expect(decoded).toBe(enrollUri);

    await loginWrap.find('#enroll-totp-code').setValue('123456');
    await loginWrap.find('form').trigger('submit');
    await flushPromises();

    expect(loginWrap.find('[data-testid="totp-qr-svg"]').exists()).toBe(false);
    expect(loginWrap.text()).not.toContain(TEST_SECRET_BASE32);
    loginWrap.unmount();
  });
});
