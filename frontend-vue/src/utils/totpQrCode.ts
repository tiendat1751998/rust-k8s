/**
 * Pure TypeScript ISO/IEC 18004 QR Code encoder (Byte Mode 0100, EC Level M, Versions 1..14).
 * Zero external dependencies, zero network calls — keeps TOTP otpauth:// secrets strictly in-browser.
 */

export const QR_QUIET_ZONE = 4;

export interface QrCodeMatrix {
  version: number;
  size: number;
  mask: number;
  modules: boolean[][];
  svgPath: string;
}

// [ecPerBlock, g1Blocks, g1DataCw, g2Blocks, g2DataCw] per ISO/IEC 18004 Table 9 (EC Level M)
type EcBlockSpec = readonly [number, number, number, number, number];
const EC_M_SPECS: readonly EcBlockSpec[] = [
  [0, 0, 0, 0, 0],
  [10, 1, 16, 0, 0], [16, 1, 28, 0, 0], [26, 1, 44, 0, 0], [18, 2, 32, 0, 0], [24, 2, 43, 0, 0],
  [16, 4, 27, 0, 0], [18, 4, 31, 0, 0], [22, 2, 38, 2, 39], [22, 3, 36, 2, 37], [26, 4, 43, 1, 44],
  [30, 1, 50, 4, 51], [22, 6, 36, 2, 37], [22, 8, 37, 1, 38], [24, 4, 40, 5, 41],
];

// Official ISO/IEC 18004 Table E.1 alignment pattern center coordinates (v1..v14)
const ALIGNMENT_CENTERS: readonly (readonly number[])[] = [
  [], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38],
  [6, 24, 42], [6, 26, 46], [6, 28, 50], [6, 30, 54], [6, 32, 58], [6, 34, 62], [6, 26, 46, 66],
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i += 1) {
  GF_EXP[i] = x;
  GF_EXP[i + 255] = x;
  GF_LOG[x] = i;
  x = (x << 1) ^ (x & 0x80 ? 0x11d : 0);
}

const gfMul = (a: number, b: number): number => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);

function rsComputeEc(data: Uint8Array, ecCount: number): Uint8Array {
  let gen = new Uint8Array([1]);
  for (let i = 0; i < ecCount; i += 1) {
    const next = new Uint8Array(gen.length + 1);
    for (let j = 0; j < gen.length; j += 1) {
      next[j] ^= gen[j];
      next[j + 1] ^= gfMul(gen[j], GF_EXP[i]);
    }
    gen = next;
  }
  const rem = new Uint8Array(data.length + ecCount);
  rem.set(data);
  for (let i = 0; i < data.length; i += 1) {
    const factor = rem[i];
    if (factor !== 0) {
      for (let j = 1; j < gen.length; j += 1) rem[i + j] ^= gfMul(gen[j], factor);
    }
  }
  return rem.slice(data.length);
}

function bchRemainder(shifted: number, poly: number, topBit: number): number {
  let rem = shifted;
  for (let i = 17; i >= topBit; i -= 1) {
    if ((rem >> i) & 1) rem ^= poly << (i - topBit);
  }
  return rem;
}

function encodeDataStream(payload: Uint8Array, version: number, totalDataCw: number): Uint8Array {
  const totalBits = totalDataCw * 8;
  const bits: number[] = [];
  const pushBits = (val: number, len: number): void => {
    for (let i = len - 1; i >= 0; i -= 1) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(payload.length, version <= 9 ? 8 : 16);
  for (const byte of payload) pushBits(byte, 8);
  const termLen = Math.min(4, totalBits - bits.length);
  for (let i = 0; i < termLen; i += 1) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const out = new Uint8Array(totalDataCw);
  const byteLen = bits.length / 8;
  for (let i = 0; i < byteLen; i += 1) {
    let b = 0;
    for (let k = 0; k < 8; k += 1) b = (b << 1) | bits[i * 8 + k];
    out[i] = b;
  }
  for (let i = byteLen; i < totalDataCw; i += 1) out[i] = (i - byteLen) % 2 === 0 ? 0xec : 0x11;
  return out;
}

function interleaveCodewords(data: Uint8Array, spec: EcBlockSpec): Uint8Array {
  const [ecPerBlock, g1Blocks, g1DataCw, g2Blocks, g2DataCw] = spec;
  const blocks: { data: Uint8Array; ec: Uint8Array }[] = [];
  let offset = 0;
  for (let i = 0; i < g1Blocks; i += 1) {
    const slice = data.slice(offset, offset + g1DataCw);
    offset += g1DataCw;
    blocks.push({ data: slice, ec: rsComputeEc(slice, ecPerBlock) });
  }
  for (let i = 0; i < g2Blocks; i += 1) {
    const slice = data.slice(offset, offset + g2DataCw);
    offset += g2DataCw;
    blocks.push({ data: slice, ec: rsComputeEc(slice, ecPerBlock) });
  }
  const result = new Uint8Array(data.length + blocks.length * ecPerBlock);
  let pos = 0;
  for (let col = 0; col < Math.max(g1DataCw, g2DataCw); col += 1) {
    for (const blk of blocks) {
      if (col < blk.data.length) result[pos++] = blk.data[col];
    }
  }
  for (let col = 0; col < ecPerBlock; col += 1) {
    for (const blk of blocks) result[pos++] = blk.ec[col];
  }
  return result;
}

function buildFunctionGrid(version: number, size: number): { modules: boolean[][]; isFunction: boolean[][] } {
  const modules = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunction = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const setFn = (r: number, c: number, dark: boolean): void => {
    isFunction[r][c] = true;
    modules[r][c] = dark;
  };

  for (const [fr, fc] of [[0, 0], [0, size - 7], [size - 7, 0]]) {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = fr + dr;
        const c = fc + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const sep = dr === -1 || dr === 7 || dc === -1 || dc === 7;
        setFn(r, c, !sep && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)));
      }
    }
  }
  for (let i = 8; i <= size - 9; i += 1) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }
  const centers = ALIGNMENT_CENTERS[version];
  for (const ar of centers) {
    for (const ac of centers) {
      if ((ar <= 8 && ac <= 8) || (ar <= 8 && ac >= size - 8) || (ar >= size - 8 && ac <= 8)) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          setFn(ar + dr, ac + dc, Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0));
        }
      }
    }
  }
  setFn(4 * version + 9, 8, true);

  for (let i = 0; i < 9; i += 1) {
    if (i !== 6) {
      isFunction[8][i] = true;
      isFunction[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i += 1) isFunction[8][size - 1 - i] = true;
  for (let i = 0; i < 7; i += 1) isFunction[size - 1 - i][8] = true;

  if (version >= 7) {
    const verBits = (version << 12) | bchRemainder(version << 12, 0x1f25, 12);
    for (let i = 0; i < 18; i += 1) {
      const dark = Boolean((verBits >> i) & 1);
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFn(a, b, dark);
      setFn(b, a, dark);
    }
  }
  return { modules, isFunction };
}

function placeCodewords(modules: boolean[][], isFunction: boolean[][], codewords: Uint8Array): void {
  const size = modules.length;
  const totalBits = codewords.length * 8;
  let bitIdx = 0;
  for (let rightCol = size - 1, upward = true; rightCol > 0; rightCol -= 2, upward = !upward) {
    if (rightCol === 6) rightCol -= 1;
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = rightCol - dx;
        if (isFunction[r][c]) continue;
        if (bitIdx < totalBits) modules[r][c] = Boolean((codewords[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1);
        bitIdx += 1;
      }
    }
  }
}

function writeFormatInfo(modules: boolean[][], mask: number): void {
  const size = modules.length;
  const data = (0b00 << 3) | mask;
  const bits = ((data << 10) | bchRemainder(data << 10, 0x537, 10)) ^ 0x5412;
  for (let i = 0; i <= 5; i += 1) modules[i][8] = Boolean((bits >> i) & 1);
  modules[7][8] = Boolean((bits >> 6) & 1);
  modules[8][8] = Boolean((bits >> 7) & 1);
  modules[8][7] = Boolean((bits >> 8) & 1);
  for (let i = 9; i < 15; i += 1) modules[8][14 - i] = Boolean((bits >> i) & 1);
  for (let i = 0; i < 8; i += 1) modules[8][size - 1 - i] = Boolean((bits >> i) & 1);
  for (let i = 8; i < 15; i += 1) modules[size - 15 + i][8] = Boolean((bits >> i) & 1);
}

const MASK_FNS: readonly ((r: number, c: number) => boolean)[] = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (_, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

function scorePenalty(m: boolean[][]): number {
  const size = m.length;
  let penalty = 0;
  let dark = 0;
  for (let r = 0; r < size; r += 1) {
    let rColor = m[r][0], rLen = 0, cColor = m[0][r], cLen = 0;
    for (let c = 0; c < size; c += 1) {
      if (m[r][c]) dark += 1;
      if (m[r][c] === rColor) rLen += 1;
      else { if (rLen >= 5) penalty += rLen - 2; rColor = m[r][c]; rLen = 1; }
      if (m[c][r] === cColor) cLen += 1;
      else { if (cLen >= 5) penalty += cLen - 2; cColor = m[c][r]; cLen = 1; }
    }
    if (rLen >= 5) penalty += rLen - 2;
    if (cLen >= 5) penalty += cLen - 2;
  }
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const v = m[r][c];
      if (v === m[r][c + 1] && v === m[r + 1][c] && v === m[r + 1][c + 1]) penalty += 3;
    }
  }
  for (let i = 0; i < size; i += 1) {
    const row = m[i];
    for (let s = 0; s <= size - 11; s += 1) {
      if (
        !row[s] && !row[s + 1] && !row[s + 2] && !row[s + 3] &&
        row[s + 4] && !row[s + 5] && row[s + 6] && row[s + 7] && row[s + 8] && !row[s + 9] && row[s + 10]
      ) penalty += 40;
      if (
        row[s] && !row[s + 1] && row[s + 2] && row[s + 3] && row[s + 4] && !row[s + 5] && row[s + 6] &&
        !row[s + 7] && !row[s + 8] && !row[s + 9] && !row[s + 10]
      ) penalty += 40;
      if (
        !m[s][i] && !m[s + 1][i] && !m[s + 2][i] && !m[s + 3][i] &&
        m[s + 4][i] && !m[s + 5][i] && m[s + 6][i] && m[s + 7][i] && m[s + 8][i] && !m[s + 9][i] && m[s + 10][i]
      ) penalty += 40;
      if (
        m[s][i] && !m[s + 1][i] && m[s + 2][i] && m[s + 3][i] && m[s + 4][i] && !m[s + 5][i] && m[s + 6][i] &&
        !m[s + 7][i] && !m[s + 8][i] && !m[s + 9][i] && !m[s + 10][i]
      ) penalty += 40;
    }
  }
  const total = size * size;
  return penalty + Math.floor(Math.abs(dark * 20 - total * 10) / total) * 10;
}

function buildSvgPath(modules: boolean[][]): string {
  const size = modules.length;
  const parts: string[] = [];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; ) {
      if (!modules[r][c]) { c += 1; continue; }
      let runLen = 1;
      while (c + runLen < size && modules[r][c + runLen]) runLen += 1;
      parts.push(`M${c + QR_QUIET_ZONE} ${r + QR_QUIET_ZONE}h${runLen}v1h-${runLen}Z`);
      c += runLen;
    }
  }
  return parts.join('');
}

export function encodeQrCode(text: string): QrCodeMatrix | null {
  const trimmed = text.trim();
  if (!trimmed) return null;

  const payload = new TextEncoder().encode(trimmed);
  let chosenVersion = 0;
  let totalDataCw = 0;
  for (let v = 1; v < EC_M_SPECS.length; v += 1) {
    const [, g1B, g1D, g2B, g2D] = EC_M_SPECS[v];
    const dataCw = g1B * g1D + g2B * g2D;
    if (4 + (v <= 9 ? 8 : 16) + payload.length * 8 <= dataCw * 8) {
      chosenVersion = v;
      totalDataCw = dataCw;
      break;
    }
  }
  if (chosenVersion === 0) return null;

  const dataBytes = encodeDataStream(payload, chosenVersion, totalDataCw);
  const codewords = interleaveCodewords(dataBytes, EC_M_SPECS[chosenVersion]);
  const size = 4 * chosenVersion + 17;
  const { modules: base, isFunction } = buildFunctionGrid(chosenVersion, size);
  placeCodewords(base, isFunction, codewords);

  let bestMask = 0;
  let bestPenalty = Number.POSITIVE_INFINITY;
  let bestModules = base;
  for (let mask = 0; mask < 8; mask += 1) {
    const fn = MASK_FNS[mask];
    const candidate = base.map((row, r) => row.map((val, c) => (!isFunction[r][c] && fn(r, c) ? !val : val)));
    writeFormatInfo(candidate, mask);
    const penalty = scorePenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  return {
    version: chosenVersion,
    size,
    mask: bestMask,
    modules: bestModules,
    svgPath: buildSvgPath(bestModules),
  };
}
