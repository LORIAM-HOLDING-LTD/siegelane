// Minimal DER (ASN.1) writer and reader: just what X.509 with ML-DSA needs.
import { fail } from './bytes.mjs';

const lengthBytes = (n) => {
  if (n < 0x80) return [n];
  if (n < 0x100) return [0x81, n];
  if (n < 0x10000) return [0x82, n >> 8, n & 0xff];
  if (n < 0x1000000) return [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff];
  return fail('der_too_large', 'Value too large for DER');
};

export const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
  return Buffer.concat([Buffer.from([tag, ...lengthBytes(body.length)]), body]);
};
export const seq = (...parts) => tlv(0x30, ...parts);
export const set = (...parts) => tlv(0x31, ...parts);
export const octets = (b) => tlv(0x04, b);
export const bits = (b, unused = 0) => tlv(0x03, [unused], b);
export const bool = (v) => tlv(0x01, [v ? 0xff : 0x00]);
export const utf8String = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
export const ia5 = (s) => tlv(0x16, Buffer.from(s, 'latin1'));
export const nul = () => tlv(0x05);
/** Context tag: constructed [n] by default, primitive when `primitive` is set. */
export const ctx = (n, body, primitive = false) => tlv((primitive ? 0x80 : 0xa0) | n, body);

export const int = (value) => {
  let b = typeof value === 'number' ? numberBytes(value) : Buffer.from(value);
  while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1);
  if (b.length === 0) b = Buffer.from([0]);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
};
const numberBytes = (n) => {
  if (!Number.isSafeInteger(n) || n < 0) fail('der_int', 'Only non-negative integers');
  const out = [];
  do {
    out.unshift(n & 0xff);
    n = Math.floor(n / 256);
  } while (n > 0);
  return Buffer.from(out);
};

export const oid = (dotted) => {
  const parts = dotted.split('.').map((p) => BigInt(p));
  const out = [Number(parts[0] * 40n + parts[1])];
  for (const part of parts.slice(2)) {
    const chunk = [Number(part & 127n)];
    let rest = part >> 7n;
    while (rest > 0n) {
      chunk.unshift(Number(rest & 127n) | 0x80);
      rest >>= 7n;
    }
    out.push(...chunk);
  }
  return tlv(0x06, out);
};

/** GeneralizedTime before 1950 or from 2050, UTCTime between: the X.509 rule. */
export const time = (date) => {
  const iso = date.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  const year = date.getUTCFullYear();
  return year >= 1950 && year < 2050 ? tlv(0x17, Buffer.from(`${iso.slice(2)}Z`)) : tlv(0x18, Buffer.from(`${iso}Z`));
};

/** Read one element at `offset`. Throws on anything that is not strict DER. */
export const read = (buffer, offset = 0) => {
  if (offset + 2 > buffer.length) fail('der_truncated', 'Truncated DER');
  const tag = buffer[offset];
  if ((tag & 0x1f) === 0x1f) fail('der_tag', 'Long-form tags are not supported');
  let length = buffer[offset + 1];
  let header = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 3) fail('der_length', 'Unsupported DER length');
    if (offset + 2 + count > buffer.length) fail('der_truncated', 'Truncated DER');
    length = 0;
    for (let i = 0; i < count; i++) length = (length << 8) | buffer[offset + 2 + i];
    if (length < 0x80 || (count > 1 && length < 1 << (8 * (count - 1)))) fail('der_length', 'Non-minimal DER length');
    header = 2 + count;
  }
  const start = offset + header;
  const end = start + length;
  if (end > buffer.length) fail('der_truncated', 'Truncated DER');
  return { tag, start, end, value: buffer.subarray(start, end), raw: buffer.subarray(offset, end) };
};

/** All elements inside a constructed value. */
export const children = (node) => {
  const out = [];
  let offset = 0;
  while (offset < node.value.length) {
    const child = read(node.value, offset);
    out.push(child);
    offset = child.end;
  }
  return out;
};

/** Read a whole buffer as exactly one element. */
export const parse = (buffer) => {
  const node = read(buffer, 0);
  if (node.end !== buffer.length) fail('der_trailing', 'Trailing bytes after DER value');
  return node;
};

export const oidText = (node) => {
  if (node.tag !== 0x06 || node.value.length === 0) fail('der_oid', 'Expected an object identifier');
  const out = [];
  let value = 0n;
  for (const byte of node.value) {
    value = (value << 7n) | BigInt(byte & 0x7f);
    if (!(byte & 0x80)) {
      out.push(value);
      value = 0n;
    }
  }
  const first = out[0] < 80n ? out[0] / 40n : 2n;
  return [first, out[0] - first * 40n, ...out.slice(1)].join('.');
};

export const readTime = (node) => {
  const text = node.value.toString('latin1');
  let m;
  if (node.tag === 0x17 && (m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text))) {
    const year = Number(m[1]) + (Number(m[1]) >= 50 ? 1900 : 2000);
    return new Date(Date.UTC(year, m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  }
  if (node.tag === 0x18 && (m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text))) {
    return new Date(Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  }
  return fail('der_time', 'Unsupported time value');
};

export const pem = (label, der) => `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

/** Every block of the given label in a PEM text, as DER buffers. */
export const unpem = (text, label) => {
  const out = [];
  const re = new RegExp(`-----BEGIN ${label}-----([A-Za-z0-9+/=\\s]+?)-----END ${label}-----`, 'g');
  let m;
  while ((m = re.exec(String(text)))) out.push(Buffer.from(m[1].replace(/\s+/g, ''), 'base64'));
  return out;
};
