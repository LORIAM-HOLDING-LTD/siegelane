// Append-only transparency log: a Merkle tree as in RFC 6962 (Certificate
// Transparency). Every validator keeps one. Nothing can be removed or changed
// without the root hash changing, and anyone can check that an entry is in the
// log (inclusion proof) and that a newer log extends an older one
// (consistency proof).
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { buf, canonical, concat, equal, fail, hex, sha256, utf8 } from './bytes.mjs';

export const leafHash = (entry) => sha256([0x00], buf(entry));
const nodeHash = (left, right) => sha256([0x01], left, right);
const EMPTY = sha256(Buffer.alloc(0));

// Largest power of two strictly less than n (n > 1).
const split = (n) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

export class MerkleLog {
  /** @param {string|null} path JSON-lines file; null keeps the log in memory. */
  constructor(path = null) {
    this.path = path;
    this.entries = [];
    this.leaves = [];
    this.cache = new Map();
    if (path && existsSync(path)) {
      for (const line of readFileSync(path, 'utf8').split('\n')) {
        if (!line) continue;
        this.entries.push(line);
        this.leaves.push(leafHash(utf8(line)));
      }
    }
  }

  get size() {
    return this.leaves.length;
  }

  /** Append one entry (an object); returns its index. */
  append(entry) {
    const line = canonical(entry);
    if (this.path) {
      mkdirSync(dirname(this.path), { recursive: true });
      appendFileSync(this.path, `${line}\n`);
    }
    this.entries.push(line);
    this.leaves.push(leafHash(utf8(line)));
    return this.leaves.length - 1;
  }

  entry(index) {
    return index >= 0 && index < this.entries.length ? JSON.parse(this.entries[index]) : null;
  }

  // Hash of leaves [start, start + count). Full power-of-two subtrees never change, so they are cached.
  subtree(start, count) {
    if (count === 0) return EMPTY;
    if (count === 1) return this.leaves[start];
    const cacheable = (count & (count - 1)) === 0 && start % count === 0;
    const key = `${start}:${count}`;
    if (cacheable && this.cache.has(key)) return this.cache.get(key);
    const k = split(count);
    const h = nodeHash(this.subtree(start, k), this.subtree(start + k, count - k));
    if (cacheable) this.cache.set(key, h);
    return h;
  }

  root(size = this.size) {
    if (size < 0 || size > this.size) fail('bad_size', 'No such tree size');
    return this.subtree(0, size);
  }

  /** Audit path for leaf `index` in the tree of `size` leaves. */
  inclusion(index, size = this.size) {
    if (size > this.size || index < 0 || index >= size) fail('bad_index', 'No such entry');
    const path = (start, count, m) => {
      if (count === 1) return [];
      const k = split(count);
      return m < k ? [...path(start, k, m), this.subtree(start + k, count - k)] : [...path(start + k, count - k, m - k), this.subtree(start, k)];
    };
    return path(0, size, index).map(hex);
  }

  /** Proof that the tree of `second` leaves extends the tree of `first` leaves. */
  consistency(first, second = this.size) {
    if (first < 1 || first > second || second > this.size) fail('bad_size', 'No such tree sizes');
    const proof = (start, count, m, whole) => {
      if (m === count) return whole ? [] : [this.subtree(start, count)];
      const k = split(count);
      return m <= k ? [...proof(start, k, m, whole), this.subtree(start + k, count - k)] : [...proof(start + k, count - k, m - k, false), this.subtree(start, k)];
    };
    return proof(0, second, first, true).map(hex);
  }
}

/** Recompute the root from a leaf and its audit path (RFC 9162, 2.1.3.2). */
export const verifyInclusion = ({ leaf, index, size, proof, root }) => {
  try {
    if (index < 0 || index >= size) return false;
    let fn = index;
    let sn = size - 1;
    let r = buf(leaf);
    for (const step of proof) {
      const p = Buffer.from(step, 'hex');
      if (sn === 0) return false;
      if (fn % 2 === 1 || fn === sn) {
        r = nodeHash(p, r);
        while (fn % 2 === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        r = nodeHash(r, p);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && equal(r, Buffer.from(root, 'hex'));
  } catch {
    return false;
  }
};

/** Check that `secondRoot` (size `second`) extends `firstRoot` (size `first`) (RFC 9162, 2.1.4.2). */
export const verifyConsistency = ({ first, second, firstRoot, secondRoot, proof }) => {
  try {
    if (first < 1 || first > second) return false;
    const a = Buffer.from(firstRoot, 'hex');
    const b = Buffer.from(secondRoot, 'hex');
    if (first === second) return proof.length === 0 && equal(a, b);
    let path = proof.map((p) => Buffer.from(p, 'hex'));
    if ((first & (first - 1)) === 0) path = [a, ...path];
    if (!path.length) return false;
    let fn = first - 1;
    let sn = second - 1;
    while (fn % 2 === 1) {
      fn >>= 1;
      sn >>= 1;
    }
    let fr = path[0];
    let sr = path[0];
    for (const c of path.slice(1)) {
      if (sn === 0) return false;
      if (fn % 2 === 1 || fn === sn) {
        fr = nodeHash(c, fr);
        sr = nodeHash(c, sr);
        while (fn % 2 === 0 && fn !== 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        sr = nodeHash(sr, c);
      }
      fn >>= 1;
      sn >>= 1;
    }
    return sn === 0 && equal(fr, a) && equal(sr, b);
  } catch {
    return false;
  }
};

export { concat };
