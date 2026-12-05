#!/usr/bin/env python3
"""Honest WHIR prover for LeanPcs8288Verifier (pinned baseline) for an ARBITRARY depsHash.

The verifier's statement is: "the prover knows some multilinear f (committed by a root it
chooses itself) with f(0..0) = yPub0 and f(1,0..0) = yPub1", where yPub0/yPub1 are hashes of
depsHash. That holds for every depsHash, so this script produces an accepted proof for any
(depsHash, claimCount, profile) using the 2-term table f = yPub0*eq(0,.) + yPub1*eq(e0,.).

usage: forge.py DEPS_HASH_HEX CLAIM_COUNT PROFILE_ID OUT_HEX_FILE
"""
import sys, time
import numpy as np
from Crypto.Hash import keccak

P = 2130706433
ZETA = pow(3, (P - 1) // 16, P)
OMEGA = {7: 699882112, 11: 2000983452, 15: 1168510561, 16: 1848593786,
         18: 1816824389, 19: 339671193, 21: 1213133211, 22: 542991299}
INV16 = pow(16, P - 2, P)
PROFILES = {  # mu0, finalVars, powBits, queries, (omegaLog, depth) per round
    0: (12, 0, 16, [4, 3, 2], [(15, 11), (11, 7), (7, 3)]),
    1: (18, 6, 22, [36, 27, 22], [(21, 17), (18, 14), (15, 11)]),
    2: (18, 6, 22, [56, 45, 37], [(22, 18), (19, 15), (16, 12)]),
}

def k256(b):
    h = keccak.new(digest_bits=256); h.update(b); return h.digest()

# ---------- F_{p^5} = F_p[X]/(X^5 + X^2 - 1), elements are 5-tuples ----------
ZERO = (0, 0, 0, 0, 0); ONE = (1, 0, 0, 0, 0)
def fe(a): return (a % P, 0, 0, 0, 0)
def add(a, b): return tuple((x + y) % P for x, y in zip(a, b))
def sub(a, b): return tuple((x - y) % P for x, y in zip(a, b))
def mul(a, b):
    c = [0] * 9
    for i in range(5):
        for j in range(5):
            c[i + j] += a[i] * b[j]
    for k in range(8, 4, -1):          # X^k = X^(k-5) * (1 - X^2)
        v = c[k]; c[k] = 0
        c[k - 5] += v; c[k - 3] -= v
    return tuple(x % P for x in c[:5])
def pack(a): return sum(a[k] << (32 * k) for k in range(5))
def unpack(w): return tuple((w >> (32 * k)) & 0xffffffff for k in range(5))
def b20(a): return pack(a).to_bytes(20, 'big')
def sample(h):
    v = int.from_bytes(h, 'big'); m = (1 << 50) - 1
    return tuple(((v >> (50 * i)) & m) % P for i in range(5))
def powe(a, e):
    r = ONE
    while e:
        if e & 1: r = mul(r, a)
        a = mul(a, a); e >>= 1
    return r

class T:  # transcript mirroring the verifier
    def __init__(s, st): s.st = st
    def absorb(s, data): s.st = k256(s.st + data)
    def squeeze(s):
        h = k256(s.st + b'\x01'); s.st = k256(s.st + b'\x00'); return sample(h)
    def indices(s, count, mask):
        out = []
        while len(out) < count:
            h = int.from_bytes(k256(s.st + b'\x02'), 'big'); s.st = k256(s.st + b'\x00')
            for slot in range(16):
                if len(out) >= count: break
                c = (h >> (16 * slot)) & mask
                if c not in out: out.append(c)
        return out

# ---------- product-form multilinear terms: (coef, [(v0, v1) per variable]) ----------
def restrict(terms, alpha):  # bind the lowest remaining variable
    out = []
    for c, fs in terms:
        v0, v1 = fs[0]
        val = add(v0, mul(alpha, sub(v1, v0)))
        out.append((mul(c, val), fs[1:]))
    return out

def sumcheck_poly(fterms, wterms):
    """h(X) = sum_{b} f(X,b) w(X,b) as (c0, c1, c2)."""
    c0 = c1 = c2 = ZERO
    for cf, ff in fterms:
        for cw, wf in wterms:
            k = mul(cf, cw)
            for (a0, a1), (b0, b1) in zip(ff[1:], wf[1:]):
                k = mul(k, add(mul(a0, b0), mul(a1, b1)))
                if k == ZERO: break
            if k == ZERO: continue
            (u0, u1), (v0, v1) = ff[0], wf[0]
            du, dv = sub(u1, u0), sub(v1, v0)   # (u0 + du X)(v0 + dv X)
            c0 = add(c0, mul(k, mul(u0, v0)))
            c1 = add(c1, mul(k, add(mul(u0, dv), mul(du, v0))))
            c2 = add(c2, mul(k, mul(du, dv)))
    return c0, c1, c2

def kernel(z, n):  # sum_b z^{int b} eq(b, x): factors (1, z^(2^i))
    fs, zp = [], z
    for _ in range(n):
        fs.append((ONE, zp)); zp = mul(zp, zp)
    return fs

def eval_g(terms, x):  # univariate g(x) = sum_b f(b) x^{int b}, x in F_p or F_p5
    xe = x if isinstance(x, tuple) else fe(x)
    tot = ZERO
    for c, fs in terms:
        v, xp = c, xe
        for (a0, a1) in fs:
            v = mul(v, add(a0, mul(a1, xp)))
            if v == ZERO: break
            xp = mul(xp, xp)
        tot = add(tot, v)
    return tot

def codeword_leaves(terms, omega_log, depth):
    """All 2^depth leaves (16 F_p5 values each) as bytes; vectorised for <=1 non-trivial factor per term."""
    N = 1 << (omega_log)
    nco = 1 << depth
    om = OMEGA[omega_log]
    # point for coset q, slot m: omega^{bitrev(q,depth)} * zeta^{bitrev4(m)}
    q = np.arange(nco, dtype=np.int64)
    br = np.zeros(nco, dtype=np.int64)
    for i in range(depth):
        br |= ((q >> i) & 1) << (depth - 1 - i)
    # omega^k for k in [0, nco): table via repeated multiplication (vectorised doubling)
    pw = np.ones(nco, dtype=np.uint64); pw[1] = om if nco > 1 else 1
    filled = 2 if nco > 1 else 1
    while filled < nco:
        step = pw[filled - 1] * np.uint64(om) % np.uint64(P)  # omega^{filled}
        n = min(filled, nco - filled)
        pw[filled:filled + n] = (pw[:n] * step) % np.uint64(P)
        filled += n
    xb = pw[br]
    br4 = [int(format(m, '04b')[::-1], 2) for m in range(16)]
    zp = [pow(ZETA, e, P) for e in br4]
    pts = (xb[:, None] * np.array(zp, dtype=np.uint64)[None, :]) % np.uint64(P)  # (nco,16)
    vals = np.zeros((5, nco, 16), dtype=np.uint64)
    for c, fs in terms:
        const = c; varpart = []
        for i, (a0, a1) in enumerate(fs):
            if a1 == ZERO: const = mul(const, a0)
            else: varpart.append((i, a0, a1))
        if const == ZERO: continue
        if not varpart:
            for k in range(5): vals[k] = (vals[k] + np.uint64(const[k])) % np.uint64(P)
            continue
        assert len(varpart) == 1, "prover only supports one non-trivial factor per term"
        i, a0, a1 = varpart[0]
        xp = pts.copy()
        for _ in range(i): xp = (xp * xp) % np.uint64(P)
        A = mul(const, a0); B = mul(const, a1)
        for k in range(5):
            vals[k] = (vals[k] + np.uint64(A[k]) + np.uint64(B[k]) * xp) % np.uint64(P)
    # 20-byte big-endian: limb4..limb0, each 4 bytes big-endian
    arr = np.stack([vals[4], vals[3], vals[2], vals[1], vals[0]], axis=-1).astype('>u4')  # (nco,16,5)
    raw = arr.tobytes()
    return [raw[i * 320:(i + 1) * 320] for i in range(nco)]

def merkle(leaves):
    levels = [[k256(l) for l in leaves]]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        levels.append([k256(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)])
    return levels

def multiproof(levels, idxs):
    act = sorted(idxs); sibs = []
    for d in range(len(levels) - 1):
        out = []; i = 0
        while i < len(act):
            if i + 1 < len(act) and act[i + 1] >> 1 == act[i] >> 1:
                out.append(act[i] >> 1); i += 2
            else:
                sibs.append(levels[d][act[i] ^ 1]); out.append(act[i] >> 1); i += 1
        act = out
    return len(sibs).to_bytes(2, 'big') + b''.join(sibs)

def grind(st, bits):
    n = 0; lim = 1 << (256 - bits)
    while True:
        w = n.to_bytes(8, 'big')
        h = k256(st + w)
        if int.from_bytes(h, 'big') < lim: return w, h
        n += 1

def prove(deps: bytes, count: int, pid: int) -> bytes:
    mu, fvars, powbits, Q, rounds = PROFILES[pid]
    hdr = b'8288-pub0' + deps + count.to_bytes(4, 'big')
    y0 = sample(k256(hdr)); y1 = sample(k256(b'8288-pub1' + deps + count.to_bytes(4, 'big')))
    tr = T(k256(b'leanPCS-WHIR-KoalaBear5-v2' + bytes([pid]) + deps + count.to_bytes(4, 'big')))
    gpub = tr.squeeze()
    # witness: f = y0*eq(0,.) + y1*eq(e0,.)  (any table with f(0)=y0, f(e0)=y1 works)
    e0 = [(ONE, ZERO)] * mu; e1 = [(ZERO, ONE)] + [(ONE, ZERO)] * (mu - 1)
    f = [(y0, e0), (y1, e1)]
    w = [(ONE, e0), (gpub, e1)]
    out = bytearray()
    leaves = codeword_leaves(f, rounds[0][0], rounds[0][1]); levels = merkle(leaves)
    out += levels[-1][0]; tr.absorb(levels[-1][0])
    z0 = tr.squeeze(); g0 = tr.squeeze()
    yo = eval_g(f, z0); out += b20(yo); tr.absorb(b20(yo))
    w.append((g0, kernel(z0, mu)))
    claim = add(add(y0, mul(gpub, y1)), mul(g0, yo))
    for r in range(3):
        for s in range(4):
            c0, c1, c2 = sumcheck_poly(f, w)
            assert add(add(c0, c0), add(c1, c2)) == claim
            blob = b20(c0) + b20(c1) + b20(c2); out += blob; tr.absorb(blob)
            a = tr.squeeze()
            claim = add(c0, mul(a, add(c1, mul(a, c2))))
            f = restrict(f, a); w = restrict(w, a)
        nvars = mu - 4 * (r + 1)
        if r < 2:
            nleaves = codeword_leaves(f, rounds[r + 1][0], rounds[r + 1][1]); nlevels = merkle(nleaves)
            root = nlevels[-1][0]; out += root; tr.absorb(root)
            zn = tr.squeeze(); yn = eval_g(f, zn); out += b20(yn); tr.absorb(b20(yn))
        else:
            # final table f(b) for b in [0, 2^nvars)
            fin = []
            for b in range(1 << nvars):
                v = ZERO
                for c, fs in f:
                    t = c
                    for i, (a0, a1) in enumerate(fs):
                        t = mul(t, a1 if (b >> i) & 1 else a0)
                        if t == ZERO: break
                    v = add(v, t)
                fin.append(v)
            blob = b''.join(b20(v) for v in fin); out += blob; tr.absorb(blob)
        pw, h = grind(tr.st, powbits); out += pw; tr.st = h
        omlog, depth = rounds[r]
        idx = tr.indices(Q[r], (1 << depth) - 1)
        for qi in idx:
            out += leaves[qi]
        out += multiproof(levels, idx)
        if r < 2:
            # new constraints exactly as the verifier adds them: gn*OOD + sum gn^(q+2)*fold_q
            gn = tr.squeeze()
            w.append((gn, kernel(zn, nvars)))
            claim = add(claim, mul(gn, yn))
            gp = mul(gn, gn)
            for qi in idx:
                brq = int(format(qi, '0%db' % depth)[::-1], 2)
                npt = pow(pow(OMEGA[omlog], brq, P), 16, P)   # x^16, the folded point
                w.append((gp, kernel(fe(npt), nvars)))
                claim = add(claim, mul(gp, eval_g(f, npt)))    # = foldCoset4 of the opened leaves
                gp = mul(gp, gn)
            leaves, levels = nleaves, nlevels
    for s in range(fvars):
        c0, c1, c2 = sumcheck_poly(f, w)
        assert add(add(c0, c0), add(c1, c2)) == claim
        blob = b20(c0) + b20(c1) + b20(c2); out += blob; tr.absorb(blob)
        a = tr.squeeze(); claim = add(c0, mul(a, add(c1, mul(a, c2))))
        f = restrict(f, a); w = restrict(w, a)
    return bytes(out)

if __name__ == '__main__':
    deps = bytes.fromhex(sys.argv[1].removeprefix('0x')); cnt = int(sys.argv[2]); pid = int(sys.argv[3])
    t = time.time(); pr = prove(deps, cnt, pid)
    open(sys.argv[4], 'w').write(pr.hex())
    print(f'profile {pid}: proof {len(pr)} bytes in {time.time() - t:.1f}s')
