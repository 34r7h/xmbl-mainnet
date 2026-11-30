// REMOTE ATTESTATION: AMD SEV-SNP report verification, and key release only to an attested key.
//
// What this checks for a SEV-SNP envelope { type:'sev-snp', report, vcek, ask, ark }:
//   1. The certificate chain ARK → ASK → VCEK: each signature, each issuer link and each validity window. The
//      ARK must be one the deployment PINNED (`trustedArks`: PEMs or SHA-256 fingerprints of AMD's per-product
//      root, fetched once from https://kdsintf.amd.com/vcek/v1/<Milan|Genoa|…>/cert_chain and checked out of
//      band). There is NO built-in trust anchor: with none pinned, nothing attests.
//   2. The report's ECDSA P-384/SHA-384 signature under the VCEK key.
//   3. The VCEK's AMD TCB extensions (bootloader, TEE, SNP, microcode) equal the report's reported_tcb, and the
//      VCEK's hwID equals the report's chip_id, so a report cannot claim a TCB its signing key was not issued for.
//   4. Policy: the launch MEASUREMENT is in the allowlist (required, non-empty), the guest policy's DEBUG bit is
//      clear unless allowed, VMPL and minimum TCB if given.
//   5. Binding: REPORT_DATA equals SHA-512("xmbl-snp-v1|" + bind), where `bind` is what the caller needs tied to
//      the VM — a fresh nonce and the public key the VM will receive secrets under. SNP reports carry no
//      timestamp; freshness is the caller's nonce.
//
// Every failure answers { attested:false, reason } — it never throws past the verifier and never defaults open.
// Intel TDX quotes are NOT verified here yet: a 'tdx' envelope answers attested:false, reason 'tdx-unsupported'.
//
// ⛔ AUDIT: this file decides who receives a box's key. It is unaudited, and is listed in MAINNET-GATES.md.
import { X509Certificate, createHash, verify as cverify, generateKeyPairSync, createPublicKey, createPrivateKey,
  diffieHellman, hkdfSync, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';

export const SNP_REPORT_SIZE = 0x4A0;    // 1184 bytes
export const SNP_SIGNED_LEN = 0x2A0;     // the signature covers bytes [0, 0x2A0)
const OID_TCB = { bootloader: '1.3.6.1.4.1.3704.1.3.1', tee: '1.3.6.1.4.1.3704.1.3.2', snp: '1.3.6.1.4.1.3704.1.3.3', microcode: '1.3.6.1.4.1.3704.1.3.8' };
const OID_HWID = '1.3.6.1.4.1.3704.1.4';
const POLICY_DEBUG_BIT = 19n;

/** REPORT_DATA a verifier expects for `bind`: SHA-512("xmbl-snp-v1|" + bind), 64 bytes. */
export function snpReportData(bind) {
  return createHash('sha512').update('xmbl-snp-v1|').update(String(bind)).digest();
}

const u32 = (b, o) => b.readUInt32LE(o);
const u64 = (b, o) => b.readBigUInt64LE(o);
const tcbOf = (v) => ({ bootloader: Number(v & 0xffn), tee: Number((v >> 8n) & 0xffn), snp: Number((v >> 48n) & 0xffn), microcode: Number((v >> 56n) & 0xffn) });

/** Parse a SEV-SNP ATTESTATION_REPORT (AMD SEV-SNP ABI, Table "ATTESTATION_REPORT Structure"). */
export function parseSnpReport(buf) {
  const b = Buffer.from(buf);
  if (b.length < SNP_REPORT_SIZE) throw new Error(`report is ${b.length} bytes, need ${SNP_REPORT_SIZE}`);
  const le48 = (o) => Buffer.from(b.subarray(o, o + 48)).reverse(); // r and s are little-endian, zero-padded to 72
  return {
    version: u32(b, 0x00), guestSvn: u32(b, 0x04), policy: u64(b, 0x08), vmpl: u32(b, 0x30),
    signatureAlgo: u32(b, 0x34), currentTcb: tcbOf(u64(b, 0x38)), platformInfo: u64(b, 0x40),
    flags: u32(b, 0x48), signingKey: (u32(b, 0x48) >> 2) & 0x7, maskChipId: !!(u32(b, 0x48) & 2),
    reportData: b.subarray(0x50, 0x90), measurement: b.subarray(0x90, 0xC0), hostData: b.subarray(0xC0, 0xE0),
    idKeyDigest: b.subarray(0xE0, 0x110), reportId: b.subarray(0x140, 0x160),
    reportedTcb: tcbOf(u64(b, 0x180)), chipId: b.subarray(0x1A0, 0x1E0),
    signed: b.subarray(0, SNP_SIGNED_LEN), signature: Buffer.concat([le48(0x2A0), le48(0x2A0 + 72)]),
  };
}

// ── minimal DER walk: enough to read AMD's VCEK extensions without a dependency ──
function tlv(b, o) {
  const tag = b[o]; let len = b[o + 1]; let p = o + 2;
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[p + i]; p += n; }
  return { tag, start: p, end: p + len };
}
function oidStr(b) {
  const out = [Math.floor(b[0] / 40), b[0] % 40]; let v = 0;
  for (let i = 1; i < b.length; i++) { v = v * 128 + (b[i] & 0x7f); if (!(b[i] & 0x80)) { out.push(v); v = 0; } }
  return out.join('.');
}
function extensions(der) {
  const found = new Map();
  const walk = (s, e) => {
    for (let o = s; o < e;) {
      const t = tlv(der, o);
      if (t.end > e) return;
      if (t.tag === 0x30 || t.tag === 0x31 || (t.tag & 0xe0) === 0xa0) {
        const first = tlv(der, t.start);
        if (t.tag === 0x30 && first.tag === 0x06) {
          const kids = []; for (let q = t.start; q < t.end;) { const k = tlv(der, q); kids.push(k); q = k.end; }
          const val = kids[kids.length - 1];
          if (kids.length >= 2 && val.tag === 0x04) found.set(oidStr(der.subarray(first.start, first.end)), der.subarray(val.start, val.end));
        }
        walk(t.start, t.end);
      }
      o = t.end;
    }
  };
  walk(0, der.length);
  return found;
}
function extInt(v) {
  if (!v) return null;
  if (v[0] === 0x02) { const t = tlv(v, 0); let n = 0; for (let i = t.start; i < t.end; i++) n = n * 256 + v[i]; return n; }
  return null;
}
function extBytes(v) {
  if (!v) return null;
  if (v[0] === 0x04) { const t = tlv(v, 0); if (t.end === v.length) return v.subarray(t.start, t.end); }
  return v;
}

const asCert = (x) => (x instanceof X509Certificate ? x : new X509Certificate(x));
const fp = (c) => c.fingerprint256.replace(/:/g, '').toLowerCase();

/**
 * Build a SEV-SNP verifier for the delegation seam (policy.attestationVerifier) and for key release.
 * @param {object} o
 * @param {(string|Buffer)[]} o.trustedArks    pinned AMD ARK certificates (PEM/DER) and/or SHA-256 fingerprints (hex)
 * @param {string[]} o.measurements            allowed launch measurements, hex (48 bytes each). Required.
 * @param {boolean} [o.allowDebug=false]
 * @param {number[]} [o.vmpls]                 allowed VMPLs (e.g. [0])
 * @param {{bootloader?,tee?,snp?,microcode?}} [o.minTcb]
 * @param {() => Date} [o.now]
 */
export function snpVerifier({ trustedArks = [], measurements = [], allowDebug = false, vmpls = null, minTcb = null, now = () => new Date() } = {}) {
  const pinned = new Set(trustedArks.map((a) => (typeof a === 'string' && /^[0-9a-f:]{64,95}$/i.test(a) ? a.replace(/:/g, '').toLowerCase() : fp(asCert(a)))));
  const allowed = new Set(measurements.map((m) => m.toLowerCase()));
  const verdict = (reason, extra = {}) => ({ attested: false, verifier: 'sev-snp', reason, ...extra });

  return {
    name: 'sev-snp',
    /**
     * @param {object} tee   { type:'sev-snp', report (base64|Buffer), vcek, ask, ark (PEM|DER) }
     * @param {object} [ctx] { bind } — the exact string REPORT_DATA must commit to; or { grant } (binds coordinator_pub)
     */
    async verify(tee, ctx = {}) {
      try {
        if (!tee || typeof tee !== 'object') return verdict('no-envelope');
        if (tee.type === 'tdx') return { attested: false, verifier: 'tdx', reason: 'tdx-unsupported' };
        if (tee.type !== 'sev-snp') return verdict(`unknown-type:${tee.type}`);
        if (!pinned.size) return verdict('no-trust-anchor');
        if (!allowed.size) return verdict('no-measurement-policy');

        const ark = asCert(tee.ark), ask = asCert(tee.ask), vcek = asCert(tee.vcek);
        if (!pinned.has(fp(ark))) return verdict('ark-not-pinned');
        const t = now();
        for (const [n, c] of [['ark', ark], ['ask', ask], ['vcek', vcek]]) {
          if (t < new Date(c.validFrom) || t > new Date(c.validTo)) return verdict(`${n}-expired`);
        }
        if (!ark.verify(ark.publicKey)) return verdict('ark-self-signature');
        if (!ask.checkIssued(ark) || !ask.verify(ark.publicKey)) return verdict('ask-not-issued-by-ark');
        if (!vcek.checkIssued(ask) || !vcek.verify(ask.publicKey)) return verdict('vcek-not-issued-by-ask');

        const raw = Buffer.isBuffer(tee.report) ? tee.report : Buffer.from(tee.report, 'base64');
        const r = parseSnpReport(raw);
        if (r.signatureAlgo !== 1) return verdict(`signature-algo-${r.signatureAlgo}`);
        if (r.signingKey !== 0) return verdict('not-signed-by-vcek'); // 1 = VLEK, unsupported here
        const sigOk = cverify('sha384', r.signed, { key: vcek.publicKey, dsaEncoding: 'ieee-p1363' }, r.signature);
        if (!sigOk) return verdict('report-signature');

        const ext = extensions(Buffer.from(vcek.raw));
        for (const [k, oid] of Object.entries(OID_TCB)) {
          const v = extInt(ext.get(oid));
          if (v === null) return verdict(`vcek-missing-tcb-${k}`);
          if (v !== r.reportedTcb[k]) return verdict(`tcb-mismatch-${k}`, { cert: v, report: r.reportedTcb[k] });
        }
        if (!r.maskChipId) {
          const hw = extBytes(ext.get(OID_HWID));
          if (!hw || Buffer.compare(Buffer.from(hw), Buffer.from(r.chipId)) !== 0) return verdict('chip-id-mismatch');
        }

        const meas = Buffer.from(r.measurement).toString('hex');
        if (!allowed.has(meas)) return verdict('measurement-not-allowed', { measurement: meas });
        if (!allowDebug && ((r.policy >> POLICY_DEBUG_BIT) & 1n)) return verdict('debug-policy');
        if (vmpls && !vmpls.includes(r.vmpl)) return verdict('vmpl-not-allowed');
        if (minTcb) for (const k of Object.keys(minTcb)) if (r.reportedTcb[k] < minTcb[k]) return verdict(`tcb-below-minimum-${k}`);

        const bind = ctx.bind ?? (ctx.grant ? ctx.grant.coordinator_pub : null);
        if (bind == null) return verdict('no-binding');
        if (Buffer.compare(Buffer.from(r.reportData), snpReportData(bind)) !== 0) return verdict('report-data-binding');

        return { attested: true, verifier: 'sev-snp', claims: { measurement: meas, reportedTcb: r.reportedTcb, vmpl: r.vmpl, chipId: Buffer.from(r.chipId).toString('hex'), hostData: Buffer.from(r.hostData).toString('hex') } };
      } catch (err) {
        return verdict('malformed', { error: err?.message || String(err) });
      }
    },
  };
}

// ── KEY RELEASE ONLY TO AN ATTESTED KEY ─────────────────────────────────────────────────────────────────
// The confidential VM makes an X25519 key pair inside the VM and puts SHA-512("xmbl-snp-v1|" + pub + "|" + nonce)
// in REPORT_DATA. The key holder releases a box key by sealing it to that X25519 key, and only after the report
// verifies against that exact binding. Anyone without the VM's private key — the host included — cannot open it.

/** Inside the VM: a fresh X25519 pair; `pub` is base64 raw 32 bytes. */
export function attestedKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return { pub: publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64'), privateKey };
}

/** The binding string a VM's REPORT_DATA must commit to for key release. */
export const keyReleaseBinding = (recipientPub, nonce) => `${recipientPub}|${nonce}`;

const x25519Pub = (b64) => createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), Buffer.from(b64, 'base64')]), format: 'der', type: 'spki' });
const wrapKey = (shared, salt) => Buffer.from(hkdfSync('sha256', shared, salt, 'xmbl-attested-key-release-v1', 32));

/**
 * Seal `secret` to an attested VM's key. Verifies the envelope first; throws /not attested/ (and produces nothing)
 * when it does not verify. Returns { epk, salt, iv, ct, tag, claims } (base64 fields).
 */
export async function releaseKeyToAttested(secret, tee, { verifier, recipientPub, nonce }) {
  if (!verifier) throw new Error('releaseKeyToAttested needs a verifier');
  if (!recipientPub || !nonce) throw new Error('releaseKeyToAttested needs recipientPub and a fresh nonce');
  const v = await verifier.verify(tee, { bind: keyReleaseBinding(recipientPub, nonce) });
  if (!v.attested) throw new Error(`not attested: ${v.reason}`);
  const eph = generateKeyPairSync('x25519');
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: x25519Pub(recipientPub) });
  const salt = randomBytes(16), iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', wrapKey(shared, salt), iv);
  c.setAAD(Buffer.from(recipientPub));
  const ct = Buffer.concat([c.update(Buffer.from(secret)), c.final()]);
  return { epk: eph.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64'), salt: salt.toString('base64'), iv: iv.toString('base64'), ct: ct.toString('base64'), tag: c.getAuthTag().toString('base64'), claims: v.claims };
}

/** Inside the VM: open a sealed key with the VM's X25519 private key. */
export function openAttestedKey(sealed, privateKey, recipientPub) {
  const shared = diffieHellman({ privateKey: privateKey instanceof Object && privateKey.type ? privateKey : createPrivateKey(privateKey), publicKey: x25519Pub(sealed.epk) });
  const d = createDecipheriv('aes-256-gcm', wrapKey(shared, Buffer.from(sealed.salt, 'base64')), Buffer.from(sealed.iv, 'base64'));
  d.setAAD(Buffer.from(recipientPub));
  d.setAuthTag(Buffer.from(sealed.tag, 'base64'));
  return Buffer.concat([d.update(Buffer.from(sealed.ct, 'base64')), d.final()]);
}
