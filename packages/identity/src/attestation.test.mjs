// SEV-SNP VERIFIER + ATTESTED KEY RELEASE, BY OUTCOME. A synthetic AMD-shaped chain is minted with openssl for the
// run (ARK and ASK RSA-PSS, VCEK EC P-384 carrying AMD's TCB and hwID extensions), and reports are built and signed
// exactly as the PSP lays them out. Every forgery an attacker controls must answer attested:false, and a box key
// must open only inside the VM whose key the report binds.
// NOT COVERED: a real report from real hardware under AMD's real ARK. That is the remaining gate.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPrivateKey, sign as csign, randomBytes, X509Certificate } from 'node:crypto';
import { snpVerifier, snpReportData, parseSnpReport, SNP_REPORT_SIZE, attestedKeyPair, keyReleaseBinding,
  releaseKeyToAttested, openAttestedKey } from './attestation.js';
import { NO_ATTESTATION } from './delegation.js';

let pass = 0, fail = 0;
const ok = (n, c, extra) => { if (c) { pass++; console.log('ok   ' + n); } else { fail++; console.log('FAIL ' + n, extra ?? ''); } };
const OPENSSL = existsSync('/opt/homebrew/bin/openssl') ? '/opt/homebrew/bin/openssl' : 'openssl';
const dir = mkdtempSync(join(tmpdir(), 'snp-'));
const ssl = (...a) => execFileSync(OPENSSL, a, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
const P = (f) => join(dir, f);

const CHIP_ID = randomBytes(64);
const TCB = { bootloader: 3, tee: 0, snp: 14, microcode: 209 };

function mintChain(tag, chipId = CHIP_ID, tcb = TCB) {
  const pss = ['-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:-1', '-sha384'];
  writeFileSync(P(`${tag}-ca.ext`), 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n');
  writeFileSync(P(`${tag}-vcek.ext`), [
    'basicConstraints=critical,CA:FALSE',
    `1.3.6.1.4.1.3704.1.3.1=ASN1:INTEGER:${tcb.bootloader}`,
    `1.3.6.1.4.1.3704.1.3.2=ASN1:INTEGER:${tcb.tee}`,
    `1.3.6.1.4.1.3704.1.3.3=ASN1:INTEGER:${tcb.snp}`,
    `1.3.6.1.4.1.3704.1.3.8=ASN1:INTEGER:${tcb.microcode}`,
    `1.3.6.1.4.1.3704.1.4=ASN1:FORMAT:HEX,OCTETSTRING:${chipId.toString('hex')}`, ''].join('\n'));
  ssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${tag}-ark.key`, '-out', `${tag}-ark.pem`, '-days', '30',
    '-subj', `/CN=ARK-${tag}`, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', ...pss);
  ssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${tag}-ask.key`, '-out', `${tag}-ask.csr`, '-subj', `/CN=ASK-${tag}`);
  ssl('x509', '-req', '-in', `${tag}-ask.csr`, '-CA', `${tag}-ark.pem`, '-CAkey', `${tag}-ark.key`, '-CAcreateserial', '-days', '30',
    '-extfile', `${tag}-ca.ext`, '-out', `${tag}-ask.pem`, ...pss);
  ssl('ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', `${tag}-vcek.key`);
  ssl('req', '-new', '-key', `${tag}-vcek.key`, '-out', `${tag}-vcek.csr`, '-subj', `/CN=SEV-VCEK-${tag}`);
  ssl('x509', '-req', '-in', `${tag}-vcek.csr`, '-CA', `${tag}-ask.pem`, '-CAkey', `${tag}-ask.key`, '-CAcreateserial', '-days', '30',
    '-extfile', `${tag}-vcek.ext`, '-out', `${tag}-vcek.pem`, ...pss);
  const rd = (f) => readFileSync(P(f), 'utf8');
  return { ark: rd(`${tag}-ark.pem`), ask: rd(`${tag}-ask.pem`), vcek: rd(`${tag}-vcek.pem`), vcekKey: createPrivateKey(rd(`${tag}-vcek.key`)) };
}

const putTcb = (b, o, t) => { b.writeBigUInt64LE(BigInt(t.bootloader) | (BigInt(t.tee) << 8n) | (BigInt(t.snp) << 48n) | (BigInt(t.microcode) << 56n), o); };
function buildReport({ key, measurement, bind, policy = 0x30000n, tcb = TCB, chipId = CHIP_ID, vmpl = 0, signingKey = 0 }) {
  const b = Buffer.alloc(SNP_REPORT_SIZE);
  b.writeUInt32LE(2, 0x00); b.writeBigUInt64LE(policy, 0x08); b.writeUInt32LE(vmpl, 0x30); b.writeUInt32LE(1, 0x34);
  putTcb(b, 0x38, tcb); b.writeUInt32LE(signingKey << 2, 0x48);
  snpReportData(bind).copy(b, 0x50); measurement.copy(b, 0x90); putTcb(b, 0x180, tcb); chipId.copy(b, 0x1A0);
  const sig = csign('sha384', b.subarray(0, 0x2A0), { key, dsaEncoding: 'ieee-p1363' });
  Buffer.from(sig.subarray(0, 48)).reverse().copy(b, 0x2A0);
  Buffer.from(sig.subarray(48)).reverse().copy(b, 0x2A0 + 72);
  return b;
}

const amd = mintChain('amd');        // stands in for AMD's real chain; its ARK is the one pinned
const evil = mintChain('evil');      // an attacker's own complete, internally valid chain
const MEAS = randomBytes(48);
const env = (report, chain = amd) => ({ type: 'sev-snp', report: report.toString('base64'), vcek: chain.vcek, ask: chain.ask, ark: chain.ark });
const V = snpVerifier({ trustedArks: [amd.ark], measurements: [MEAS.toString('hex')], vmpls: [0] });
const bind = 'coordinator-pub-AAAA';
const good = buildReport({ key: amd.vcekKey, measurement: MEAS, bind });

// ── 1. A genuine report verifies, and parses back to what was written ──
const r0 = parseSnpReport(good);
ok('parse: measurement, chip_id and reported TCB round-trip', Buffer.compare(r0.measurement, MEAS) === 0 && Buffer.compare(r0.chipId, CHIP_ID) === 0 && r0.reportedTcb.snp === 14 && r0.reportedTcb.microcode === 209);
const v0 = await V.verify(env(good), { bind });
ok('genuine report under the pinned ARK: attested', v0.attested === true && v0.claims.measurement === MEAS.toString('hex'), v0);
const vfp = await snpVerifier({ trustedArks: [new X509Certificate(amd.ark).fingerprint256], measurements: [MEAS.toString('hex')] }).verify(env(good), { bind });
ok('pinning by SHA-256 fingerprint works the same', vfp.attested === true, vfp);

// ── 2. Fails closed with no policy ──
ok('no pinned ARK: nothing attests', (await snpVerifier({ measurements: [MEAS.toString('hex')] }).verify(env(good), { bind })).reason === 'no-trust-anchor');
ok('no measurement allowlist: nothing attests', (await snpVerifier({ trustedArks: [amd.ark] }).verify(env(good), { bind })).reason === 'no-measurement-policy');
ok('no binding supplied: not attested', (await V.verify(env(good))).reason === 'no-binding');

// ── 3. Forgeries ──
const evilReport = buildReport({ key: evil.vcekKey, measurement: MEAS, bind });
ok("attacker's own valid chain: ark-not-pinned", (await V.verify(env(evilReport, evil), { bind })).reason === 'ark-not-pinned');
ok('attacker VCEK presented under the real ARK/ASK: vcek-not-issued-by-ask', (await V.verify({ ...env(evilReport), vcek: evil.vcek }, { bind })).reason === 'vcek-not-issued-by-ask');
ok('real VCEK, attacker ASK: ask-not-issued-by-ark', (await V.verify({ ...env(good), ask: evil.ask }, { bind })).reason === 'ask-not-issued-by-ark');
const flipped = Buffer.from(good); flipped[0x90] ^= 1;
ok('one measurement bit flipped after signing: report-signature', (await V.verify(env(flipped), { bind })).reason === 'report-signature');
ok('measurement not on the allowlist: refused', (await V.verify(env(buildReport({ key: amd.vcekKey, measurement: randomBytes(48), bind })), { bind })).reason === 'measurement-not-allowed');
ok('DEBUG policy bit set: refused', (await V.verify(env(buildReport({ key: amd.vcekKey, measurement: MEAS, bind, policy: 0x30000n | (1n << 19n) })), { bind })).reason === 'debug-policy');
ok('reported TCB the VCEK was not issued for: refused', (await V.verify(env(buildReport({ key: amd.vcekKey, measurement: MEAS, bind, tcb: { ...TCB, snp: 15 } })), { bind })).reason === 'tcb-mismatch-snp');
ok('chip_id of another chip: refused', (await V.verify(env(buildReport({ key: amd.vcekKey, measurement: MEAS, bind, chipId: randomBytes(64) })), { bind })).reason === 'chip-id-mismatch');
ok('VMPL outside the policy: refused', (await V.verify(env(buildReport({ key: amd.vcekKey, measurement: MEAS, bind, vmpl: 2 })), { bind })).reason === 'vmpl-not-allowed');
ok('signed by a VLEK, not a VCEK: refused', (await V.verify(env(buildReport({ key: amd.vcekKey, measurement: MEAS, bind, signingKey: 1 })), { bind })).reason === 'not-signed-by-vcek');
ok('REPORT_DATA bound to a different key: refused', (await V.verify(env(good), { bind: 'someone-else' })).reason === 'report-data-binding');
ok('a chain outside its validity window: refused', /expired/.test((await snpVerifier({ trustedArks: [amd.ark], measurements: [MEAS.toString('hex')], now: () => new Date(Date.now() + 400 * 86400e3) }).verify(env(good), { bind })).reason));
ok('truncated report: malformed, not attested', (await V.verify(env(good.subarray(0, 600)), { bind })).attested === false);
ok('garbage certificates: malformed, not attested', (await V.verify({ ...env(good), vcek: 'not a cert' }, { bind })).reason === 'malformed');
ok('TDX quote: not verified yet, answers tdx-unsupported', (await V.verify({ type: 'tdx', quote: 'AAAA' }, { bind })).reason === 'tdx-unsupported');
ok('no envelope at all: not attested', (await V.verify(undefined, { bind })).attested === false);

// ── 4. The delegation seam: verifyChain passes { grant }, bound to grant.coordinator_pub ──
const grant = { coordinator_pub: bind, tee: env(good) };
ok('seam: a grant whose report binds its coordinator_pub attests', (await V.verify(grant.tee, { grant })).attested === true);
ok('seam: the same report on a grant for another coordinator does not', (await V.verify(grant.tee, { grant: { coordinator_pub: 'other' } })).attested === false);
ok('seam: NO_ATTESTATION still ignores the extra argument', (await NO_ATTESTATION.verify(grant.tee, { grant })).attested === false);

// ── 5. Key release only to the attested key ──
const vm = attestedKeyPair();
const nonce = randomBytes(16).toString('hex');
const boxKey = randomBytes(32);
const vmReport = buildReport({ key: amd.vcekKey, measurement: MEAS, bind: keyReleaseBinding(vm.pub, nonce) });
const sealed = await releaseKeyToAttested(boxKey, env(vmReport), { verifier: V, recipientPub: vm.pub, nonce });
ok('release: the VM opens the box key byte-identical', Buffer.compare(openAttestedKey(sealed, vm.privateKey, vm.pub), boxKey) === 0);
ok('release: the sealed form never contains the key', !Buffer.from(JSON.stringify(sealed)).includes(boxKey.toString('base64')));
const host = attestedKeyPair();
let hostOpened = false; try { openAttestedKey(sealed, host.privateKey, vm.pub); hostOpened = true; } catch {}
ok('release: the host (any other key) cannot open it', !hostOpened);
let swapped = false; try { await releaseKeyToAttested(boxKey, env(vmReport), { verifier: V, recipientPub: host.pub, nonce }); swapped = true; } catch (e) { swapped = !/not attested: report-data-binding/.test(e.message); }
ok('release: swapping in the host key for the attested one is refused', !swapped);
let replay = false; try { await releaseKeyToAttested(boxKey, env(vmReport), { verifier: V, recipientPub: vm.pub, nonce: 'a-new-nonce' }); replay = true; } catch {}
ok('release: an old report against a fresh nonce is refused', !replay);
let unattested = false; try { await releaseKeyToAttested(boxKey, env(buildReport({ key: evil.vcekKey, measurement: MEAS, bind: keyReleaseBinding(vm.pub, nonce) }), evil), { verifier: V, recipientPub: vm.pub, nonce }); unattested = true; } catch {}
ok('release: nothing is produced for an unattested report', !unattested);

rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
