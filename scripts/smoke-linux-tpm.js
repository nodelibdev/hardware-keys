// Usage: HWKEY_TPM_SIMULATOR=127.0.0.1:2321 node scripts/smoke-linux-tpm.js ./hardware-keys.linux-x64-gnu.node
const assert = require('assert')
const crypto = require('crypto')
const path = require('path')

const m = require(path.resolve(process.argv[2] || './hardware-keys.linux-x64-gnu.node'))

;(async () => {
  const backends = m.discover()
  console.log('discover:', JSON.stringify(backends))
  assert(backends.some(b => b.backend === 'linux-tpm'), 'linux-tpm not discovered')

  const k1 = m.generateKey('linux-tpm', 'ES256', 'ci-smoke', false, false, true)
  assert.strictEqual(k1.keyId, 'hwkey-ci-smoke')
  const k2 = m.generateKey('linux-tpm', 'ES256', 'ci-smoke')
  assert.strictEqual(k2.publicJwk, k1.publicJwk, 'get-or-create returned a different key')

  const payload = Buffer.from('hello from linux-tpm')
  const hash = crypto.createHash('sha256').update(payload).digest()
  const { signature, algorithm } = await m.signHash('linux-tpm', 'ci-smoke', hash)
  assert.strictEqual(algorithm, 'ES256')
  assert.strictEqual(signature.length, 64)

  const publicKey = crypto.createPublicKey({ key: JSON.parse(k1.publicJwk), format: 'jwk' })
  const ok = crypto.verify('sha256', payload, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature)
  assert(ok, 'signature did not verify')

  assert(m.listKeys('linux-tpm').some(k => k.keyId === 'hwkey-ci-smoke'))
  m.deleteKey('linux-tpm', 'hwkey-ci-smoke')
  assert(!m.listKeys('linux-tpm').some(k => k.keyId === 'hwkey-ci-smoke'))

  await assert.rejects(m.signHash('linux-tpm', 'ci-smoke', hash), /not found/)
  console.log('linux-tpm smoke test OK')
})().catch(e => {
  console.error(e)
  process.exit(1)
})
