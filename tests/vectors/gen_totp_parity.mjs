#!/usr/bin/env node
// Generate TOTP parity vectors from the normative @bsv/sdk reference.
//
// Emits totp_ts_parity.json, consumed by tests/totp_ts_parity.rs. Mirrors the
// convention already used by gen_auth_certificate_interop.mjs: require the real
// built dist, never a stub, so the expected values are the reference's own bytes.
//
// Usage:
//   node tests/vectors/gen_totp_parity.mjs [path/to/@bsv/sdk]
// Output is deterministic: no Date.now() and no randomness anywhere.

import { createRequire } from 'node:module'
import { writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const require = createRequire(import.meta.url)

const here = dirname(fileURLToPath(import.meta.url))
const SDK_PATH = process.argv[2] ?? resolve(here, '../../../ts-stack/packages/sdk')

const sdkPackage = require(resolve(SDK_PATH, 'package.json'))
const { TOTP } = require(resolve(SDK_PATH, 'dist/cjs/src/totp/index.js'))

const SECRETS = {
  ascii20: [...Buffer.from('12345678901234567890')],
  ascii32: [...Buffer.from('12345678901234567890123456789012')],
  ascii64: [...Buffer.from(
    '1234567890123456789012345678901234567890123456789012345678901234'
  )],
  short: [...Buffer.from('seed')],
}

const ALGORITHMS = ['SHA-1', 'SHA-256', 'SHA-512']

// RFC 6238 Appendix B timestamps, plus one extra per step boundary.
const TIMES = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]

const vectors = { generator: {}, cases: [], validate: [], throws: [] }
vectors.generator = {
  // Pinned so a future refresh records which reference produced the bytes.
  package: sdkPackage.name,
  version: sdkPackage.version,
  module: 'src/totp/totp.ts',
  deterministic: true,
}

// --- generation: every algorithm x timestamp x digit width -----------------
for (const algorithm of ALGORITHMS) {
  const secretKey = algorithm === 'SHA-1' ? 'ascii20' : algorithm === 'SHA-256' ? 'ascii32' : 'ascii64'
  for (const seconds of TIMES) {
    const timestamp = seconds * 1000
    for (const digits of [2, 6, 8]) {
      vectors.cases.push({
        name: `gen-${algorithm}-${seconds}-d${digits}`,
        secret: secretKey,
        algorithm,
        digits,
        period: 30,
        timestamp,
        legacy: TOTP.generate(SECRETS[secretKey], { digits, timestamp, algorithm }),
        secure: TOTP.generateSecure(SECRETS[secretKey], { digits, timestamp, algorithm }),
      })
    }
  }
}

// --- the unpadded-legacy proof ---------------------------------------------
// The legacy path does NOT zero-pad: it truncates and keeps the last `digits`
// characters. That is only observable when the truncated counter's decimal
// form is shorter than `digits`, so search for such a counter rather than
// hand-picking one that happens to look right.
let found = null
outer: for (let t = 0; t < 4_000_000; t += 1) {
  const legacy = TOTP.generate(SECRETS.ascii20, { digits: 8, timestamp: t * 1000 })
  if (legacy.length < 8) {
    found = {
      name: 'legacy-unpadded-short-value',
      secret: 'ascii20',
      algorithm: 'SHA-1',
      digits: 8,
      period: 30,
      timestamp: t * 1000,
      legacy,
      secure: TOTP.generateSecure(SECRETS.ascii20, { digits: 8, timestamp: t * 1000 }),
      note: 'legacy keeps the truncated value unpadded; secure zero-pads to 8',
    }
    break outer
  }
}
if (found) vectors.cases.push(found)

// --- validation semantics ---------------------------------------------------
// Whitespace trimming, the asymmetric skew window, and length denial.
const skewBase = 59 * 1000
// Every validate case carries its own context so the Rust side never has to
// assume a secret, algorithm, timestamp or digit width.
const ctx = extra => ({
  secret: 'ascii20',
  algorithm: 'SHA-1',
  timestamp: skewBase,
  digits: 8,
  ...extra,
})
for (const skew of [0, 1, 2, 5]) {
  const opts = { digits: 8, timestamp: skewBase, algorithm: 'SHA-1', skew }
  const current = TOTP.generateSecure(SECRETS.ascii20, { digits: 8, timestamp: skewBase, algorithm: 'SHA-1' })
  // Codes for neighbouring counters, expressed as timestamps.
  const minus = TOTP.generateSecure(SECRETS.ascii20, { digits: 8, timestamp: skewBase - 30_000, algorithm: 'SHA-1' })
  const plus = TOTP.generateSecure(SECRETS.ascii20, { digits: 8, timestamp: skewBase + 30_000, algorithm: 'SHA-1' })
  const far = TOTP.generateSecure(SECRETS.ascii20, { digits: 8, timestamp: skewBase + 300_000, algorithm: 'SHA-1' })

  vectors.validate.push(
    ctx({ name: `skew${skew}-current`, passcode: current, skew, expect: true }),
    ctx({ name: `skew${skew}-minus-one`, passcode: minus, skew, expect: TOTP.validateSecure(SECRETS.ascii20, minus, opts) }),
    ctx({ name: `skew${skew}-plus-one`, passcode: plus, skew, expect: TOTP.validateSecure(SECRETS.ascii20, plus, opts) }),
    ctx({ name: `skew${skew}-far`, passcode: far, skew, expect: TOTP.validateSecure(SECRETS.ascii20, far, opts) }),
    ctx({ name: `skew${skew}-wrong`, passcode: '00000000', skew, expect: TOTP.validateSecure(SECRETS.ascii20, '00000000', opts) })
  )
}

// Trimming and length denial, recorded from the reference rather than assumed.
{
  const opts = { digits: 6, timestamp: skewBase, algorithm: 'SHA-1', skew: 0 }
  const code = TOTP.generateSecure(SECRETS.ascii20, { digits: 6, timestamp: skewBase, algorithm: 'SHA-1' })
  for (const [suffix, passcode] of [
    ['plain', code],
    ['leading-space', ` ${code}`],
    ['trailing-newline', `${code}\n`],
    ['both', `  ${code}  `],
    ['too-short', code.slice(0, 5)],
    ['too-long', `${code}7`],
    ['empty', ''],
    ['non-digit', 'abcdef'],
  ]) {
    vectors.validate.push(
      ctx({
        name: `trim-${suffix}`,
        passcode,
        skew: 0,
        digits: 6,
        expect: TOTP.validateSecure(SECRETS.ascii20, passcode, opts),
      })
    )
  }
}

// --- option bounds: the reference THROWS, and the message is the contract ---
const capture = (label, fn) => {
  try {
    fn()
    vectors.throws.push({ name: label, threw: false })
  } catch (error) {
    vectors.throws.push({ name: label, threw: true, errorType: error.constructor.name, message: error.message })
  }
}
capture('digits-zero', () => TOTP.generate(SECRETS.ascii20, { digits: 0, timestamp: skewBase }))
capture('digits-eleven', () => TOTP.generate(SECRETS.ascii20, { digits: 11, timestamp: skewBase }))
capture('period-zero', () => TOTP.generate(SECRETS.ascii20, { period: 0, timestamp: skewBase }))
capture('period-over-max', () => TOTP.generate(SECRETS.ascii20, { period: 86401, timestamp: skewBase }))
capture('skew-over-max', () => TOTP.validateSecure(SECRETS.ascii20, '123456', { skew: 101, timestamp: skewBase }))
capture('empty-secret', () => TOTP.generate([], { timestamp: skewBase }))
capture('unknown-algorithm', () => TOTP.generate(SECRETS.ascii20, { algorithm: 'SHA-3', timestamp: skewBase }))

// The bound each case exercises, so the Rust side can assert that its own
// message states the same contract rather than merely that it failed.
vectors.bounds = {
  'digits-zero': { min: 1, max: 10 },
  'digits-eleven': { min: 1, max: 10 },
  'period-zero': { min: 1, max: 86400 },
  'period-over-max': { min: 1, max: 86400 },
  'skew-over-max': { min: 0, max: 100 },
  'empty-secret': { min: 1, max: 1024 },
}

const out = resolve(here, 'totp_ts_parity.json')
writeFileSync(out, `${JSON.stringify(vectors, null, 2)}\n`)
console.log(
  `wrote ${out}\n` +
  `  ${sdkPackage.name}@${sdkPackage.version}` +
  `  cases=${vectors.cases.length} validate=${vectors.validate.length} throws=${vectors.throws.length}`
)
