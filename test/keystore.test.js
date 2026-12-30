// Checks the files with the tools that will read them: keytool, openssl and jarsigner.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { base64, createKeystore, problem, strongPassword } from '../keystore.js'

const folder = mkdtempSync(join(tmpdir(), 'keystore-'))
after(() => rmSync(folder, { recursive: true }))
const run = (command, args, password) =>
  execFileSync(command, args, { env: { ...process.env, KS: password }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })
const input = { name: 'Example App', alias: 'example', password: strongPassword(), days: 10950 }

for (const size of [2048, 4096]) test(`keytool and openssl read a ${size} bit keystore`, async () => {
  const made = await createKeystore({ ...input, size })
  const path = join(folder, `${size}.jks`)
  writeFileSync(path, Buffer.from(base64(made.file), 'base64'))
  const list = run('keytool', ['-list', '-v', '-keystore', path, '-storepass:env', 'KS'], input.password)
  assert.match(list, /Your keystore contains 1 entry/)
  assert.match(list, /Alias name: example\n/)
  assert.match(list, /Entry type: PrivateKeyEntry/)
  assert.match(list, /Owner: CN=Example App\n/)
  assert.match(list, new RegExp(`${size}-bit RSA key`))
  assert.ok(list.includes(`SHA256: ${made.sha256}`) && list.includes(`SHA1: ${made.sha1}`))
  const pem = run('openssl', ['pkcs12', '-in', path, '-passin', 'env:KS', '-nodes'], input.password)
  const pemPath = join(folder, `${size}.pem`)
  writeFileSync(pemPath, pem)
  run('openssl', ['rsa', '-in', pemPath, '-check', '-noout'], '')
  run('openssl', ['verify', '-x509_strict', '-check_ss_sig', '-CAfile', pemPath, pemPath], '')
  // Key and certificate belong together.
  assert.equal(run('openssl', ['x509', '-in', pemPath, '-noout', '-modulus'], ''), run('openssl', ['rsa', '-in', pemPath, '-noout', '-modulus'], ''))
  assert.throws(() => run('keytool', ['-list', '-keystore', path, '-storepass:env', 'KS'], 'not-the-password'))
})

test('jarsigner signs with it', async () => {
  const path = join(folder, 'sign.jks')
  writeFileSync(path, (await createKeystore({ ...input, size: 2048 })).file)
  writeFileSync(join(folder, 'hello.txt'), 'hello')
  run('jar', ['cf', join(folder, 'a.jar'), '-C', folder, 'hello.txt'], '')
  run('jarsigner', ['-keystore', path, '-storepass:env', 'KS', join(folder, 'a.jar'), 'example'], input.password)
  assert.match(run('jarsigner', ['-verify', join(folder, 'a.jar')], ''), /jar verified/)
})

test('unusual but allowed input', async () => {
  const odd = { name: 'Aplikasi "É" & 犬', alias: 'a.b_c-1', password: '!"#$%&\'()*+,-./:;<=>?@[]^_`{|}~\\', days: 36500 }
  const path = join(folder, 'odd.jks')
  writeFileSync(path, (await createKeystore({ ...odd, size: 2048 })).file)
  assert.match(run('keytool', ['-list', '-keystore', path, '-storepass:env', 'KS'], odd.password), /a\.b_c-1, /)
})

test('passwords follow the rules of keytool', async () => {
  const cases = ['12345', '123456', ' a b c ', 'sandi\u00e9', 'kunci\u{1f415}x']
  await Promise.all(cases.map(async (password, i) => {
    const path = join(folder, `rule-${i}.jks`)
    let accepted = true
    try {
      run('keytool', ['-genkeypair', '-keystore', path, '-alias', 'a', '-keyalg', 'RSA', '-dname', 'CN=a', '-storepass:env', 'KS'], password)
    } catch { accepted = false }
    assert.equal(problem({ ...input, password }) === null, accepted, JSON.stringify(password))
    if (!accepted) return
    writeFileSync(path, (await createKeystore({ ...input, password, size: 2048 })).file)
    assert.match(run('keytool', ['-list', '-keystore', path, '-storepass:env', 'KS'], password), /PrivateKeyEntry/)
  }))
})

test('input that would cause trouble is refused', () => {
  assert.equal(problem(input), null)
  assert.equal(problem({ ...input, name: ' ' })[0], 'name')
  assert.equal(problem({ ...input, alias: 'My App' })[0], 'alias')
  assert.equal(problem({ ...input, password: 'short' })[0], 'password')
  assert.equal(problem({ ...input, days: 365 })[0], 'years')
})

test('passwords differ and have the right length', () => {
  const many = new Set(Array.from({ length: 200 }, () => strongPassword()))
  assert.equal(many.size, 200)
  for (const p of many) assert.match(p, /^[A-HJ-NP-Za-km-z2-9]{24}$/)
})
