/*
 * Makes an Android signing keystore in the browser, with the browser's own cryptography (Web Crypto).
 *
 * The result is a PKCS #12 file, the format keytool has written into .jks files since Java 9:
 * an RSA key and a self-signed certificate, encrypted with AES-256, with the same number of
 * password rounds as keytool. Nothing here touches the network or stores anything.
 */

const ROUNDS = 10000

/* ---------- DER, the binary notation that keys and certificates are written in ---------- */

const join = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) { out.set(p, at); at += p.length }
  return out
}

const tlv = (tag, ...parts) => {
  const body = join(...parts)
  if (body.length < 128) return join([tag, body.length], body)
  const size = []
  for (let n = body.length; n > 0; n = Math.floor(n / 256)) size.unshift(n % 256)
  return join([tag, 128 + size.length, ...size], body)
}

const sequence = (...parts) => tlv(0x30, ...parts)
const set = (...parts) => tlv(0x31, ...parts)
const octets = bytes => tlv(0x04, bytes)
const bits = bytes => tlv(0x03, [0], bytes)
const tagged = (n, ...parts) => tlv(0xa0 + n, ...parts)
const NULL = Uint8Array.of(5, 0)
const utf8 = text => new TextEncoder().encode(text)
const utf16 = text => Uint8Array.from([...text].flatMap(c => [c.charCodeAt(0) >> 8, c.charCodeAt(0) & 255]))

/** A whole number from big-endian bytes, always positive. */
const integer = bytes => {
  let from = 0
  while (from < bytes.length - 1 && bytes[from] === 0) from++
  const body = bytes.slice(from)
  return tlv(0x02, body[0] > 127 ? [0] : [], body)
}
const number = n => {
  const bytes = []
  do { bytes.unshift(n % 256); n = Math.floor(n / 256) } while (n > 0)
  return integer(Uint8Array.from(bytes))
}

const oid = text => {
  const [a, b, ...rest] = text.split('.').map(Number)
  const bytes = [a * 40 + b]
  for (let n of rest) {
    const group = [n % 128]
    while ((n = Math.floor(n / 128)) > 0) group.unshift(128 + n % 128)
    bytes.push(...group)
  }
  return tlv(0x06, bytes)
}

/** Certificates use a two-digit year up to 2049 and a four-digit year after that. */
const time = date => {
  const text = date.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z'
  return date.getUTCFullYear() < 2050 ? tlv(0x17, utf8(text.slice(2))) : tlv(0x18, utf8(text))
}

const OID = {
  commonName: '2.5.4.3',
  sha256WithRsa: '1.2.840.113549.1.1.11',
  subjectKeyId: '2.5.29.14',
  sha256: '2.16.840.1.101.3.4.2.1',
  hmacSha256: '1.2.840.113549.2.9',
  pbkdf2: '1.2.840.113549.1.5.12',
  pbes2: '1.2.840.113549.1.5.13',
  aes256: '2.16.840.1.101.3.4.1.42',
  data: '1.2.840.113549.1.7.1',
  encryptedData: '1.2.840.113549.1.7.6',
  friendlyName: '1.2.840.113549.1.9.20',
  localKeyId: '1.2.840.113549.1.9.21',
  x509Certificate: '1.2.840.113549.1.9.22.1',
  shroudedKeyBag: '1.2.840.113549.1.12.10.1.2',
  certBag: '1.2.840.113549.1.12.10.1.3',
}

/* ---------- Cryptography ---------- */

const random = count => crypto.getRandomValues(new Uint8Array(count))
const digest = async (name, bytes) => new Uint8Array(await crypto.subtle.digest(name, bytes))

/** PBES2: PBKDF2 with HMAC-SHA-256, then AES-256-CBC. Returns the algorithm description and the ciphertext. */
async function encrypt(plain, password) {
  const salt = random(20)
  const iv = random(16)
  const secret = await crypto.subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey'])
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ROUNDS }, secret, { name: 'AES-CBC', length: 256 }, false, ['encrypt'])
  const secretBytes = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, plain))
  const kdf = sequence(oid(OID.pbkdf2), sequence(octets(salt), number(ROUNDS), number(32), sequence(oid(OID.hmacSha256), NULL)))
  const algorithm = sequence(oid(OID.pbes2), sequence(kdf, sequence(oid(OID.aes256), octets(iv))))
  return [algorithm, secretBytes]
}

/** The key for the integrity check, derived as in RFC 7292, appendix B.2. One round of SHA-256 gives all 32 bytes. */
async function macKey(password, salt) {
  const fill = bytes => Uint8Array.from({ length: 64 * Math.ceil(bytes.length / 64) }, (_, i) => bytes[i % bytes.length])
  let hash = join(new Uint8Array(64).fill(3), fill(salt), fill(join(utf16(password), [0, 0])))
  for (let i = 0; i < ROUNDS; i++) hash = await digest('SHA-256', hash)
  return hash
}

async function selfSigned(keys, name, days) {
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keys.publicKey))
  const subject = sequence(set(sequence(oid(OID.commonName), tlv(0x0c, utf8(name)))))
  const algorithm = sequence(oid(OID.sha256WithRsa), NULL)
  const serial = random(16)
  serial[0] = serial[0] & 0x7f | 0x40
  const from = new Date()
  from.setUTCMilliseconds(0)
  const until = new Date(from.getTime() + days * 86400000)
  // The key itself starts after the 24 bytes that say "RSA key" in front of every spki of this size.
  const keyId = await digest('SHA-1', spki.slice(24))
  const body = sequence(
    tagged(0, number(2)), integer(serial), algorithm, subject, sequence(time(from), time(until)), subject, spki,
    tagged(3, sequence(sequence(oid(OID.subjectKeyId), octets(octets(keyId))))))
  const signature = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', keys.privateKey, body))
  return { certificate: sequence(body, algorithm, bits(signature)), until }
}

async function pkcs12(privateKey, certificate, alias, password) {
  const attributes = set(
    sequence(oid(OID.friendlyName), set(tlv(0x1e, utf16(alias)))),
    sequence(oid(OID.localKeyId), set(octets(await digest('SHA-1', certificate)))))
  const [keyAlgorithm, keyBytes] = await encrypt(privateKey, password)
  const keyBag = sequence(oid(OID.shroudedKeyBag), tagged(0, sequence(keyAlgorithm, octets(keyBytes))), attributes)
  const certBag = sequence(
    oid(OID.certBag), tagged(0, sequence(oid(OID.x509Certificate), tagged(0, octets(certificate)))), attributes)
  const [certAlgorithm, certBytes] = await encrypt(sequence(certBag), password)

  const contents = sequence(
    sequence(oid(OID.data), tagged(0, octets(sequence(keyBag)))),
    sequence(oid(OID.encryptedData), tagged(0, sequence(
      number(0), sequence(oid(OID.data), certAlgorithm, tlv(0x80, certBytes))))))
  const salt = random(20)
  const key = await crypto.subtle.importKey('raw', await macKey(password, salt), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, contents))
  return sequence(
    number(3), sequence(oid(OID.data), tagged(0, octets(contents))),
    sequence(sequence(sequence(oid(OID.sha256), NULL), octets(mac)), octets(salt), number(ROUNDS)))
}

/* ---------- What the page uses ---------- */

/** Returns a message for the first input that cannot be used, or null. */
export function problem({ name, alias, password, days }) {
  if (!name.trim() || name.length > 64) return ['name', 'Enter a name of up to 64 characters.']
  // Java turns aliases into lower case, so capitals would only cause confusion later.
  if (!/^[a-z0-9][a-z0-9._-]{0,62}$/.test(alias)) return ['alias', 'Use lower case letters, digits, dots, dashes or underscores.']
  // The same two rules as keytool.
  if (password.length < 6) return ['password', 'Use at least 6 characters.']
  if (!/^[\x20-\x7e]+$/.test(password)) return ['password', 'Use only plain letters, digits, symbols and spaces.']
  if (!(days >= 9125 && days <= 36500)) return ['years', 'Choose between 25 and 100 years.']
  return null
}

export async function createKeystore({ name, alias, password, days, size = 4096 }) {
  const wrong = problem({ name, alias, password, days })
  if (wrong) throw new Error(wrong[1])
  const keys = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: size, publicExponent: Uint8Array.of(1, 0, 1), hash: 'SHA-256' }, true, ['sign', 'verify'])
  const privateKey = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keys.privateKey))
  const { certificate, until } = await selfSigned(keys, name.trim(), days)
  const file = await pkcs12(privateKey, certificate, alias, password)
  privateKey.fill(0)
  const print = async kind => [...await digest(kind, certificate)].map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':')
  return { file, until, sha256: await print('SHA-256'), sha1: await print('SHA-1') }
}

export const base64 = bytes => {
  let text = ''
  for (let i = 0; i < bytes.length; i += 3072) text += btoa(String.fromCharCode(...bytes.subarray(i, i + 3072)))
  return text
}

/** 24 characters without look-alikes, about 139 bits. */
export function strongPassword(length = 24) {
  const letters = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
  let text = ''
  while (text.length < length) {
    for (const b of random(length)) if (b < 256 - 256 % letters.length && text.length < length) text += letters[b % letters.length]
  }
  return text
}
