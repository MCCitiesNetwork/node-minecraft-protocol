'use strict'

// The 26.4+ login key exchange (net.minecraft.util.crypto in the 26.4 jar): X25519 key agreement,
// HKDF-SHA256 for the stream and signature keys, AES-128-CFB8 for the stream, HMAC-SHA256 for the
// integrity check and the session server digest.
// The server is side A, the client side B.

const crypto = require('crypto')
const fetch = require('node-fetch')

// SessionKeyExchange.SALT
const HKDF_SALT = Buffer.concat([
  longBytes(3195254534265565831n),
  longBytes(8302438179253405948n),
  longBytes(6794457759077931664n)
])
const SEPARATOR = Buffer.from([43]) // SessionKeys.DIGEST_SEPARATOR, '+'
const BASE32_HEX = '0123456789ABCDEFGHIJKLMNOPQRSTUV'

function longBytes (value) {
  const b = Buffer.alloc(8)
  b.writeBigInt64BE(BigInt.asIntN(64, BigInt(value)))
  return b
}

function intBytes (value) {
  const b = Buffer.alloc(4)
  b.writeInt32BE(value)
  return b
}

function generateKeyPair () {
  return crypto.generateKeyPairSync('x25519')
}

// X.509 SubjectPublicKeyInfo, as ByteBufCodecs.X509_XDH_PUBLIC_KEY writes it
function encodePublicKey (publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' })
}

function decodePublicKey (der) {
  const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' })
  if (key.asymmetricKeyType !== 'x25519') throw new Error('Wrong curve parameters: ' + key.asymmetricKeyType)
  return key
}

function hkdf (ikm, salt, info, length) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from(info, 'utf8'), length))
}

function hmac (key, ...parts) {
  const mac = crypto.createHmac('sha256', key)
  for (const part of parts) mac.update(part)
  return mac.digest()
}

// commons-codec Base32 with the hex alphabet; 25 bytes encode to exactly 40 characters
function base32Hex (bytes) {
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += BASE32_HEX[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += BASE32_HEX[(value << (5 - bits)) & 31]
  while (out.length % 8 !== 0) out += '='
  return out
}

/**
 * Derives the session keys (SessionKeyExchange.createSessionKeys).
 * @param {Object} o
 * @param {number} o.protocolVersion
 * @param {bigint} o.salt sent by the server in encryption_begin
 * @param {boolean} o.authenticationRequested shouldAuthenticate from encryption_begin
 * @param {'A'|'B'} o.ownSide 'A' for the server, 'B' for the client
 * @param {string} o.ownName the server's id, or the client's username
 * @param {{publicKey: crypto.KeyObject, privateKey: crypto.KeyObject}} o.ownKeyPair
 * @param {crypto.KeyObject} o.peerPublicKey
 * @param {string} o.peerName
 */
function createSessionKeys ({ protocolVersion, salt, authenticationRequested, ownSide, ownName, ownKeyPair, peerPublicKey, peerName }) {
  const own = { name: ownName, key: encodePublicKey(ownKeyPair.publicKey) }
  const peer = { name: peerName, key: encodePublicKey(peerPublicKey) }
  const a = ownSide === 'A' ? own : peer
  const b = ownSide === 'A' ? peer : own
  const connectionParams = `a=${a.name};b=${b.name};protocol=${protocolVersion}`
  const authParams = `a=${a.name};b=${b.name}`

  const sharedSecret = crypto.diffieHellman({ privateKey: ownKeyPair.privateKey, publicKey: peerPublicKey })
  const hkdfSalt = Buffer.concat([longBytes(salt), HKDF_SALT])
  const aToB = hkdf(sharedSecret, hkdfSalt, 'a_to_b;' + connectionParams, 16)
  const bToA = hkdf(sharedSecret, hkdfSalt, 'b_to_a;' + connectionParams, 16)
  const authSignature = hkdf(sharedSecret, hkdfSalt, 'authenticate;' + authParams, 32)
  const integritySignature = hkdf(sharedSecret, hkdfSalt, 'verify;' + authParams, 32)

  // SessionCommonInfo.addToDigest, then PublicPeerInfo.addToDigest for A and B
  const integrityDigest = hmac(integritySignature,
    intBytes(protocolVersion), SEPARATOR, longBytes(salt), SEPARATOR, Buffer.from([authenticationRequested ? 1 : 2]),
    SEPARATOR, Buffer.from(a.name, 'utf8'), SEPARATOR, a.key,
    SEPARATOR, Buffer.from(b.name, 'utf8'), SEPARATOR, b.key)

  // SessionKeys.computeKeysAuthenticationDigest: the session server's serverId
  const authenticationDigest = base32Hex(hmac(authSignature, a.key, SEPARATOR, b.key).subarray(0, 25))

  const ivs = generateIvPair(integrityDigest)
  const outbound = ownSide === 'A' ? { key: aToB, iv: ivs.serverToClient } : { key: bToA, iv: ivs.clientToServer }
  const inbound = ownSide === 'A' ? { key: bToA, iv: ivs.clientToServer } : { key: aToB, iv: ivs.serverToClient }
  return { aToB, bToA, integrityDigest, authenticationDigest, ivs, inbound, outbound, ownPublicKey: own.key }
}

// StreamCryptoUtils.IVGenerator: java.util.Random seeded with Arrays.hashCode(seed)
function generateIvPair (seed) {
  let hash = 1
  for (const byte of seed) hash = (Math.imul(31, hash) + ((byte << 24) >> 24)) | 0
  const random = new JavaRandom(BigInt(hash))
  const serverToClient = random.nextBytes(16)
  const clientToServer = random.nextBytes(16)
  return { serverToClient, clientToServer }
}

class JavaRandom {
  constructor (seed) {
    this.seed = (BigInt.asUintN(64, seed) ^ 0x5DEECE66Dn) & ((1n << 48n) - 1n)
  }

  next (bits) {
    this.seed = (this.seed * 0x5DEECE66Dn + 0xBn) & ((1n << 48n) - 1n)
    return Number(BigInt.asIntN(32, this.seed >> BigInt(48 - bits)))
  }

  nextBytes (length) {
    const bytes = Buffer.alloc(length)
    for (let i = 0; i < length;) {
      let rnd = this.next(32)
      for (let n = Math.min(length - i, 4); n-- > 0; rnd >>= 8) bytes[i++] = rnd & 0xff
    }
    return bytes
  }
}

const headers = { 'User-Agent': 'node-minecraft-protocol', 'Content-Type': 'application/json' }

// MinecraftSessionService.joinServer with the authentication digest as the server id
async function joinServer ({ host = 'https://sessionserver.mojang.com', agent, accessToken, selectedProfile, serverId }) {
  const resp = await fetch(`${host}/session/minecraft/join`, {
    agent, headers, method: 'POST', body: JSON.stringify({ accessToken, selectedProfile, serverId })
  })
  if (resp.status === 204 || resp.ok) return
  const text = await resp.text()
  let message = `Session server responded ${resp.status}`
  try {
    const body = JSON.parse(text)
    message = body.errorMessage ?? body.error ?? message
  } catch {}
  throw new Error(message)
}

async function hasJoinedServer ({ host = 'https://sessionserver.mojang.com', agent, username, serverId }) {
  const resp = await fetch(`${host}/session/minecraft/hasJoined?username=${encodeURIComponent(username)}&serverId=${encodeURIComponent(serverId)}`,
    { agent, method: 'GET' })
  const text = await resp.text()
  const body = text.length ? JSON.parse(text) : {}
  if (body.id === undefined) throw new Error('Failed to verify username!')
  return body
}

module.exports = {
  generateKeyPair,
  encodePublicKey,
  decodePublicKey,
  createSessionKeys,
  generateIvPair,
  joinServer,
  hasJoinedServer
}
