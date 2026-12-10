/* eslint-env mocha */
// The 26.4 login: X25519 key exchange and the option flags that switch encryption and compression on.
const assert = require('assert')
const crypto = require('crypto')
const http = require('http')
const { once } = require('events')
const mc = require('../')
const sessionKeys = require('../src/sessionKeys')
const { supportedVersions } = require('../src/version')
const { getPort } = require('./common/util')

// Produced by the 26.4 jar's own net.minecraft.util.crypto classes (SessionKeyExchange, SessionKeys,
// StreamCryptoUtils.IVGenerator) for these key pairs, protocol 778.
const JAR_VECTORS = [
  {
    salt: -1234567890123n,
    authenticationRequested: true,
    clientName: 'Bot_42',
    serverPriv: '302e020100300506032b656e04220420f1ee0d4e9fca9e9f22f06f4d59cf76bcf1e783fa64110eeeb4d57363aea50d88',
    serverPub: '302a300506032b656e032100723aa10822162ff849bf299e48ef939b31c4b2ca319c04f5e770ce9624c7a329',
    clientPriv: '302e020100300506032b656e04220420a1ed168a52d6a6e14888e9ce755ad9bbfc02e570310cd88d484e5760ec130a3f',
    clientPub: '302a300506032b656e0321007d978ac0e6be4fe0b0988933b3d7b1f29b7726efadfd7c5659c116af1fdf413f',
    aToB: '19d996cc10801b5a5519c5f95613cf03',
    bToA: '64eb9679cebc21442d9af9613deb5650',
    integrity: '448932839423f329133ebfd15dfcc239d682d2cac80524a3ee64f3931a7d1110',
    auth: 'I03P2LV140VIJNE54UB9MS5HFTRQLPCM7H4UO6PE',
    s2c: '00e6b8c0c9d9e5d33e1f9fdf56e4f04a',
    c2s: '4d4eadadf32ef148a7864e766c5f14df'
  },
  {
    salt: 987654321n,
    authenticationRequested: false,
    clientName: 'abc',
    serverPriv: '302e020100300506032b656e04220420a5b3bbdb65ee3317bc039f042742b45602953fb8c7c9f8aa38b765edb3bca452',
    serverPub: '302a300506032b656e032100e25957d8e410c029f0e22c456ea3170759a476577131ba9130bab088d4a4072d',
    clientPriv: '302e020100300506032b656e04220420d8413482f03de2b679a161a88a28cd09675dcfde577485140d436d92a1372436',
    clientPub: '302a300506032b656e032100ce29ca1706c0b8950f4708cb284047658af8d885111ec9f5f17cd5f2731a9d5c',
    aToB: 'e816b14bede5751b8fe186e2118c89fc',
    bToA: 'f8c8624265aa8861e2dc549f754a311e',
    integrity: '3d929bedd792894e2b1337cfe358f4d848ab91442c2aa611f7a68b7bafb66a93',
    auth: '2QES3K22GHUCR612SNL8RK7I9JFVF6B5JQKJ6RA9',
    s2c: '7ee8efebe7795c443ff47168e33a6ed4',
    c2s: 'f79a99edf120ae3297ccfb0c4e1fc396'
  }
]

function keyPair (priv, pub) {
  return {
    privateKey: crypto.createPrivateKey({ key: Buffer.from(priv, 'hex'), format: 'der', type: 'pkcs8' }),
    publicKey: sessionKeys.decodePublicKey(Buffer.from(pub, 'hex'))
  }
}

describe('26.4 session keys', () => {
  for (const v of JAR_VECTORS) {
    it(`match the jar (salt ${v.salt}, authenticate ${v.authenticationRequested})`, () => {
      const server = keyPair(v.serverPriv, v.serverPub)
      const client = keyPair(v.clientPriv, v.clientPub)
      const common = { protocolVersion: 778, salt: v.salt, authenticationRequested: v.authenticationRequested }
      const c = sessionKeys.createSessionKeys({ ...common, ownSide: 'B', ownName: v.clientName, ownKeyPair: client, peerPublicKey: server.publicKey, peerName: 'server' })
      const s = sessionKeys.createSessionKeys({ ...common, ownSide: 'A', ownName: 'server', ownKeyPair: server, peerPublicKey: client.publicKey, peerName: v.clientName })

      assert.strictEqual(c.ownPublicKey.toString('hex'), v.clientPub)
      assert.strictEqual(c.aToB.toString('hex'), v.aToB)
      assert.strictEqual(c.bToA.toString('hex'), v.bToA)
      assert.strictEqual(c.integrityDigest.toString('hex'), v.integrity)
      assert.strictEqual(c.authenticationDigest, v.auth)
      assert.strictEqual(c.ivs.serverToClient.toString('hex'), v.s2c)
      assert.strictEqual(c.ivs.clientToServer.toString('hex'), v.c2s)

      // both sides agree, each direction with its own key and IV
      assert.ok(s.integrityDigest.equals(c.integrityDigest))
      assert.strictEqual(s.authenticationDigest, c.authenticationDigest)
      assert.ok(s.outbound.key.equals(c.inbound.key) && s.outbound.iv.equals(c.inbound.iv))
      assert.ok(s.inbound.key.equals(c.outbound.key) && s.inbound.iv.equals(c.outbound.iv))
      assert.ok(!c.inbound.key.equals(c.outbound.key))
    })
  }

  it('refuse a key that is not X25519', () => {
    const { publicKey } = crypto.generateKeyPairSync('ed25519')
    assert.throws(() => sessionKeys.decodePublicKey(publicKey.export({ type: 'spki', format: 'der' })), /Wrong curve/)
  })
})

// A stand-in for sessionserver.mojang.com: join records the digest, hasJoined checks it
function startSessionServer (profile) {
  const joined = new Map()
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost')
    if (req.method === 'POST' && url.pathname === '/session/minecraft/join') {
      let body = ''
      req.on('data', (d) => { body += d })
      req.on('end', () => {
        const { accessToken, selectedProfile, serverId } = JSON.parse(body)
        if (accessToken !== 'token' || selectedProfile !== profile.id) {
          res.writeHead(403).end(JSON.stringify({ error: 'ForbiddenOperationException' }))
          return
        }
        joined.set(profile.name, serverId)
        res.writeHead(204).end()
      })
    } else if (req.method === 'GET' && url.pathname === '/session/minecraft/hasJoined') {
      const ok = joined.get(url.searchParams.get('username')) === url.searchParams.get('serverId')
      if (ok) res.writeHead(200).end(JSON.stringify(profile))
      else res.writeHead(204).end()
    } else {
      res.writeHead(404).end()
    }
  })
  return server
}

for (const version of supportedVersions.filter(v => require('minecraft-data')(v).supportFeature('loginConnectionOptions'))) {
  describe(`online-mode login ${version}v`, function () {
    this.timeout(30 * 1000)
    const profile = { id: '0123456789abcdef0123456789abcdef', name: 'OnlineBot', properties: [] }
    let sessionServer, server, client

    afterEach(async () => {
      if (client) client.end()
      if (server) server.close()
      if (sessionServer) sessionServer.close()
      client = server = sessionServer = null
    })

    async function login (joinAs) {
      sessionServer = startSessionServer(profile)
      sessionServer.listen(0, 'localhost')
      await once(sessionServer, 'listening')
      const host = `http://localhost:${sessionServer.address().port}`

      const port = await getPort()
      server = mc.createServer({ 'online-mode': true, version, port, host: 'localhost', sessionServer: host })
      await once(server, 'listening')
      client = mc.createClient({
        version,
        port,
        host: 'localhost',
        username: profile.name,
        sessionServer: host,
        auth: (client, options) => {
          client.username = profile.name
          client.session = { accessToken: 'token', selectedProfile: { id: joinAs, name: profile.name } }
          options.accessToken = 'token'
          options.haveCredentials = true
          options.connect(client)
        }
      })
      return client
    }

    it('encrypts and compresses both ways after the key exchange', async () => {
      await login(profile.id)
      const [serverClient] = await once(server, 'playerJoin')
      assert.ok(serverClient.cipher && serverClient.decipher, 'server encrypts both directions')
      assert.ok(client.cipher && client.decipher, 'client encrypts both directions')
      assert.strictEqual(client.compressionThreshold, 256)
      assert.strictEqual(serverClient.uuid, '01234567-89ab-cdef-0123-456789abcdef')

      // a packet over the compression threshold, each way, through encryption and compression
      const text = 'x'.repeat(1000)
      serverClient.write('custom_payload', { channel: 'test:big', data: Buffer.from(text) })
      const [fromServer] = await once(client, 'custom_payload')
      assert.strictEqual(fromServer.data.toString(), text)
      client.write('custom_payload', { channel: 'test:big', data: Buffer.from(text) })
      const [fromClient] = await once(serverClient, 'custom_payload')
      assert.strictEqual(fromClient.data.toString(), text)
    })

    it('refuses a client the session server does not know', async () => {
      await login('ffffffffffffffffffffffffffffffff')
      const [err] = await once(client, 'error')
      assert.match(err.message, /Forbidden/)
    })
  })
}
