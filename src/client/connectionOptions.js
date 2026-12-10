'use strict'

// 26.4+ (feature loginConnectionOptions): success and apply_options carry ConnectionOptionsPacket
// flags. Like ClientHandshakePacketListenerImpl.applyConnectionOptions, the client switches the
// inbound side on, sends its reply in the old framing, then switches the outbound side on.

const FLAG_ENCRYPTION = 1
const FLAG_COMPRESSION = 2

function applyConnectionOptions (client, flags, responseName) {
  const keys = client.pendingSessionKeys
  if ((flags & FLAG_ENCRYPTION) && keys == null) {
    client.emit('error', new Error('Server enabled encryption before the key exchange'))
    client.end('encryptionKeyError')
    return false
  }
  const threshold = client.pendingCompressionThreshold

  if (flags & FLAG_ENCRYPTION) client.setInboundEncryption(keys.inbound.key, keys.inbound.iv)
  if (flags & FLAG_COMPRESSION) client.setInboundCompression(threshold)
  client.write(responseName, {})
  if (flags & FLAG_ENCRYPTION) client.setOutboundEncryption(keys.outbound.key, keys.outbound.iv)
  if (flags & FLAG_COMPRESSION) client.setOutboundCompression(threshold)
  if (flags & FLAG_ENCRYPTION) client.pendingSessionKeys = null
  return true
}

module.exports = { applyConnectionOptions, FLAG_ENCRYPTION, FLAG_COMPRESSION }
