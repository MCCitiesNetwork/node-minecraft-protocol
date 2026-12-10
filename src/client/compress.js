module.exports = function (client, options) {
  client.once('compress', onCompressionRequest)
  client.on('set_compression', onCompressionRequest)

  function onCompressionRequest (packet) {
    const mcData = require('minecraft-data')(client.version)
    if (mcData.supportFeature('loginConnectionOptions')) {
      // 26.4+: only records the threshold; the compression flag in success switches it on
      client.pendingCompressionThreshold = packet.threshold
      return
    }
    client.compressionThreshold = packet.threshold
  }
  // TODO: refactor with transforms/compression.js -- enable it here
}
