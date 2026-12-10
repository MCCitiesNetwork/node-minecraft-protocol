const Transform = require('readable-stream').Transform
const crypto = require('crypto')
const aesjs = require('aes-js')

// AES-128-CFB8; before 26.4 the IV is the key itself
function createCipher (key, iv = key) {
  if (crypto.getCiphers().includes('aes-128-cfb8')) {
    return crypto.createCipheriv('aes-128-cfb8', key, iv)
  }
  return new Cipher(key, iv)
}

function createDecipher (key, iv = key) {
  if (crypto.getCiphers().includes('aes-128-cfb8')) {
    return crypto.createDecipheriv('aes-128-cfb8', key, iv)
  }
  return new Decipher(key, iv)
}

class Cipher extends Transform {
  constructor (key, iv = key) {
    super()
    this.aes = new aesjs.ModeOfOperation.cfb(key, iv, 1) // eslint-disable-line new-cap
  }

  _transform (chunk, enc, cb) {
    try {
      const res = this.aes.encrypt(chunk)
      cb(null, res)
    } catch (e) {
      cb(e)
    }
  }
}

class Decipher extends Transform {
  constructor (key, iv = key) {
    super()
    this.aes = new aesjs.ModeOfOperation.cfb(key, iv, 1) // eslint-disable-line new-cap
  }

  _transform (chunk, enc, cb) {
    try {
      const res = this.aes.decrypt(chunk)
      cb(null, res)
    } catch (e) {
      cb(e)
    }
  }
}

module.exports = {
  createCipher,
  createDecipher
}
