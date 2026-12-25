'use strict'

const http = require('http')
const https = require('https')
const zlib = require('zlib')

/** Builds a zip archive from { name: content }. */
function makeZip (files) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const [name, content] of Object.entries(files)) {
    const raw = Buffer.from(content)
    const data = zlib.deflateRawSync(raw)
    const path = Buffer.from(name)

    // Fields shared by the local and central headers
    const common = Buffer.alloc(26)
    common.writeUInt16LE(20, 0) // version needed
    common.writeUInt16LE(8, 4) // deflate
    common.writeUInt32LE(zlib.crc32(raw), 10)
    common.writeUInt32LE(data.length, 14)
    common.writeUInt32LE(raw.length, 18)
    common.writeUInt16LE(path.length, 22)

    const local = Buffer.concat([Buffer.from('PK\x03\x04'), common, path, data])
    const tail = Buffer.alloc(14)
    tail.writeUInt32LE(offset, 10)
    centrals.push(Buffer.concat([Buffer.from('PK\x01\x02\x14\x00'), common, tail, path]))
    locals.push(local)
    offset += local.length
  }
  const central = Buffer.concat(centrals)
  const end = Buffer.alloc(22)
  end.write('PK\x05\x06', 'latin1')
  end.writeUInt16LE(centrals.length, 8)
  end.writeUInt16LE(centrals.length, 10)
  end.writeUInt32LE(central.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, central, end])
}

/**
 * Serves handler on a local port and sends every https.get() there instead of
 * to MITRE. Returns the requested URLs and a close function.
 */
async function mockHttps (handler) {
  const urls = []
  const server = http.createServer(handler)
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const spy = jest.spyOn(https, 'get').mockImplementation((url, options, callback) => {
    urls.push(url)
    return http.get({ ...options, host: '127.0.0.1', port: server.address().port, agent: false }, callback)
  })
  return {
    urls,
    close: () => {
      spy.mockRestore()
      server.closeAllConnections()
      return new Promise((resolve) => server.close(resolve))
    }
  }
}

module.exports = { makeZip, mockHttps }
