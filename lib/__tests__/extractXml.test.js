'use strict'

const { randomBytes } = require('crypto')
const { extractXml } = require('../extractXml')
const { makeZip } = require('../../test-helpers')

describe('extractXml', () => {
  test('returns XML content and ignores other files', async () => {
    const zip = makeZip({ 'readme.txt': 'no', 'cwec.xml': '<?xml?><a/>' })
    expect((await extractXml(zip)).toString()).toBe('<?xml?><a/>')
  })

  test('rejects when there is no XML file', async () => {
    await expect(extractXml(makeZip({ 'readme.txt': 'no' }))).rejects.toThrow('No XML files')
  })

  test('rejects a small zip that inflates past the limit', async () => {
    const zip = makeZip({ 'bomb.xml': Buffer.alloc(5 * 1024 * 1024) })
    expect(zip.length).toBeLessThan(10 * 1024)
    await expect(extractXml(zip, { maxBytes: 1024 * 1024 })).rejects.toThrow('Extracted size limit exceeded')
  })

  test('applies the size limit across all files', async () => {
    const zip = makeZip({ 'a.xml': 'x'.repeat(6), 'b.xml': 'x'.repeat(6) })
    await expect(extractXml(zip, { maxBytes: 10 })).rejects.toThrow('Extracted size limit exceeded')
  })

  test('rejects too many entries', async () => {
    const zip = makeZip({ 'a.xml': 'a', 'b.xml': 'b', 'c.xml': 'c' })
    await expect(extractXml(zip, { maxEntries: 2 })).rejects.toThrow('Zip entry limit exceeded')
  })

  test('rejects data that is not a zip', async () => {
    await expect(extractXml(Buffer.from('not a zip'))).rejects.toThrow()
  })

  test('rejects a zip cut off partway', async () => {
    const zip = makeZip({ 'a.xml': randomBytes(1000) })
    await expect(extractXml(zip.subarray(0, 500))).rejects.toThrow()
  })

  test('rejects corrupt compressed data', async () => {
    const zip = makeZip({ 'a.xml': 'x'.repeat(1000) })
    zip.fill(0xff, 35, 40) // the deflate stream starts at byte 35
    await expect(extractXml(zip)).rejects.toThrow()
  })
})
