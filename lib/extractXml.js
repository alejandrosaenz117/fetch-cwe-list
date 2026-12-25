'use strict'

const unzipper = require('unzipper')

// The CWE 5.1 archive holds one XML file of about 19 MB.
const MAX_ENTRIES = 100
const MAX_EXTRACTED_BYTES = 200 * 1024 * 1024

/**
 * Extracts the XML files from a zip held in memory.
 *
 * Sizes are counted while inflating rather than read from the zip headers,
 * which a malicious archive can falsify.
 *
 * @param {Buffer} zip
 * @param {object} [opts]
 * @param {number} [opts.maxEntries]
 * @param {number} [opts.maxBytes] - Max total uncompressed size
 * @returns {Promise<Buffer>} Contents of the XML files, concatenated
 */
async function extractXml (zip, {
  maxEntries = MAX_ENTRIES,
  maxBytes = MAX_EXTRACTED_BYTES
} = {}) {
  const { files } = await unzipper.Open.buffer(zip)
  if (files.length > maxEntries) {
    throw new Error(`Zip entry limit exceeded (${files.length} entries)`)
  }

  const xmlFiles = files.filter((file) => file.path.endsWith('.xml'))
  if (xmlFiles.length === 0) throw new Error('No XML files found in the zip.')

  const chunks = []
  let size = 0
  for (const file of xmlFiles) {
    const entry = file.stream()
    // unzipper can emit again after the loop below has stopped listening,
    // which would otherwise crash the process.
    entry.on('error', () => {})
    for await (const chunk of entry) {
      size += chunk.length
      if (size > maxBytes) {
        throw new Error(`Extracted size limit exceeded (${size} bytes)`)
      }
      chunks.push(chunk)
    }
  }
  return Buffer.concat(chunks)
}

module.exports = { extractXml }
