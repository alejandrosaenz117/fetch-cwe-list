'use strict'

const https = require('https')

const IDLE_TIMEOUT_MS = 30 * 1000
const TOTAL_TIMEOUT_MS = 2 * 60 * 1000
const MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024

/**
 * Downloads a URL into memory. Nothing is written to disk, so concurrent
 * downloads cannot interfere with each other.
 *
 * Rejects on network errors, non-2xx responses, dropped connections, an idle
 * socket, an exceeded overall deadline, or an oversized response.
 *
 * @param {string} url
 * @param {object} [opts]
 * @param {number} [opts.idleTimeoutMs]  - Max time without socket activity
 * @param {number} [opts.totalTimeoutMs] - Max time for the whole download
 * @param {number} [opts.maxBytes]       - Max response size
 * @returns {Promise<Buffer>}
 */
function downloadBuffer (url, {
  idleTimeoutMs = IDLE_TIMEOUT_MS,
  totalTimeoutMs = TOTAL_TIMEOUT_MS,
  maxBytes = MAX_DOWNLOAD_BYTES
} = {}) {
  return new Promise((resolve, reject) => {
    // Destroying the request also fails a response that is still being read.
    const abort = (message) => {
      const error = new Error(message)
      reject(error)
      request.destroy(error)
    }

    const request = https.get(url, { timeout: idleTimeoutMs }, (response) => {
      readBody(response, url, maxBytes).then(resolve, (error) => {
        reject(error)
        request.destroy()
      })
    })

    const deadline = setTimeout(
      () => abort(`Download exceeded ${totalTimeoutMs / 1000} seconds`),
      totalTimeoutMs
    )
    request.on('timeout', () => abort(`Download timeout (${idleTimeoutMs / 1000} seconds)`))
    request.on('error', reject)
    request.on('close', () => clearTimeout(deadline))
  })
}

async function readBody (response, url, maxBytes) {
  const { statusCode } = response
  if (statusCode === 404) {
    throw new Error(`CWE version not found at ${url} (status: 404)`)
  }
  if (statusCode < 200 || statusCode >= 300) {
    throw new Error(`Failed to download file: ${url} (status: ${statusCode})`)
  }

  const chunks = []
  let size = 0
  // Iterating throws if the connection drops before the response is complete.
  for await (const chunk of response) {
    size += chunk.length
    if (size > maxBytes) {
      throw new Error(`Response size limit exceeded (${size} bytes)`)
    }
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

module.exports = { downloadBuffer }
