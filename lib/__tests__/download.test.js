'use strict'

const { downloadBuffer } = require('../download')
const { mockHttps } = require('../../test-helpers')

const URL = 'https://cwe.mitre.org/data/xml/test.zip'
let mock

async function download (handler, opts) {
  mock = await mockHttps(handler)
  return downloadBuffer(URL, opts)
}

afterEach(() => mock.close())

describe('downloadBuffer', () => {
  test('resolves with the response body', async () => {
    const body = await download((req, res) => {
      res.write('first ')
      res.end('second')
    })
    expect(body.toString()).toBe('first second')
  })

  test('rejects on 404 with a version message', async () => {
    await expect(download((req, res) => { res.statusCode = 404; res.end() }))
      .rejects.toThrow('CWE version not found')
  })

  test.each([302, 500])('rejects on status %i', async (status) => {
    await expect(download((req, res) => { res.statusCode = status; res.end() }))
      .rejects.toThrow(`status: ${status}`)
  })

  test('rejects when the connection drops mid-download', async () => {
    await expect(download((req, res) => {
      res.writeHead(200, { 'content-length': '1000' })
      res.write('partial', () => res.destroy())
    })).rejects.toThrow('aborted')
  })

  test('rejects when the connection drops before a response', async () => {
    await expect(download((req) => req.socket.destroy())).rejects.toThrow()
  })

  test('rejects when the response is larger than the limit', async () => {
    await expect(download((req, res) => res.end('x'.repeat(11)), { maxBytes: 10 }))
      .rejects.toThrow('Response size limit exceeded')
  })

  test('rejects when the server goes idle', async () => {
    await expect(download((req, res) => res.write('x'), { idleTimeoutMs: 100 }))
      .rejects.toThrow('Download timeout')
  })

  test('rejects a slow drip that never goes idle', async () => {
    let timer
    const drip = download((req, res) => {
      timer = setInterval(() => res.write('x'), 20)
    }, { idleTimeoutMs: 5000, totalTimeoutMs: 200 })
    await expect(drip).rejects.toThrow('Download exceeded 0.2 seconds')
    clearInterval(timer)
  })
})
