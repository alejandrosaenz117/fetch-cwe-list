'use strict'

// Loads the real server and talks to it over an in-memory transport.
jest.mock('@modelcontextprotocol/sdk/server/stdio.js', () => {
  const { InMemoryTransport } = require('@modelcontextprotocol/sdk/inMemory.js')
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  return {
    StdioServerTransport: function () { return serverTransport },
    clientTransport
  }
})

jest.mock('fetch-cwe-list', () => {
  const actual = jest.requireActual('fetch-cwe-list')
  const fn = jest.fn()
  fn.findById = actual.findById
  fn.findByName = actual.findByName
  fn.findByCapec = actual.findByCapec
  fn.clearCache = jest.fn()
  return fn
})

const { Client } = require('@modelcontextprotocol/sdk/client/index.js')
const { clientTransport } = require('@modelcontextprotocol/sdk/server/stdio.js')
const fetchCweList = require('fetch-cwe-list')
const pkg = require('../package.json')

const entry = (name) => ({ ID: '79', Name: name, Description: name, CAPEC_IDs: ['209'] })

const client = new Client({ name: 'test', version: '1.0.0' })

async function call (name, args = {}) {
  const result = await client.callTool({ name, arguments: args })
  if (result.isError) return { error: result.content[0].text }
  return JSON.parse(result.content[0].text)
}

beforeAll(async () => {
  jest.spyOn(process.stderr, 'write').mockImplementation(() => true)
  require('../index.js')
  await client.connect(clientTransport)
})

afterAll(async () => {
  await client.close()
  jest.restoreAllMocks()
})

beforeEach(() => {
  fetchCweList.mockReset()
  fetchCweList.clearCache.mockReset()
  fetchCweList.mockImplementation(async (version) => {
    if (version === '0.0') throw new Error('CWE version not found')
    return [entry(`from ${version || 'latest'}`)]
  })
})

describe('MCP server version handling', () => {
  it('reports the package version', () => {
    expect(client.getServerVersion().version).toBe(pkg.version)
  })

  it('returns the requested version after another one was loaded', async () => {
    expect((await call('fetch_cwe_list')).preview[0].Name).toBe('from latest')
    expect((await call('fetch_cwe_list', { version: '4.13' })).preview[0].Name).toBe('from 4.13')
    expect((await call('fetch_cwe_list')).preview[0].Name).toBe('from latest')
  })

  it('searches the version last loaded by fetch_cwe_list', async () => {
    await call('fetch_cwe_list', { version: '4.13' })
    expect((await call('find_cwe_by_id', { id: '79' })).Name).toBe('from 4.13')
    expect((await call('find_cwe_by_name', { pattern: 'from' })).results[0].Name).toBe('from 4.13')
    expect((await call('find_cwe_by_capec', { capec_id: '209' })).results[0].Name).toBe('from 4.13')
  })

  it('keeps the previous version when a load fails', async () => {
    await call('fetch_cwe_list', { version: '4.13' })
    expect((await call('fetch_cwe_list', { version: '0.0' })).error).toMatch(/not found/)
    expect((await call('find_cwe_by_id', { id: '79' })).Name).toBe('from 4.13')
  })

  it('clears the library cache when cache is false', async () => {
    await call('fetch_cwe_list', { cache: false })
    expect(fetchCweList.clearCache).toHaveBeenCalledTimes(1)
  })
})
