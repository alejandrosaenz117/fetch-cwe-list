'use strict'

const fs = require('fs')
const fetchCweList = require('./index')
const { makeZip, mockHttps } = require('./test-helpers')

const CATALOG = `<?xml version="1.0"?>
<Weakness_Catalog>
  <Weaknesses>
    <Weakness ID="79" Name="Cross-site Scripting">
      <Description>Uses &lt;script&gt; &custom;</Description>
      <Related_Weaknesses><Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000"/></Related_Weaknesses>
      <References><Reference External_Reference_ID="REF-1"/></References>
    </Weakness>
    <Weakness ID="89" Name="SQL Command">
      <Related_Attack_Patterns><Related_Attack_Pattern CAPEC_ID="66"/></Related_Attack_Patterns>
    </Weakness>
  </Weaknesses>
  <External_References>
    <External_Reference Reference_ID="REF-1" Title="One"/>
    <External_Reference Reference_ID="REF-2" Title="Two"/>
  </External_References>
</Weakness_Catalog>`

const zip = makeZip({ 'cwec.xml': CATALOG })
let mock

async function serve (handler = (req, res) => res.end(zip)) {
  mock = await mockHttps(handler)
}

afterEach(async () => {
  fetchCweList.clearCache()
  await mock?.close()
  mock = undefined
})

describe('fetchCweList', () => {
  test('downloads, parses and enriches the catalog', async () => {
    await serve()
    const list = await fetchCweList()

    expect(list.map((cwe) => cwe.ID)).toEqual(['79', '89'])
    expect(list[0].Hierarchy.parents).toEqual(['74'])
    expect(list[0].References.Full_Details).toEqual([{ Reference_ID: 'REF-1', Title: 'One' }])
    expect(list[1].CAPEC_IDs).toEqual(['66'])
    expect(mock.urls).toEqual(['https://cwe.mitre.org/data/xml/cwec_latest.xml.zip'])
  })

  test('requests the given version', async () => {
    await serve()
    await fetchCweList('4.13')
    expect(mock.urls).toEqual(['https://cwe.mitre.org/data/xml/cwec_v4.13.xml.zip'])
  })

  test.each(['abc', '../4.13', '4..13', '4.13/x', '4.13\\x'])('rejects version %s without a request', async (version) => {
    await serve()
    await expect(fetchCweList(version)).rejects.toThrow('Invalid version format')
    expect(mock.urls).toEqual([])
  })

  test('does not expand XML entities', async () => {
    await serve()
    const [xss] = await fetchCweList()
    expect(xss.Description).toBe('Uses &lt;script&gt; &custom;')
  })

  test('rejects content that is not XML', async () => {
    await serve((req, res) => res.end(makeZip({ 'cwec.xml': 'plain text' })))
    await expect(fetchCweList()).rejects.toThrow('valid XML')
  })

  test('concurrent uncached calls all succeed and write no files', async () => {
    await serve()
    const write = jest.spyOn(fs, 'createWriteStream')
    const lists = await Promise.all([1, 2, 3, 4].map(() => fetchCweList('latest', { cache: false })))
    expect(lists.map((list) => list.length)).toEqual([2, 2, 2, 2])
    expect(mock.urls).toHaveLength(4)
    expect(write).not.toHaveBeenCalled()
    write.mockRestore()
  })

  test('caches results until clearCache is called', async () => {
    await serve()
    await fetchCweList()
    await fetchCweList()
    expect(mock.urls).toHaveLength(1)

    fetchCweList.clearCache()
    await fetchCweList()
    expect(mock.urls).toHaveLength(2)
  })

  test('concurrent cached calls share one download', async () => {
    await serve()
    await Promise.all([fetchCweList(), fetchCweList()])
    expect(mock.urls).toHaveLength(1)
  })

  test('a failed download is not cached', async () => {
    let calls = 0
    await serve((req, res) => {
      if (++calls === 1) res.statusCode = 500
      res.end(zip)
    })
    await expect(fetchCweList()).rejects.toThrow('status: 500')
    await expect(fetchCweList()).resolves.toHaveLength(2)
  })
})

describe('exports', () => {
  test('exposes the helpers but not the cache', () => {
    expect(Object.keys(fetchCweList).sort()).toEqual(['clearCache', 'findByCapec', 'findById', 'findByName'])
  })
})
