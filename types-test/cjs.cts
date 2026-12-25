import fetchCweList = require('../index.js')

async function load (): Promise<fetchCweList.CWEEntry | undefined> {
  const list = await fetchCweList()
  fetchCweList.clearCache()
  return fetchCweList.findById(list, '79')
}

export = load
