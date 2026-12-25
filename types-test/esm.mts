import fetchCweList, { findById, findByName, findByCapec, clearCache } from '../index.js'
import type { CWEEntry, FetchOptions } from '../index.js'

const opts: FetchOptions = { cache: false }
const list: CWEEntry[] = await fetchCweList('latest', opts)
const entry: CWEEntry | undefined = findById(list, '79')
const matches: CWEEntry[] = [...findByName(list, 'xss'), ...findByCapec(list, '63')]
const ids: string[] = matches.flatMap((cwe) => cwe.CAPEC_IDs)
clearCache()

// @ts-expect-error RegExp patterns are rejected
findByName(list, /xss/)

export { entry, ids }
