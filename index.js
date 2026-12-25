const { XMLParser } = require('fast-xml-parser')
const { downloadBuffer } = require('./lib/download')
const { extractXml } = require('./lib/extractXml')
const { enrichReferences } = require('./lib/enrichReferences')
const { enrichHierarchy } = require('./lib/enrichHierarchy')
const { enrichCapec } = require('./lib/enrichCapec')
const { enrichCve } = require('./lib/enrichCve')
const { createCache } = require('./lib/cache')
const { findById, findByName, findByCapec } = require('./lib/query')

// Module-level cache and in-flight dedup map.
// Neither is exported — use clearCache() to invalidate.
const _cache = createCache()
const _inflight = new Map()

const options = {
  ignoreAttributes: false,
  attributeNamePrefix: '',
  trimValues: true,
  parseAttributeValue: true,
  processEntities: false
}

// Parse XML buffer to JSON using fast-xml-parser
function parseXmlBufferToJson (xmlBuffer, options) {
  const xmlPreview = xmlBuffer.toString('utf8', 0, 200)
  if (!xmlPreview.trim().startsWith('<?xml')) {
    throw new Error('Extracted file does not appear to be valid XML.')
  }
  const parser = new XMLParser(options)
  return parser.parse(xmlBuffer.toString('utf8'))
}

// Helper to construct the correct URL for a given version
function getCweZipUrl (version) {
  if (!version || version === 'latest') {
    return 'https://cwe.mitre.org/data/xml/cwec_latest.xml.zip'
  }
  // Only digits and dots (e.g., "4.16"), which also rules out path traversal
  if (!/^\d+(\.\d+)*$/.test(version)) {
    throw new Error('Invalid version format. Use, for example, "4.16" or "latest".')
  }
  return `https://cwe.mitre.org/data/xml/cwec_v${version}.xml.zip`
}

// Fetch and parse CWE catalog for a given version (or latest)
async function fetchCwec (version) {
  const zip = await downloadBuffer(getCweZipUrl(version))
  const catalog = parseXmlBufferToJson(await extractXml(zip), options).Weakness_Catalog
  return {
    cweWeaknessAry: catalog.Weaknesses.Weakness,
    externalReferenceAry: catalog.External_References.External_Reference
  }
}

/**
 * @param {string} [version] - CWE version to fetch, defaults to 'latest'
 * @param {object} [opts]
 * @param {boolean} [opts.cache=true] - Set to false to bypass cache
 */
const fetchCweList = async (version, opts = {}) => {
  const useCache = opts.cache !== false
  const cacheKey = version || 'latest'

  if (useCache) {
    const cached = _cache.get(cacheKey)
    if (cached) return cached

    // In-flight deduplication: concurrent callers for the same key share one
    // Promise rather than launching N simultaneous MITRE downloads.
    if (_inflight.has(cacheKey)) return _inflight.get(cacheKey)
  }

  const fetchPromise = (async () => {
    const { cweWeaknessAry, externalReferenceAry } = await fetchCwec(version)
    for (const cwe of cweWeaknessAry) {
      enrichReferences(cwe, externalReferenceAry)
      enrichHierarchy(cwe)
      enrichCapec(cwe)
      enrichCve(cwe)
    }
    if (useCache) {
      _cache.set(cacheKey, cweWeaknessAry)
    }
    return cweWeaknessAry
  })()

  if (useCache) {
    _inflight.set(cacheKey, fetchPromise)
    fetchPromise.finally(() => _inflight.delete(cacheKey)).catch(() => {})
  }

  return fetchPromise
}

/**
 * Clears the in-memory cache. Use when fresh data is needed before the TTL
 * expires. The cache instance itself is not exposed — this is the only public
 * cache API, preventing external poisoning via cache.set().
 */
function clearCache() {
  _cache.clear()
}

module.exports = fetchCweList
module.exports.clearCache = clearCache
module.exports.findById = findById
module.exports.findByName = findByName
module.exports.findByCapec = findByCapec

// CLI usage
if (require.main === module) {
  // Accept version as optional CLI argument
  const version = process.argv[2] || 'latest'
  fetchCweList(version).then((list) => {
    console.log(`Fetched ${list.length} CWE entries.`)
    // Optionally print a sample entry
    console.log(JSON.stringify(list[0], null, 2))
  }).catch((err) => {
    console.error(err)
    process.exit(1)
  })
}
