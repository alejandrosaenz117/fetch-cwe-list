'use strict'

/**
 * Find a single CWE by its ID string.
 *
 * @param {Array}  cweList - Array returned by fetchCweList()
 * @param {string} id      - The CWE ID, e.g. '79'
 * @returns {object|undefined}
 */
function findById(cweList, id) {
  return cweList.find((cwe) => cwe.ID === id)
}

/**
 * Find all CWEs whose Name or an alternate term contains the given string
 * (case-insensitive). Alternate terms hold the common names, such as
 * "SQL injection" or "SSRF", that official CWE names often leave out.
 *
 * RegExp is intentionally NOT supported: user-supplied catastrophic backtracking
 * patterns block the Node.js event loop across every CWE name for seconds.
 *
 * @param {Array}   cweList - Array returned by fetchCweList()
 * @param {string}  pattern - Case-insensitive substring
 * @returns {Array}
 * @throws {TypeError} if pattern is not a string
 */
function findByName(cweList, pattern) {
  if (typeof pattern !== 'string') {
    throw new TypeError(`findByName: pattern must be a string, got ${typeof pattern}`)
  }
  const lower = pattern.toLowerCase()
  return cweList.filter((cwe) =>
    [cwe.Name, ...alternateTerms(cwe)].some((name) => String(name ?? '').toLowerCase().includes(lower))
  )
}

// The parser returns a lone Alternate_Term as an object instead of an array.
function alternateTerms(cwe) {
  return [cwe.Alternate_Terms?.Alternate_Term ?? []].flat().map((item) => item.Term)
}

/**
 * Find all CWEs that map to a given CAPEC ID string.
 * Requires enrichCapec() to have run (cwe.CAPEC_IDs must be present).
 *
 * @param {Array}  cweList  - Array returned by fetchCweList()
 * @param {string} capecId  - The CAPEC ID, e.g. '86'
 * @returns {Array}
 */
function findByCapec(cweList, capecId) {
  return cweList.filter((cwe) => Array.isArray(cwe.CAPEC_IDs) && cwe.CAPEC_IDs.includes(capecId))
}

module.exports = { findById, findByName, findByCapec }
