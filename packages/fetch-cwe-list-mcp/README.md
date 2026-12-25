# fetch-cwe-list-mcp

[![npm](https://img.shields.io/npm/v/fetch-cwe-list-mcp)](https://www.npmjs.com/package/fetch-cwe-list-mcp)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/github-com-alejandrosaenz117-fetch-cwe-list-tree-main-packages-fetch-cwe-list-mcp)

MCP (Model Context Protocol) server that exposes the [fetch-cwe-list](https://github.com/alejandrosaenz117/fetch-cwe-list) library as tools for LLM agents like Claude.

## Installation

```bash
npm install -g fetch-cwe-list-mcp
```

Or run directly with npx (no installation needed):

```bash
npx fetch-cwe-list-mcp
```

## Usage

### With Claude Code

```bash
claude mcp add cwe -- npx -y fetch-cwe-list-mcp
```

### With Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "cwe": {
      "command": "npx",
      "args": ["-y", "fetch-cwe-list-mcp"]
    }
  }
}
```

Then restart Claude Desktop. The CWE tools will be available.

### Run directly

```bash
npx fetch-cwe-list-mcp
```

This starts the stdio-transport server. The protocol is JSON-RPC 2.0.

## Tools

| Tool                | Description                                                                                                  |
| ------------------- | ------------------------------------------------------------------------------------------------------------ |
| `fetch_cwe_list`    | Fetch the full CWE list. Returns count + 5-entry preview. Accepts optional `version` and `cache` parameters. |
| `find_cwe_by_id`    | Find a single CWE by its numeric ID string (e.g., `"79"`). Auto-fetches the list.                            |
| `find_cwe_by_name`  | Find all CWEs whose name contains a substring (case-insensitive). Auto-fetches the list.                     |
| `find_cwe_by_capec` | Find all CWEs mapped to a CAPEC attack pattern ID. Auto-fetches the list.                                    |

The find tools search the version last loaded by `fetch_cwe_list` (`latest` if it has not been called), fetching it if needed. Each version is cached in memory for 1 hour.

## Dependencies

This package pins exact versions of critical dependencies for supply chain security:

- `@modelcontextprotocol/sdk@1.32.3` — MCP protocol implementation
- `fetch-cwe-list@0.1.3` — Core CWE data library
- `zod@4.6.7` — Input validation

## Development

```bash
# Install workspace dependencies
npm install

# Run unit tests
npm test --workspace=packages/fetch-cwe-list-mcp

# Test with MCP Inspector (interactive browser UI)
npx @modelcontextprotocol/inspector node packages/fetch-cwe-list-mcp/index.js
```

## License

MIT

## Author

[Alejandro Saenz](https://github.com/alejandrosaenz117)
