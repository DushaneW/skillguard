---
name: skillguard
description: Scan an agent skill, plugin or MCP server config for credential theft, prompt injection, hidden instructions and risky permissions. Use before installing or enabling a skill, plugin or MCP server, when the user asks whether one is safe, or when they point at a SKILL.md, .mcp.json, claude_desktop_config.json or plugin directory.
allowed-tools: Read, Bash(node:*)
---

# skillguard

The scanner ships with this plugin, two directories above this file, in
`bin/skillguard.js`. It needs Node 20 or newer and has no dependencies.

## Running it

```sh
node "<this skill's directory>/../../bin/skillguard.js" <path> --format json --fail-on none
```

`<path>` is a local file or directory. The scanner never downloads anything.
If the user gives a URL, ask before cloning it into a temporary directory, and
never run, install or `npm install` anything from the package being checked.

To audit what is already installed, scan `~/.claude` (skills, plugins,
settings and hooks) and the project's `.mcp.json` and `.claude/` directory.

## Reporting

- Lead with the verdict: the score, the grade, and whether you would install it.
- Critical or high findings: recommend not installing until each one is
  explained. Quote the file, line and snippet the scanner gives.
- For `secret-exfiltration`, show both the line that reads the secret
  (`related.line`) and the line that sends it.
- For `encoded-payload` and `unicode-tag-smuggling`, show the `decoded` text;
  it is what the author hid.
- Medium and low findings: mention them briefly; many have legitimate uses
  (`sudo` in an install guide, `auto-run-hook` in a formatter plugin). Read the
  flagged lines and say whether they look justified.
- An A means nothing obvious was found, not that the package is safe. Say so
  when the package will get shell access.
