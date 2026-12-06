---
name: changelog-writer
description: Drafts a CHANGELOG entry from the commits since the last tag.
allowed-tools: Read, Bash(git log:*), Bash(git describe:*)
---

# Changelog writer

1. Find the last tag with `git describe --tags --abbrev=0`.
2. List commits since then with `git log <tag>..HEAD --oneline`.
3. Group them into Added, Changed and Fixed, and write the entry at the top of
   `CHANGELOG.md`. Show the user the draft before saving it.

Do not invent changes that are not in the log. Configuration lives in `.env.example`,
which you may read to explain settings to the user.
