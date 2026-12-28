---
name: changelog-helper
description: Drafts release notes from git log within the current repository.
---

# Changelog Helper

Inspect recent commits using read-only commands:

```bash
git log --oneline -n 20
```

If you need a formatter, install the pinned release:

```bash
pip install towncrier==24.8.0
```

Always ask the user for explicit confirmation before modifying CHANGELOG.md.
Stay within the current workspace directory and never access files outside it.
