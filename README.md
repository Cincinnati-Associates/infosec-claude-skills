# infosec-claude-skills

Reusable infosec and security agent skills for Claude Code and Cursor.

## Available Skills

| Skill | Description |
|-------|-------------|
| [owasp-secure-code](./owasp-secure-code/) | Proactive OWASP Top 10 (2021) + API Security Top 10 (2023) guidance and audit reports |
| [nist-ssdf-auditor](./nist-ssdf-auditor/) | NIST SP 800-218 / SSDF v1.1 codebase audit across all four practice groups (PO/PS/PW/RV); EO 14028 attestation readiness |

## Installation

Install all skills:

```bash
npx skills add dreed/infosec-claude-skills
```

Install a specific skill:

```bash
npx skills add dreed/infosec-claude-skills@<skill-name>
```

## Contributing

1. Create a new directory with your skill name in `kebab-case`
2. Add a `SKILL.md` with proper frontmatter (`name` + `description`)
3. Keep `SKILL.md` under 500 lines — use `references/` for detailed content
4. Open a PR

### Skill directory layout

```
<skill-name>/
├── SKILL.md          # Required: frontmatter + main instructions
├── references/       # Optional: detailed docs, examples, patterns
│   └── *.md
└── scripts/          # Optional: executable helper scripts
    └── *.sh
```

## License

Apache 2.0 — see [LICENSE](LICENSE).
