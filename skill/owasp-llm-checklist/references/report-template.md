# Report template

Start the report with the line `Findings are hints, not proof.` Then use this layout. Mask every secret to its first four characters followed by `***`.

```markdown
Findings are hints, not proof.

# OWASP Top 10 for LLM Applications 2025 review: <project>

Scope: <root directory>. Files scanned: <languages>. Files skipped: <n>. Scan truncated: <yes|no>.
Limits: line-pattern scan of Python, TypeScript and JavaScript only; no data-flow analysis.

| Risk | Title | Status |
|---|---|---|
| LLM01:2025 | Prompt Injection | failed / evidence-found / open / answered |
| ... one row per risk, LLM01 to LLM10 ... | | |

## LLM01:2025 Prompt Injection

- Status: <failed | evidence-found | open | answered>
- Question: <the question>
- Answer: <yes | no | na | unknown> - <one sentence with file:line evidence>
- Findings:
  - <rule id> <path>:<line> <confirmed | false positive> - <hint>
- Recommended fix: <one or two sentences>

(repeat for LLM02 to LLM10)

## Priorities

1. <failed or evidence-found risks first, with the smallest fix that closes each>
2. <open risks that need a human answer>
```

Status rules: `failed` when the answer is `no`; `evidence-found` when any finding is confirmed; `open` when the question is unanswered or `unknown`; `answered` otherwise.
