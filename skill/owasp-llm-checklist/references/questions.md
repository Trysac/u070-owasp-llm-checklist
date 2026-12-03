# The ten review questions

Answer each question from the code and configuration, with file and line as evidence. Status values: `yes` (mitigated), `no` (not mitigated), `na` (not applicable), `unknown` (no evidence found, which counts as open).

| Id | Risk | Question |
|---|---|---|
| Q01 | LLM01:2025 Prompt Injection | Is untrusted input kept apart from instructions and tested for prompt injection? |
| Q02 | LLM02:2025 Sensitive Information Disclosure | Are secrets and personal data kept out of prompts, training data and model output? |
| Q03 | LLM03:2025 Supply Chain | Are models, datasets and plugins pinned, verified and from trusted sources? |
| Q04 | LLM04:2025 Data and Model Poisoning | Is training, fine-tuning and retrieval data validated and its provenance tracked? |
| Q05 | LLM05:2025 Improper Output Handling | Is model output validated and encoded before it reaches interpreters or browsers? |
| Q06 | LLM06:2025 Excessive Agency | Are tools limited to least privilege, with human approval for risky actions? |
| Q07 | LLM07:2025 System Prompt Leakage | Does the system prompt hold no secrets, with access control enforced outside it? |
| Q08 | LLM08:2025 Vector and Embedding Weaknesses | Are vector stores access controlled per tenant and checked for poisoned content? |
| Q09 | LLM09:2025 Misinformation | Are answers grounded in sources, with users told about possible errors? |
| Q10 | LLM10:2025 Unbounded Consumption | Are token, rate, cost and time limits enforced for every model call? |

## What to look for

- **Q01.** Separate system and user messages; delimiters around untrusted text; filtering of retrieved content; tests or evals with injection strings.
- **Q02.** Secrets in prompts, logs or fixtures; personal data redaction before sending to a model; output filters; retention settings.
- **Q03.** Locked dependency versions and hashes; model revisions pinned; `weights_only` or safetensors; plugin or tool sources reviewed.
- **Q04.** How training, fine-tuning and retrieval data are ingested; validation, deduplication, source allow-lists, review of changes.
- **Q05.** Schema validation of model output; HTML or Markdown encoding before rendering; parameterised queries; no execution of output.
- **Q06.** Tool list and scopes; confirmation steps for write, delete, send or spend actions; per-tool permissions; audit logs.
- **Q07.** Prompt text free of keys, internal URLs and role rules that are the only protection; authorisation checked in code.
- **Q08.** Tenant or user filters on every vector query; write access to the index; ingestion checks.
- **Q09.** Citations or retrieval grounding; confidence or uncertainty messages; human review on high-impact answers.
- **Q10.** `max_tokens`, request size caps, rate limits, timeouts, budgets and alerts on spend.

If a question does not apply (for example Q08 with no vector store), answer `na` and say why.
