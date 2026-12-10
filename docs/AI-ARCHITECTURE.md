# CyberShield AI Architecture 2.0

## Design
CyberShield combines deterministic security scanners with a bounded multi-agent reasoning layer. The AI layer never replaces the scanner as the source of confirmed findings.

## Provider modules
The backend supports OpenAI-compatible chat-completions endpoints through server-side environment configuration:

| Provider ID | Typical endpoint | Cost model |
|---|---|---|
| `ollama` | `http://127.0.0.1:11434/v1` | Local inference; no per-call API fee |
| `lm_studio` | `http://127.0.0.1:1234/v1` | Local inference |
| `llama_cpp` | `http://127.0.0.1:8080/v1` | Local inference |
| `vllm` | `http://127.0.0.1:8000/v1` | Self-hosted inference |
| `localai` | `http://127.0.0.1:8080/v1` | Self-hosted inference |
| `gemini` | Google AI Studio OpenAI-compatible endpoint | Free quota may be available; provider limits apply |
| `groq` | `https://api.groq.com/openai/v1` | Free developer quota may be available; limits apply |
| `openrouter` | `https://openrouter.ai/api/v1` | Selected free model routes may be available; limits change |
| `openai` | `https://api.openai.com/v1` | Paid API usage |
| `custom` | Operator-defined trusted endpoint | Depends on provider |

Free hosted quotas are not guaranteed and can change. Local inference is the most predictable no-per-request-cost option, but requires hardware and a model download. Localhost endpoints only work when the backend can reach that machine; a cloud-hosted backend cannot automatically reach a user's laptop localhost.

## Agent execution

1. Scope gate and existing safe scanner run.
2. Evidence normalization bounds text, findings and severity.
3. Deterministic specialist classifiers categorize web, malware, API and exposure evidence.
4. Risk scoring and evidence graph are created deterministically.
5. Optional LLM agents run security triage, false-positive validation and remediation planning.
6. Hosted providers can run up to three requests concurrently; local providers run serially to reduce RAM/VRAM pressure.
7. Output is sanitized, deduplicated and marked advisory. AI cannot create confirmed findings.
8. Remediation queue requires human approval; no changes are made to target systems.

Set `CYBERSHIELD_AI_AGENT_MODE=single` for one LLM call. Default `multi` enables the three specialist reasoning calls when an AI provider is configured.

## Configuration

- `CYBERSHIELD_AI_PROVIDER`: provider ID from the table above.
- `CYBERSHIELD_AI_BASE_URL`: optional endpoint override.
- `CYBERSHIELD_AI_MODEL`: exact model identifier configured on the selected provider.
- `CYBERSHIELD_AI_API_KEY`: optional hosted provider key; backend only.
- `CYBERSHIELD_AI_TIMEOUT`: per-call timeout, clamped to 3–60 seconds.
- `CYBERSHIELD_AI_AGENT_MODE`: `multi` or `single`.

Do not expose keys in frontend JavaScript, query strings, logs, source control or chat. Do not allow end users to submit provider URLs: the server-side-only endpoint configuration avoids user-controlled SSRF.

## APIs

- `GET /api/ai/status` — non-secret active configuration state.
- `GET /api/ai/providers` — provider catalogue and configured provider indicator.
- `POST /api/ai/assessment` — authorized scan and agentic analysis.

## Framework choice
The current runtime uses a small native Python orchestrator rather than adding LangChain, LangGraph or PydanticAI as mandatory dependencies. This keeps the free edition lightweight and auditable. The AI assessment endpoint itself remains stateless. The optional scheduled-monitoring subsystem stores its own job metadata and scan run records in SQLite; it is separate from the AI reasoning layer.

## Safety and limits
- No arbitrary shell tools, exploit payloads, brute force, credential harvesting, persistence, evasion, exfiltration or target modification.
- No autonomous scope expansion.
- Model output is untrusted and advisory.
- Findings remain grounded in scanner evidence.
- No user accounts, admin accounts, billing, or autonomous exploitation. Scheduled monitoring persists only explicitly configured jobs and their run records when enabled.
