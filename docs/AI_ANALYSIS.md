# AI analysis (`permtrail explain`) — optional, opt-in, bring-your-own-key

Permtrail's findings are produced by a deterministic engine. Every explanation
in a report — *why* a path exists, *what* to remove — is a fixed template filled
from the graph, not model output. That is deliberate: it is auditable, it is
reproducible, and it is what lets Permtrail gate a merge.

`permtrail explain` is a layer **on top of** that engine for when you want the
report in plain prose: an executive summary, the paths that matter most, and a
"fix this first" list — phrased for a human, or for a teammate who does not live
in RBAC. It uses an AI model **you** choose and pay for. It is entirely optional.

## What it is, and what it is not

- **It never changes the analysis.** It reads a finished report. The findings,
  the posture score, the escalation paths and the exit code are all set by the
  offline engine before `explain` runs. The narration cannot add, remove or
  re-rank a finding, and it cannot flip a gate. If the model and the report ever
  disagree, the report is right.
- **It is the only networked part of Permtrail.** The scan engine makes no
  network calls, ever (enforced by an AST test over every engine module). The
  `permtrail/ai/` subpackage is the sole exception, and a separate test proves
  that a scan never even imports it. See [THREAT_MODEL.md](THREAT_MODEL.md).
- **It talks to an AI provider, never to your cluster.** There is no kubeconfig,
  no API client. The only thing it sends is a redacted digest of the report.
- **No vendor is baked in.** There is no default provider and no bundled key.

## Providers

Any of these, chosen with `--provider` or `PERMTRAIL_AI_PROVIDER`:

| `--provider`  | Talks to                                   | Key variable (native)        | Notes |
|---------------|--------------------------------------------|------------------------------|-------|
| `openai`      | OpenAI / ChatGPT API                       | `OPENAI_API_KEY`             | Also the generic OpenAI-compatible transport — point `--base-url` at any server that speaks `/chat/completions` (Ollama, LM Studio, vLLM, a gateway). |
| `anthropic`   | Anthropic Messages API                     | `ANTHROPIC_API_KEY`          | |
| `gemini`      | Google Gemini (`generativeLanguage`)       | `GEMINI_API_KEY` / `GOOGLE_API_KEY` | The key is sent in a header, never in the URL. |
| `openrouter`  | OpenRouter                                 | `OPENROUTER_API_KEY`         | Model names are namespaced, e.g. `meta-llama/llama-3.1-70b`. |
| `azure`       | Azure OpenAI                               | `AZURE_OPENAI_API_KEY`       | Needs `AZURE_OPENAI_ENDPOINT` (or `--base-url`); `--model` is your *deployment* name. |

No dependency is added for any of this — the HTTP client is Python's standard
library. Permtrail's only runtime dependency is still `ruamel.yaml`.

## Configuration

Every setting can come from a flag or an environment variable. Precedence is
flag → `PERMTRAIL_AI_*` → the provider's native variable.

| Flag | Environment variable | Meaning |
|------|----------------------|---------|
| `--provider` | `PERMTRAIL_AI_PROVIDER` | Which provider (required; no default). |
| `--model` | `PERMTRAIL_AI_MODEL` | Model name, or Azure deployment name. |
| `--base-url` | `PERMTRAIL_AI_BASE_URL` | Override the endpoint (self-hosted, gateway, Azure). |
| `--api-key-env NAME` | — | Name of the variable that holds your key. |
| — | `PERMTRAIL_AI_API_KEY` | A generic key variable, if you prefer one name across providers. |
| `--max-tokens` | — | Cap the response length. |
| `--timeout` | — | Seconds to wait (default 60). |
| `--question` | — | An extra question, e.g. *"what is the blast radius of the ci-runner?"* |
| `--yes` | — | Skip the confirmation prompt (required in CI / non-interactive). |

> **The key is never passed on the command line.** You name the *variable* that
> holds it (`--api-key-env`), or use one of the standard names above. It is never
> written to a file, never logged, and never placed in a URL that Permtrail
> prints.

## Use it

```console
# 1. Produce a report with the offline engine.
$ permtrail scan ./manifests --format json --out permtrail-report

# 2. Narrate it. Permtrail shows you exactly what will be sent, then asks.
$ export OPENAI_API_KEY=sk-...
$ permtrail explain permtrail-report/permtrail-report.json --provider openai
permtrail explain will send this report to a third-party AI provider.
  provider : openai
  model    : gpt-4o-mini
  endpoint : api.openai.com
  sending  : a redacted digest of permtrail-report/permtrail-report.json
             (6 finding(s); summary, paths and fix plan only -- no raw manifests)
Send it? [y/N] y

## Summary
The `ci-runner` ServiceAccount in `build` can reach cluster-admin in two hops …
```

Other providers:

```console
$ permtrail explain report.json --provider anthropic --model claude-3-5-haiku-latest
$ permtrail explain report.json --provider gemini    --model gemini-2.0-flash
$ permtrail explain report.json --provider openrouter --model meta-llama/llama-3.1-70b
$ permtrail explain report.json --provider azure --base-url https://acme.openai.azure.com --model my-deploy

# A local model, no key, nothing leaves the building:
$ permtrail explain report.json --provider openai \
    --base-url http://localhost:11434/v1 --model llama3 --api-key-env NONE
```

Read a report straight from a pipe with `-`:

```console
$ permtrail scan ./manifests --format json --stdout | permtrail explain - --provider openai --yes
```

## What is sent (data minimization)

Only a compact digest of the report, never your raw manifests:

- the posture score, the headline sentence and the finding/path counts;
- up to 25 findings, worst first — rule id, title, severity, confidence,
  priority, the resource's namespace/kind/name, and the remediation string;
- up to 12 escalation-path sentences and their terminals;
- up to 8 fix-plan steps (binding, role, subjects, routes closed/remaining).

Permtrail already redacts Secret contents, tokens and base64 blobs when it writes
a report, so the digest inherits that redaction. Even so: this is the one feature
that sends data off your machine, and it only does so after you confirm. Treat
your findings as you would any security data before sending them to a third
party, and prefer a local or self-hosted model (via `--base-url`) when policy
requires it.

## Exit codes

`explain` returns `0` on a successful narration and `2` on a configuration or
request error (no provider, no key, unreachable endpoint, not a Permtrail
report). It never returns the gate code `1` — gating is `scan`'s job, and the AI
layer is advisory only.
