# Permtrail's threat model — for Permtrail itself

This is not a threat model of Kubernetes. It is a threat model of **the tool**:
Permtrail reads files it did not write, in environments where the files may be
hostile, and it is often run by CI with credentials in the environment. This
document states what it does with that input, what it guarantees, and how each
guarantee is enforced rather than merely intended.

---

## What Permtrail is trusted to do

| | |
|---|---|
| **Input** | Kubernetes manifests, `helm template` output, `kubectl get -o yaml` exports. Untrusted. |
| **Output** | A JSON, HTML or SARIF report, written to a directory the operator names. |
| **Runs as** | An ordinary user, usually in CI. It needs no privileges of any kind. |
| **Network** | None, at any point in a scan. |
| **Cluster access** | None, at any point, by design. There is no code path for it. |

---

## Guarantees, and how each one is enforced

### 1. Permtrail never contacts a cluster

There is no kubeconfig handling and no Kubernetes API client anywhere in the
package — not in the analysis engine, and not in the optional AI layer. The
engine makes no network call of any kind. This is enforced by
`tests/test_edgecases.py` and `tests/test_hardening.py`, which parse the abstract
syntax tree of every engine module in `permtrail/` and fail on any import of
`socket`, `ssl`, `http`, `urllib`, `requests`, `httpx`, `kubernetes`, or a dozen
others.

An AST check rather than a text search, deliberately: a `grep` for `import
socket` is defeated by `__import__("soc" + "ket")`, and a docstring that merely
*mentions* kubeconfig trips it for no reason.

**The one networked exception, drawn narrowly.** The opt-in `permtrail explain`
command (the `permtrail/ai/` subpackage) can send a *finished report* to an AI
provider the user configures — see [AI_ANALYSIS.md](AI_ANALYSIS.md). It is the
only code in Permtrail permitted to open a socket, and the boundary is enforced
from both sides in `tests/test_ai.py`: one test proves no module outside
`permtrail/ai/` imports a network module, and another runs a real scan and
asserts that `permtrail.ai` is never even imported. That subpackage still speaks
to an AI endpoint of your choosing — **never to a Kubernetes cluster**, with no
kubeconfig and no API client — and it cannot change a finding, the posture score
or the exit code.

**Why it matters:** a security tool that reaches out to a cluster becomes a
credential-using component, and then it needs its own RBAC review. Permtrail
avoids the entire category. The AI layer is held to the same line: it may call a
model you chose, but it is structurally incapable of touching your cluster.

### 2. Permtrail never executes what it reads

Manifests are parsed as data. There is no `eval`, no `exec`, no `compile`, no
`__import__`, no `subprocess`, no `os.system`. The same AST check enforces this.

Terraform files are read by Permtrail's own small parser. It never runs Terraform or a provider.
`file()` and `templatefile()` read only below the folder given with `--terraform`, links are not
followed, and nesting, loops, text size and the number of modules are limited
(`tests/test_external.py`). A Pipeward report is read as data, and any other JSON is refused.

YAML is parsed with `ruamel.yaml` in round-trip mode, which does not construct
arbitrary Python objects — the deserialization-to-object-instantiation class of
YAML vulnerability does not apply. Duplicate keys are tolerated rather than
fatal, because a real export sometimes has them and a crashed scan helps nobody.

### 3. Permtrail never generates attack tooling

Permtrail identifies escalation chains. It does not walk them. There is no code in
the package that acts on a cluster, and the fixtures contain no exploit tooling,
no payloads, and no attack automation — enforced by `tests/test_inertness.py`,
which fails the build on shell invocations, reverse-shell plumbing, container
runtime interaction, `command:`/`args:` in any fixture, or credential-shaped
strings.

**This is a deliberate product boundary, not an oversight.** The tool reports the
path so a defender can close it. A tool that also demonstrated the path would be
an attack tool with a report attached.

### 4. Secret values never reach the output

Two independent layers:

- **They are never read.** The parsers take a Secret's `metadata`, `type` and
  annotations. `data` and `stringData` are not accessed by any code path.
- **They are scrubbed on the way out.** `permtrail/core/redaction.py` runs over
  every emitted document, replacing JWT-shaped strings, long base64 runs, and the
  values of sensitive keys with `[REDACTED]`.

The second layer exists because the first is a claim about code and the second is
a check on output. Both are tested, including a test that redaction does *not*
destroy ordinary identifiers — over-redaction makes a report useless, which is
its own kind of failure.

### 5. Reports are inert

The HTML report is a single self-contained file: inline CSS, hand-generated
inline SVG, **no JavaScript**, no external stylesheet, no remote font, no image
fetch, no CDN. Opening one makes zero network requests.

Every value interpolated into it — resource names, namespaces, file paths — is
HTML-escaped. Resource names come from untrusted input and a manifest may
legitimately contain a name that looks like markup, so this is a real injection
boundary and it is tested against a battery of hostile names (`<script>`,
`"><img onerror=...>`, `</title></svg>...`).

The JSON and SARIF reports go one step further: the three HTML-significant
characters `<`, `>` and `&` are unicode-escaped (`<` …). This keeps the
output byte-for-byte valid JSON while making it safe even when a web UI — GitHub
code scanning, a dashboard — embeds it inside a `<script>` block, where a raw
`</script>` in a resource name would otherwise break out. Tested in
`test_hardening.py::test_json_and_sarif_remain_valid_after_html_escaping`.

### 6. Permtrail writes only where told

Only `permtrail/cli.py` writes to disk, and only into the `--out` directory (or
stdout). A test walks the AST of every other module and fails on any
`write_text`, `write_bytes`, `mkdir`, or `unlink`.

Permtrail does not modify, move, or delete input. Scanning a directory leaves it
byte-identical, which is also tested.

---

### 7. A pull request cannot silence its own findings

Suppressions come from a file named with `--config` and are never discovered in the
scanned tree. The GitHub Action reads that file from the base branch. Inputs to the
Action reach its shell through environment variables and not by substitution into
the script, so a branch name cannot become a command.

Markdown output is posted as a comment by your bot, with names chosen by the author
of the pull request. Links, images, HTML and `@mentions` in those names are made
inert (`tests/test_plan_and_outputs.py`).

---

## Residual risks, stated plainly

| Risk | Assessment |
|---|---|
| **Denial of service via crafted input** | Every loop over untrusted input is bounded: a 20 MB per-file cap, a 100,000-file discovery cap, `--max-depth`, a per-terminal alternates cap, and an expansion budget on alternate paths. A YAML alias bomb ("billion laughs") is contained because the round-trip loader resolves aliases as shared references (verified bounded in `test_hardening.py`); a pathologically deep document is caught as a malformed file rather than crashing; a FIFO or device with a manifest suffix is skipped rather than blocking a read. Not eliminated: a sufficiently large *valid* input directory will be slow. Permtrail is not intended to run on untrusted input as a network service. |
| **A false negative read as assurance** | The most likely real harm. A clean scan means *no path was found in the manifests provided*. Mitigated by stating its assumptions in every report, in the CLI, in the HTML footer and in the README. Not eliminated: people skim. |
| **A false positive causing a real grant to be removed** | Every finding names the exact rule and binding, cites file and line, and carries a false-positive note. Confidence is lowered when a precondition is unproven. Still, someone may delete a grant a controller needs. |
| **Dependency compromise** | One runtime dependency (`ruamel.yaml`). Small surface, but not zero. Pin it in any environment where that matters. |
| **Report disclosure** | A Permtrail report is a map of how to escalate in your cluster. It contains no credentials, but it is sensitive. Treat it as you would an internal pentest report; do not attach it to a public issue. |

---

## Reporting a vulnerability in Permtrail

Open a private security advisory on the repository, or contact the maintainers
directly. Please do not open a public issue for a vulnerability in Permtrail
itself.

## Reporting a finding Permtrail made about someone else

If Permtrail finds a genuinely exploitable escalation path in a real project's
shipped manifests:

1. **Disclose privately to those maintainers**, through their security policy.
2. **Never publish a working exploit.**
3. **Never name a project on an unverified finding.** Static analysis of a chart
   is not proof that any deployed cluster is exploitable.

This is a hard rule for this project, and it applies to the maintainers too.
