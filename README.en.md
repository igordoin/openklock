<p align="center">
  <img src="docs/img/banner.png" alt="OpenKlock: find security flaws before you ship" width="100%">
</p>

<p align="center">
  <b>Security audit for your project's source code.</b><br>
  Free, source available, runs on your own computer and explains every flaw in plain language.
</p>

<p align="center">
  <a href="https://github.com/igordoin/openklock/actions/workflows/ci.yml"><img src="https://github.com/igordoin/openklock/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/igordoin/openklock/actions/workflows/docker.yml"><img src="https://github.com/igordoin/openklock/actions/workflows/docker.yml/badge.svg" alt="Docker"></a>
  <a href="https://github.com/igordoin/openklock/releases"><img src="https://img.shields.io/github/v/release/igordoin/openklock?style=flat-square&color=bf4f3a&label=release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20Shield-1c2029?style=flat-square" alt="PolyForm Shield license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#how-to-use">How to use</a> ·
  <a href="#how-each-finding-is-validated">Validation</a> ·
  <a href="#what-is-checked">What is checked</a> ·
  <a href="#benchmark">Benchmark</a> ·
  <a href="#use-it-as-a-skill">Skill</a> ·
  <a href="#report">Report</a> ·
  <a href="#privacy-and-security">Privacy</a> ·
  <a href="README.md">Português</a>
</p>

<p align="center">
  <img src="docs/img/demo.gif" alt="Real audit of OWASP Juice Shop: picking the folder, progress, fixing plan, findings and report" width="100%">
</p>

You hand over the code. OpenKlock points out the security flaws with file and line, explains
each one in plain language and delivers a report ready to guide the fix.

It is built for people who are not security specialists, including those who build
applications with AI assistants such as Lovable, Cursor, v0, Bolt and Replit.

> The interface and the reports are in Brazilian Portuguese.

|  |  |
| --- | --- |
| **14 flaw categories** | 75 checks tuned for web applications, plus secrets left in the code and libraries with known vulnerabilities |
| **Layered validation** | Every finding is checked against the code (file, line and excerpt) and, with AI, challenged by an independent second read that tries to disprove it before it reaches you |
| **Fixing plan** | Dozens of findings become a few tasks, in the order to do them, with estimated hours and a ready-made prompt for each |
| **Every flaw explained** | Code excerpt, impact, how to fix it and a note for beginners |
| **Project map and threat model** | Entry points, trust boundaries, what each layer reviewed, and a STRIDE draft linked to the findings |
| **Fix prompt** | One click copies a ready-made request for Lovable, Cursor, v0, Bolt, Claude or ChatGPT to fix the flaw |
| **Compare audits** | Shows what was fixed, what is new and what remains since the last audit |
| **Professional report** | Full report and executive summary in PDF, plus Word, HTML, Markdown, SARIF, CSV and findings.json |
| **AI is optional** | Works without AI at no cost. With your own key, every lead is confirmed by reading the code |
| **Your code stays with you** | Runs on your machine, listens only on localhost, and the code is deleted when the audit ends |
| **Also a skill** | The same methodology inside Claude Code, Cursor, Codex and other coding assistants |

## Install

Three steps. All you need is Docker.

**1. Install Docker Desktop** if you don't have it yet: [docker.com/get-started](https://www.docker.com/get-started/).
Open it and wait until it says it is running.

**2. Run one command** in a terminal (PowerShell on Windows):

```bash
docker run -d --name openklock -p 127.0.0.1:8000:8000 -v openklock-data:/data ghcr.io/igordoin/openklock
```

**3. Open [http://localhost:8000](http://localhost:8000)** in your browser.

That's it. The image ships with everything the audit uses: review engine, secret scanning
and PDF generation.

<details>
<summary><b>Stop, start again and update</b></summary>

```bash
docker stop openklock          # stop (history is kept)
docker start openklock         # start again

# update to the latest version
docker pull ghcr.io/igordoin/openklock
docker rm -f openklock
docker run -d --name openklock -p 127.0.0.1:8000:8000 -v openklock-data:/data ghcr.io/igordoin/openklock
```

</details>

<details>
<summary><b>Audit a folder on your computer</b></summary>

The simplest way is to drag the project folder onto the screen. To let OpenKlock see a folder
directly, mount the folder that holds your projects when creating the container. It is
mounted read only: OpenKlock never changes your code.

```bash
# macOS and Linux, from the folder that holds your projects
docker run -d --name openklock -p 127.0.0.1:8000:8000 -v openklock-data:/data \
  -v "$PWD:/workspace:ro" ghcr.io/igordoin/openklock

# Windows (PowerShell)
docker run -d --name openklock -p 127.0.0.1:8000:8000 -v openklock-data:/data `
  -v "${PWD}:/workspace:ro" ghcr.io/igordoin/openklock
```

Then open **Mais opções** (more options) on the new audit screen and tick the workspace folder.

</details>

<details>
<summary><b>Install from the repository (with ready-made scripts)</b></summary>

With Git and Docker installed:

```bash
git clone https://github.com/igordoin/openklock.git
cd openklock
./iniciar.sh
```

On Windows the last command is `iniciar.bat`. On macOS you can also double-click
`iniciar.command` in Finder (if macOS blocks it, right-click the file and choose **Open**).
Docker Desktop must be running.

The script pulls the ready-made image, starts OpenKlock and opens the browser. To update,
run `git pull` and the script again. To build the image from source, use
`OPENKLOCK_BUILD=1 ./iniciar.sh`.

</details>

<details>
<summary><b>Without Docker (Python 3.11 or later)</b></summary>

```bash
git clone https://github.com/igordoin/openklock.git
cd openklock
pip install -r requirements.txt
python -m backend
```

The audit works right away. The open-code-review engine, gitleaks and PDF generation (via
Chrome or Chromium) are used when they are installed on the machine.

</details>

## How to use

<img src="docs/img/inicio.png" alt="New audit screen: drag the project folder or a .zip, or paste the repository link" width="100%">

1. **Send the code.** Drag the project folder or a .zip onto the screen (up to 100 MB), or paste
   the repository link (GitHub, GitLab or Bitbucket). With a folder, the browser leaves out
   libraries, images and build output before handing it to OpenKlock on your machine.
2. **Confirm and start.** Confirm that the code is yours or that you are authorized, then
   click **Iniciar auditoria**. The screen shows the steps and the time left.
3. **Read the result.** The overview shows the risk level and the fixing plan, and the
   report is one click away.

Without AI, auditing OWASP Juice Shop (about 1,200 files) takes about 20 seconds. The images
on this page come from that audit, a deliberately vulnerable application maintained by OWASP
for training.

To leave folders out of the audit (training material, examples, vendored code), add a
`.openklockignore` file to the project root, in the same format as `.gitignore`. Test
folders are already handled: only confirmed secrets produce findings there.

### Overview and fixing plan

<img src="docs/img/painel.png" alt="Overview: risk score, severity breakdown and a fixing plan with four tasks" width="100%">

The risk score (0 to 100) counts only confirmed flaws. Right below it, the **fixing plan**
groups the findings: libraries are updated together, exposed credentials are rotated together
and leads become one review task. In Juice Shop, 42 findings become four tasks. Technical
numbers (CVSS, OWASP Top 10, CWE, files) are one click below.

<img src="docs/img/achado.png" alt="Findings: list on the left, code excerpt, explanation and fix on the right" width="100%">

Findings are read side by side: list on the left, detail on the right, with the excerpt, what
happens, how to fix it, impact, a note for beginners and how it was validated. **Já corrigi**
(already fixed) and **Alarme falso** (false alarm) update the plan and the report, and both can
be undone. Vulnerable libraries have their own table, with a single prompt to update them all. Supported
ecosystems: npm, yarn, pnpm and Bun, Python, PHP, Ruby, Go, Rust, Java and Kotlin (Maven and
Gradle), .NET and Dart.

<img src="docs/img/bibliotecas.png" alt="Libraries table with current version, target version, severity and number of advisories" width="100%">

<img src="docs/img/celular.png" alt="Overview, findings list and detail on a phone" width="100%">

## How each finding is validated

A security tool that raises false alarms loses the trust of its users. So before a finding
reaches the report, it goes through layers that try to prove it wrong:

1. **Found** by one of the search layers: catalog, semantic analysis, secrets,
   dependencies, infrastructure or AI reading. With AI, each file is read together with the
   **stack guides** for the project (Supabase, Firebase, Next.js, Django, PHP and others).
2. **Automatic check, no AI.** Does the file exist? Does the line exist and contain code?
   Is the excerpt identical to the file? Findings that fail are dropped; a mismatched
   excerpt sends the finding back to lead status.
3. **Second read, with AI.** A separate read, with a different prompt and no access to the
   first one's reasoning, gets the finding and the code and tries to disprove it, looking
   for the validation, protection or context that would make it false. The verdict is
   kept, needs validation (with the missing fact) or dropped (with the reason).

Before hunting, OpenKlock maps the project: entry points (routes, server actions, edge
functions, webhooks) with login hints, sensitive components and trust boundaries. The
**Mapa e cobertura** section also shows what each layer reviewed and what was left out.

<img src="docs/img/mapa.png" alt="Project map and coverage" width="100%">

At the end, it drafts a STRIDE threat model with assets, actors, boundaries and, for each
threat, where it could happen in this project, the findings that confirm it and what to
check. It is exported as Markdown and added to the report as an appendix.

<img src="docs/img/ameacas.png" alt="Threat model with STRIDE threats linked to findings" width="100%">

## Fix with AI

Every finding has a **Copiar prompt de correção** (copy fix prompt) button. It builds the
request with file, line, code excerpt, the problem and what to change, plus rules so the AI
tool does not break the rest of the app. Secrets are never included. Each task of the fixing
plan has its own prompt, and one button copies the whole plan in order.

When the same project is audited again, the overview compares it with the previous audit:
how many flaws were fixed, how many are new and how many remain.

<img src="docs/img/comparacao.png" alt="Comparison with the previous audit" width="100%">

## Connect an AI

AI is optional and the key is always yours. In **Configurações**, choose the
provider, paste the key and click **Testar e conectar**. The key lives only in process
memory: it is never written to disk or logs and is gone after a restart.

| Provider | What to provide | Notes |
| --- | --- | --- |
| Anthropic (Claude) | API key from console.anthropic.com | The model is picked for you and can be changed |
| OpenAI or compatible | Key and, for other services, the base URL | Works with OpenRouter, Groq, Gemini, DeepSeek and others |
| Ollama | Nothing | Local and free. The code never leaves the machine |

## What is checked

| | Category | Examples |
| --- | --- | --- |
| 1 | Exposed secrets and credentials | Keys and tokens in code, `.env` committed, `service_role` in browser code |
| 2 | Misconfigured BaaS | Supabase without RLS, `using (true)` policies, public buckets, open Firebase rules |
| 3 | Authentication and authorization | Frontend-only access control, API routes without session, IDOR, unverified JWT |
| 4 | Injection | SQL built by concatenation, shell commands with external data, path traversal, SSTI |
| 5 | XSS | `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, unsanitized user Markdown |
| 6 | CORS, CSRF and headers | Wildcard origin with credentials, cookie mutations without protection, missing CSP and HSTS |
| 7 | SSRF and open redirect | Server requests to user URLs, redirects controlled by a parameter |
| 8 | Uploads and files | Uploads without type and size checks, file names used in paths |
| 9 | Data exposure and errors | Stack traces in responses, debug endpoints, secrets in logs, over-fetching |
| 10 | Dependencies | Packages with published vulnerabilities, missing lockfile, suspicious install scripts |
| 11 | AI feature security | LLM keys in the browser, exposed system prompt, prompt injection, unvalidated model output |
| 12 | Rate limiting and abuse | Login, signup and paid calls without request limits |
| 13 | Business logic | Client-provided prices, mass assignment, unlimited coupons |
| 14 | Build and deploy | Secrets in public-prefixed variables, production source maps, debug mode on |

### Tools

Everything runs locally and the Docker image ships all of them: the OpenKlock catalog (75
checks), [Opengrep](https://github.com/opengrep/opengrep) with 44 OpenKlock rules for Python,
JavaScript, TypeScript, PHP, Java, Go, C# and Ruby, [Trivy](https://github.com/aquasecurity/trivy)
for Dockerfile, Terraform and Kubernetes, [gitleaks](https://github.com/gitleaks/gitleaks)
for secrets, and live lookups to [OSV](https://osv.dev), CISA KEV and EPSS for vulnerable
libraries on every audit. Eleven technology guides (Supabase, Firebase, Next.js,
frontend-only apps, Node.js, Python, Django, PHP, AI, payments and sessions) feed the AI
reading and the second read.

## Report

<img src="docs/img/relatorio.png" alt="PDF report: cover, executive summary and a vulnerability" width="100%">

Available as PDF, DOCX, HTML, Markdown, SARIF (GitHub code scanning), CSV and findings.json,
all with the structure of a professional penetration test report. Set
`OPENKLOCK_REPORT_COMPANY` to put your company on the cover as the assessor.

## Command line and CI

```bash
# audit the current folder and fail on high or critical findings
python -m backend.cli review . --fail-on high --sarif openklock.sarif
```

See [docs/ci.md](docs/ci.md) for GitHub Actions and [.env.example](.env.example) for every
setting.

## Benchmark

Full results are in [docs/desempenho.md](docs/desempenho.md) (Portuguese) and anyone can
reproduce them with `python scripts/benchmark.py`. Version 1.3.0, without AI:

| Measurement | Result |
| --- | --- |
| Labeled cases (vulnerable and safe pair for each flaw) | 14 of 14 flaws found; 2 of 13 safe files flagged |
| [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | 5 of 7 documented flaws found |
| [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | 4 of 5 documented flaws found |
| [DVWA](https://github.com/digininja/DVWA) | 5 of 6 documented flaws found |

## Use it as a skill

The OpenKlock methodology is also available as a skill for coding assistants that support
Agent Skills (Claude Code, Cursor, Codex, OpenCode and others), in
[skills/openklock](skills/openklock).

```bash
npx skills add https://github.com/igordoin/openklock --skill openklock
```

Then ask: "faça uma auditoria de segurança deste projeto" (or "security audit this
project"). The Docker tool runs the deterministic layers (Opengrep, Trivy, gitleaks, OSV,
KEV, EPSS) with or without AI and produces the dashboard and reports; the skill runs inside
your assistant, reads the code in depth and can start from the tool's findings.json.

## Privacy and security

- Without AI, your code never leaves the machine. Dependency analysis sends only package
  names and versions to the public OSV database.
- With AI, the selected files go to the provider you chose, with keys and tokens redacted.
  With Ollama, nothing leaves the machine.
- OpenKlock listens only on localhost, treats file contents as data (instructions inside the
  audited code do not change the analysis), clones only over https without hooks, extracts
  archives safely and deletes the code when the audit ends.

To report a flaw in OpenKlock itself, see [SECURITY.md](SECURITY.md). OpenKlock reads code;
it does not run the application or test live systems, and it does not replace a penetration
test performed by specialists.

## Responsible use

OpenKlock exists to find and fix flaws in your own code, or in code you are authorized to
assess. Every audit requires that confirmation, which is recorded in the report.

## References and credits

OpenKlock's methodology and texts are its own, written in Portuguese. Two open references
inspired the layers in version 1.2, with no text copied: Cloudflare's
[security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT), for mapping
before hunting, coverage tracking, challenging each finding with a different agent and
verifying records before the report; and the open work of Red Hat Product Security
(prodsec-skills and agentic-threat-modeling), for technology guides and threat modeling
from code.

## Author

Created and maintained by **Igor Doin**, cybersecurity researcher and author of books on
cybersecurity and artificial intelligence. [GitHub](https://github.com/igordoin) ·
igordoin@gmail.com

If OpenKlock helped you catch a flaw before shipping, a star helps others find it.

## License

OpenKlock is free and its source code is public, under the
[PolyForm Shield 1.0.0](LICENSE) license. In short, and not as legal text:

- **You may:** use it to audit your own and your company's projects, study the code,
  modify it and share it, including inside companies and in your own commercial projects.
- **You may not:** sell OpenKlock or offer a product or service that competes with it, or
  with what the author offers using OpenKlock, even for free.
- **Other uses:** write to igordoin@gmail.com.

Because of that restriction, OpenKlock is "source available", not "open source" as defined
by the Open Source Initiative. The LICENSE file is the text that applies.

The automated review engine is
[open-code-review](https://github.com/alibaba/open-code-review) (Apache-2.0), used as an
optional external tool.
