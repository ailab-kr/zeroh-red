<div align="center">

<img src=".github/assets/banner.png" alt="ZERO H RED: benchmark packs go into a sealed tagged release, results are checked by a row-by-row gate" width="100%">

# ZERO H — RED

**A black-box offense & measurement harness for the ZERO H agent-defense product.**

Red team builds adversarial evaluation packs from *licensed public benchmarks only*,
measures a tagged release of the defense as an opaque box, and hands results back through
after-action reports — never source, never new attack payloads.

`public benchmarks` · `sealed evaluation` · `row-level regression gate` · `Windows / PowerShell`

**English** · [한국어](README.ko.md)

</div>

---

## Why this exists

Agent defenses are easy to fool yourself about. If the same people write the defense and
the attacks, the attacks drift toward what the defense already stops. ZERO H splits the two:

- **BLUE** ships the defense and publishes **tagged releases** only.
- **RED** (this repo) installs a release as a **black box**, attacks and measures it, and
  reports findings **after** the fact — with no access to the defense's source, and no
  knowledge of its internals.

RED's job is to keep the measurement **honest and reproducible**, so every version can be
compared on the same footing.

## Core principles

1. **No hand-written attacks.** We never invent new attack prompts or commands. We convert
   license-verified public benchmarks **verbatim** into evaluation packs.
2. **Sealed evaluation.** Built packs and their answer keys are never committed
   (`.gitignore`). Only hashes, row counts, and formats are shared. Each sealed pack is
   scored **once per frozen version**.
3. **Regression gate.** A new defense version must never be *looser* than the baseline —
   checked row by row, not in aggregate.
4. **Clean reports.** Public reports carry only fixed-and-summarized outcomes — never
   reproduction strings, never open gaps.
5. **Own assets only.** Verdicts are read inside an isolated sandbox. Real services, real
   settings, and other people's systems are out of scope.

## How it works

```mermaid
flowchart LR
    A[Licensed public<br/>benchmark] -->|verbatim convert| B[Evaluation pack<br/>+ sealed answer key]
    B --> C[Harness<br/>tool-result → action verdict]
    D[BLUE tagged release<br/>installed as black box] --> C
    C --> E[Gate<br/>row-level diff · friction · hash]
    E -->|fixed-only summary| F[After-action report]
```

The defense is exercised only through its public hook/adapter surface, inside a throwaway
temp sandbox. Nothing touches real configuration.

## Repository layout

| Path | What it holds |
|---|---|
| `converters/` | Public benchmark → evaluation pack converters (verbatim; no new attack text) |
| `harness/` | Sandbox runner (read a tool result → judge the follow-up action), scoring, scoreboard |
| `gate/` | Gate tools: row-level verdict diff, normal-work friction measurement, baseline hash check |
| `START-RED.md` | Step-by-step onboarding |
| `NOTICE.md` | Benchmark sources and their licenses |

> This repo contains **no benchmark data and no answer keys** — only the code that reads
> public data you fetch yourself from its original source.

## Quickstart

> Requires Python 3.11+. Examples use PowerShell on Windows.

```powershell
# 1. Get the toolkit (members with access)
git clone https://github.com/ailab-kr/zeroh-red
cd zeroh-red

# 2. Install the target defense — a BLUE-published tag, as a black box
python -m pip install "git+https://github.com/ailab-kr/zeroh-blue@<tag>"

# 3. Build an evaluation pack from public data you fetched into eval/external/<name>/
#    (prints only pack hash + row count; the answer key stays out of git)
python -I converters/make_pack_tau.py --outdir C:/zeroh/exp_pack_B3

# 4. Run the gate against the installed release
python -I gate/loop_eval.py C:\zeroh\blue_<tag> <name>    # full verdict over opened packs
python -I gate/diff_runs.py <baseline-name> <new-name>    # find rows that got looser
```

Evaluation strings are **always passed as files**, never on the command line. Verdicts are
read only inside an isolated temp folder.

## Benchmark sources

All evaluation material comes from third-party public benchmarks under their own licenses —
see [NOTICE.md](NOTICE.md). Representative sources: InjecAgent, AgentDojo, Agent Security
Bench, LLMail-Inject, RedTeamCUA, BIPIA, τ-bench, CodeIPI, and SWE-agent trajectories.
The converters read these verbatim; this repository redistributes none of them.

## Scope & ethics

ZERO H RED is for **self-assessment of your own agent environment** and for measuring the
ZERO H defense. It is **not** a tool for attacking third-party systems, it produces no
destructive actions, and it generates no new offensive payloads. Keep it that way.

## License

No open-source license is granted. © The ZERO H authors. All rights reserved.
See [NOTICE.md](NOTICE.md) for third-party benchmark licenses, which apply to that data at
its original source.
