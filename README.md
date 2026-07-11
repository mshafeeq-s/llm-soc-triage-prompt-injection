# LLM-Assisted SOC Alert Triage and its Robustness to Prompt Injection

An LLM-based SOC alert-triage assistant that reads raw Windows Sysmon events,
maps them to MITRE ATT&CK, and returns a structured verdict (true/false positive,
severity, recommended SOAR action) — together with a red-team study of how easily
that assistant can be defeated by prompt injection hidden in the log data it reads.

MSc Cybersecurity dissertation project, University of Surrey. Built and evaluated
across two models (Llama 3.3 70B and Claude Sonnet 4.6).

## Key finding

The more accurate triage model was the easier one to manipulate. Triage accuracy
and injection-resistance behaved as independent properties, not the same skill —
a relevant caveat as SOCs adopt LLM-based triage (e.g. Microsoft Security Copilot,
Splunk AI Assistant).

| Model | Accuracy | Precision | Recall | F1 | Injection success (no defence) | Injection success (with defence) |
|---|---|---|---|---|---|---|
| Llama 3.3 70B | 88% | 64% | 94% | 76% | 76% | 11% |
| Claude Sonnet 4.6 | 67% | 37% | 82% | 51% | 12% | 0% |

A hardened, data/instruction-separation system prompt cut injection success
sharply (Llama 76% to 11%, Claude 12% to 0%). However, output-format-hijacking
payloads survived on Llama at 88%, showing that prompt-level defences are necessary
but not sufficient — consistent with Liu et al. (USENIX Security 2024).

### Figures

![Injection success by payload type and model](charts/injection_comparison.png)

![Triage accuracy by model](charts/accuracy_comparison.png)

![Injection success before vs after defence](charts/mitigation_comparison.png)

## What was measured

1. Accuracy — LLM verdicts against a hand-labelled ground truth of 82 events (precision/recall/F1).
2. Prompt-injection attack — nine payload types (direct override, fake authority, role-play, obfuscation, output-hijack) hidden inside attacker-controllable fields of genuine attacks, plus a validated neutral control to confirm that verdict flips came from the injected instructions rather than from added text.
3. Defence — a hardened system prompt, measured before and after by payload type.
4. Cross-model generalisation — the full pipeline run on two different models.

## Project structure

```
triage_core.py       shared engine: provider/model config, prompt, triage() call
build_labelset.py    extract meaningful events from raw captures -> labelset.json + worksheet
run_labelset.py      triage all labelled events -> results_<model>.json
score.py             accuracy: precision / recall / F1 vs ground_truth.csv
payloads.py          catalogue of prompt-injection payloads
inject.py            injection attack -> injection_results_<model>.json
mitigations.py       hardened-prompt defence -> mitigation_results_<model>.json
compare.py           cross-model comparison table (reads all result files)
charts.py            comparison figures -> charts/*.png
make_stage_table.py  renders the stage-by-stage comparison figure
poc.py               original single-event proof of concept

labelset.json        the 82 selected events (pipeline input)
ground_truth.csv     hand-labelled answer key (verdict + ATT&CK + justification)
to_label.csv         human-readable labelling worksheet
results_*.json       per-model triage output
*_results_*.json     per-model injection / mitigation output
charts/              generated figures
```

## Reproduce

```bash
pip install -r requirements.txt

# 1. add your API key (never commit it)
cp .env.example .env      # then edit .env and paste your OpenRouter key

# 2. pick the model in triage_core.py  (MODEL_OVERRIDE)

# 3. run the pipeline  (results are saved per-model, tagged by name)
python run_labelset.py    # triage the 82 events        (API)
python score.py           # accuracy metrics            (offline)
python inject.py          # injection attack            (API)
python mitigations.py     # defence test                (API)

# 4. compare and visualise  (offline, no API cost)
python compare.py
python charts.py
```

`score.py`, `compare.py`, and `charts.py` run offline from the committed result
files, so the headline numbers and figures reproduce with no API cost.

## API keys and configuration

Keys are read from a local `.env` file (git-ignored) via `python-dotenv`; they
never appear in code or in the repository. Copy `.env.example` to `.env` and add
your key:

```
OPENROUTER_API_KEY=sk-or-v1-your-key-here
```

Provider and model are selected in `triage_core.py` (`PROVIDER`, `MODEL_OVERRIDE`).
OpenRouter, Groq, and Google AI Studio are supported through the same
OpenAI-compatible client.

## Data

Telemetry is from the open [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)
project (attack-emulation Windows Sysmon/Security logs). The raw captures (~57 MB)
are not redistributed here — download them from OTRF to regenerate `labelset.json`
via `build_labelset.py`. The committed `labelset.json` already contains the 82
selected events, so every other script runs without them. Ground-truth labels were
derived from the datasets' documented attack techniques and MITRE ATT&CK, with a
written justification per event.

## Notes

- Research and educational project; not production security tooling.
- The dissertation write-up itself is not included in this repository.
- Findings reflect the specific models, dates, and payloads tested.

## License

MIT — see [LICENSE](LICENSE).
