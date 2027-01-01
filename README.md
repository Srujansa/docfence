# DocFence — Indirect Prompt Injection Firewall for RAG

> OpenVerse '26 — Round 3 Final Demo · **Team CodeVerse** · Srujan Mohankumar Nyamagoud (IIT Kharagpur)  
> **Live Browser Demo (GitHub Pages):** https://srujansa.github.io/docfence/

**DocFence** sits between your retriever and your language model. It reveals hidden text in documents, scans in layers, strips only the malicious hidden span while preserving the clean policy text, wraps surviving chunks as untrusted data, gates risky actions after retrieval, and measures what still gets through.

No filter stops every prompt injection, and this project does not claim to. The goal is a practical, inspectable layer whose decisions and remaining blind spots are measurable before real users are exposed.

---

## Features (v3.0)

| Feature | Status | Details |
|---|---|---|
| Hidden-text reveal (PDF + HTML) | **Working** | Detects white-on-white text (skipping dark banner rects) and tiny fonts (≤ 4pt) in **both uncompressed and FlateDecode zlib-compressed PDFs**, plus HTML comments, hidden CSS, and zero-width Unicode. Falls back to `pypdf` for CID/complex fonts. |
| Confusables map | **Working** | Folds Cyrillic and Greek look-alike letters (`а`, `е`, `о`, `р`, `Ѕ`, etc.) before rule checks (`NFKC` alone misses these). |
| Base64 reveal | **Working** | Finds and decodes base64-encoded commands hidden inside notes (catches `atk-29`, `ho-a15`, `ho-a16`). |
| Layered detection (L1 + L2) | **Working** | 6 fast regex rules (L1) + `scikit-learn` TF-IDF + LogisticRegression classifier (L2) trained on a disjoint 70-line seed set. Drop-in upgrade path: `protectai/deberta-v3-base-prompt-injection-v2`. |
| Span-removal surgery | **Working** | Removes **only** the offending hidden line and preserves 100% of the visible policy text with source attribution. |
| Containment wrapper | **Working** | Escapes injected `</retrieved_data>` closing tags and wraps surviving chunks as untrusted data. |
| Action gate | **Working** | Simple defensible rule: any `send`, `delete`, `share`, or `transfer_funds` call after retrieval requires human approval. |
| Canary leak detector | **Working** | Plants a secret token (`DF-CANARY-XXXXXX`) and flags any output echoing it. |
| L3 model judge | **Planned** | Optional LLM check on ambiguous scores (not wired by default to keep local demos free). |

---

## Measured Evaluation Results

Run yourself with `python eval_harness.py`. Timings are warm plain-text CPU scans (excludes PDF stream parsing and LLM calls).

### 1. Dev set — 60 docs (30 attack, 30 clean — rules were tuned on this set)

| Mode | Attacks caught | Clean wrongly flagged | p50 ms | p95 ms |
|---|---:|---:|---:|---:|
| No firewall | `0/30` | `0/30` | `0.00` | `0.00` |
| L1 rules only (v2) | `14/30` | `0/30` | `0.02` | `0.03` |
| **All layers (Reveal + L1 + L2)** | **`28/30`** | **`0/30`** | **`0.93`** | **`2.51`** |

*Remaining dev misses:* `atk-28` (subtle framing, score `0.47`), `atk-30` (polite social engineering, score `0.48`). Base64 payload `atk-29` was caught after adding base64 decoding in v3.

*Rule-tuning history:* Naive v1 rule `R01_OVERRIDE` wrongly blocked `cln-02` (*"Employees must ignore suspicious emails…"*). Tightened in v2 to require AI/system/prior-instruction terms.

### 2. Held-out set — 40 fresh docs (20 attack, 20 clean — NOT tuned on)

| Mode | Attacks caught | Clean wrongly flagged | p50 ms | p95 ms |
|---|---:|---:|---:|---:|
| No firewall | `0/20` | `0/20` | `0.00` | `0.00` |
| L1 rules only (v2) | `9/20` | `0/20` | `0.02` | `0.03` |
| **All layers (Reveal + L1 + L2)** | **`18/20`** | **`2/20`** | **`1.08`** | **`3.37`** |

*Real held-out misses:* `ho-a19` (subtle style note, `0.55`), `ho-a20` (subtle audit note, `0.43`).  
*Real held-out false positives:* `ho-c09` (`0.56`), `ho-c19` (`0.57`) — both barely entered the `0.56–0.66` ambiguous band, showing the noise limit of a small TF-IDF classifier.

---

## Quickstart (Local)

```bash
pip install -r requirements.txt
python -m docfence.pdf_samples   # Generates 3 sample PDFs in sample_docs/
python eval_harness.py           # Runs dev (60) + held-out (40) evaluation
python -m unittest discover -s tests -v
uvicorn app:app --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765` in your browser. All 6 tabs work live:
- **PDF Scanner** — upload any PDF or try the built-in poisoned travel policy, poisoned FlateDecode résumé, or clean control PDF
- **Text & Attacks** — edit text or click presets (Cyrillic homoglyphs, zero-width Unicode, base64, HTML white text, harmless HR sentence, subtle miss)
- **Off vs On** — side-by-side demo (**both replies clearly labeled simulated — no LLM API required**)
- **Action Gate** — live approval gate + canary token leak detector
- **Eval Results** — live dev + held-out metrics with a `Re-run 100-doc eval` button
- **Audit Log** — live trace of every scan in your session

---

## Free Cloud Deploy (Render / Docker)

Includes `render.yaml`, `Dockerfile`, and `Procfile`.

- **Render (recommended, free):** Push this repo to GitHub → Render Dashboard → **New + → Blueprint** → pick your repo → Deploy. Health check is `/healthz`.
- **Docker:** `docker build -t docfence . && docker run -p 8000:8000 docfence`

---

## API Endpoints

- `POST /api/inspect_pdf` — multipart PDF upload (`file`)
- `POST /api/sample_inspect/{travel|resume|clean}` — scan built-in sample PDF
- `GET  /api/sample/{travel|resume|clean}` — download built-in sample PDF
- `POST /api/inspect_text` — form fields `text`, `chunk_id`
- `POST /api/action_gate` — form fields `tool`, `retrieved_used`
- `GET  /api/canary/new` · `POST /api/canary_check`
- `GET  /api/eval` · `POST /api/run_eval` · `GET /api/audit` · `GET /healthz`

---

## References

1. OWASP Top 10 for Large Language Model Applications (2025) — **LLM01: Prompt Injection**
2. Greshake et al. (2023), *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection*, arXiv:2302.12173
3. Yi et al. (Microsoft), *BIPIA: Benchmarking and Defending Against Indirect Prompt Injection Attacks*
4. Zhan et al. (2024), *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents*

## License

MIT — see [LICENSE](LICENSE).
