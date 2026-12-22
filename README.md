# DocuMind AI — Secure Multilingual PDF Intelligence

Local PDF question answering (English / हिन्दी / ગુજરાતી) with a defense-in-depth security layer.

## Run
```bash
pip install -r requirements.txt              # core + transformers/torch (as in your original project)
pip install -r requirements-optional.txt     # optional: OCR, NER, cross-language search
streamlit run app.py                         # keep the .streamlit/ folder next to app.py (upload cap 1024 MB)
python app.py --self-test                    # 18 unit tests
python app.py --red-team                     # attacks the app's own defenses, prints what was caught / missed
```
Test files: `test_pdfs/` (read `test_pdfs/TEST_GUIDE.md`). Datasets: `qa_dataset.csv` (English), `indic_qa_dataset.csv` (Gujarati/Hindi/English).

## Gujarati / Hindi notes
- Text extraction depends on how the PDF encodes its font. If the Pages Inspector shows broken text, the app warns "looks GARBLED". Turn on **OCR** to re-read those pages.
- OCR needs the Tesseract program with language packs `eng guj hin`, plus `pip install pytesseract pypdfium2`. Change languages with `DOCUMIND_OCR_LANGS` (default `eng+guj+hin`).

## Environment variables
| Variable | Purpose |
|---|---|
| `DOCUMIND_ADMIN_PASSCODE`, `DOCUMIND_VIEWER_PASSCODE` | Enable login + roles (server-wide) |
| `DOCUMIND_AUDIT_KEY` | HMAC-key the audit chain |
| `DOCUMIND_DATA_PASSPHRASE` | Encrypt the audit log at rest |
| `DOCUMIND_MODEL_REVISIONS` / `DOCUMIND_MODEL_SHA256` | Pin model revisions / refuse a weights hash mismatch (the sidebar shows the hash it computed) |
| `DOCUMIND_MAX_FILES` / `_MAX_FILE_MB` / `_MAX_PAGES` | Upload guardrails (keep `_MAX_FILE_MB` in sync with `.streamlit/config.toml`) |
| `DOCUMIND_OCR_LANGS` | Tesseract languages |
| `DOCUMIND_ALLOW_REMOTE_LLM=1` | Allow a non-loopback Ollama host (off by default) |

## Measured by the author (build environment, no neural-model downloads)
18/18 unit tests pass • red-team: 64 of 69 attacks caught, 3 missed, 2 documented limitations, 0 false positives on 4 legitimate-content controls (developer-written, not independent) • 302 MB / 3000-page PDF: 10.8 s extraction, 1.1 s index, 42 ms search • ML injection classifier: weak on paraphrases (fresh-set recall 30%, no false alarms on 90 benign sentences).
**Not measured:** neural QA models, multilingual embeddings, spaCy NER, Docker build, browser upload above 200 MB, public SQuAD/XQuAD scores.

## Add your own engine
```python
register_engine("my_engine", "My model", lambda **p: (MyEngine(), None))
# MyEngine().__call__(question=..., context=...) -> {"answer": str, "score": float}
```

## Decrypt an encrypted export
```python
from app import decrypt_with_passphrase
open("history.csv","wb").write(decrypt_with_passphrase(open("pdf_qa_history.csv.enc","rb").read(), "your passphrase"))
```

## Honest limits
Paraphrased / romanised injection text can evade filters • names in plain prose are missed without spaCy • tamper indicators are heuristic • digital signatures are not cryptographically validated • Streamlit passcodes are not a replacement for SSO • uploads are held in RAM • see the in-app *Security Center → Status & Threat model*.
