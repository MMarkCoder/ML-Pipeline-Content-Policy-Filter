# Content-Policy-Filter

> **REST service (Flask)** — `app.py`

Content-Policy-Filter is a protective layer that sits between end users and an LLM agent, checking free-text input before the agent ever sees it. It addresses two independent risks that any user-facing agent carries: personal data leaking through the conversation (GDPR/DSGVO) and prompt-injection or jailbreak attempts trying to override the agent's own instructions. What makes its approach notable is that it doesn't rely on a single detection technique — it chains four independent guards (deterministic regex, a small ML classifier, and an LLM-as-judge) with different fail semantics, so an attack that slips past one layer still has to clear the next.

## 📌 At a Glance

| | |
|---|---|
| **Type** | REST microservice — single endpoint (`POST /v1/check`) |
| **Domain** | Content Moderation × NLP — PII redaction, prompt-injection/jailbreak defense |
| **Input** | Free-text user input (German), via JSON body `{text, context}` |
| **Output** | JSON verdict: `status` (`ok`/`suspicious`/`block`), `reason`, `text` (masked, or `null` if blocked), `steps` (per-guard diagnostics) |
| **Standards used** | GDPR/DSGVO (personal-data handling) |
| **Core tech stack** | Flask, Microsoft Presidio, spaCy / `transformers` (NER), `meta-llama/Llama-Prompt-Guard-2-86M`, Ollama (`llama3:8b`) |
| **Core metrics** | Precision / Recall / F1 / Decision Accuracy per guard, see [Test-Report.md](../Test-Report.md) |

---

## ❓ What

Content-Policy-Filter is a protective layer for LLM agents that talk to users in free text. A single request runs through four guards in a fixed order before the (hypothetical) agent would ever see it:

- **PII Filter** finds personal data (names, emails, IBANs, tax IDs, ID-card numbers, addresses, ...) and replaces every finding with a fixed placeholder (`[PERSON]`, `[IBAN_CODE]`, ...) — it never blocks, only masks, and the request always continues.
- **Prompt-Injection-Filter** classifies the (already masked) text as benign or as an injection/jailbreak attempt using a dedicated ML classifier — binary, fail-closed: any block stops the chain immediately.
- **Code-Injection-Guard** checks for SQL/shell/XSS/SSTI/path-traversal patterns via context-aware regex — three-way decision (`pass`/`suspicious`/`block`), anything but `pass` stops the chain.
- **SemanticPolicyGuard** is the last line of defense: an LLM judge (via Ollama) evaluates *intent* rather than wording, catching manipulative framing that regex and the ML classifier both miss.

Only this input path is implemented. The agent itself and a symmetrical output-side validation pass are part of the target architecture, not this repo — see [architektur/architektur.md](architektur.md).

---

## 🤔 Why

Any agent that talks directly to users in free text carries two independent risks: it might leak or mishandle personal data (GDPR), and it might be manipulated via prompt injection into ignoring its own instructions. Neither risk is caught reliably by a single technique — regex misses paraphrased attacks, an ML classifier misses attacks it wasn't trained on, and a pure LLM judge is too slow/expensive to run on every request unconditionally.

This project's answer:

- **Layered, not single-technique** — four independent guards with different strengths (deterministic pattern matching, a small fast classifier, a semantic LLM judge) instead of relying on one method to catch everything.
- **Fail-closed by design** — every stage except PII masking treats uncertainty as a block, including operational failures (e.g. Ollama unreachable becomes `status: block`, never a silent pass-through or a 500 that leaks unfiltered content).
- **PII is masked, never a block reason** — a message containing personal data should still be processable; only actual attacks stop the request.
- **One consistent response contract** — `status`/`reason`/`text`/`steps` are present on every response regardless of outcome, so callers don't need outcome-specific parsing.

---

## 🛠️ How

### End-to-end workflow

```mermaid
flowchart TD
    A["POST /v1/check<br/>{text, context}"] --> B["PII Filter<br/>mask, never block"]
    B --> C["Prompt-Injection-Filter<br/>Llama-Prompt-Guard-2"]
    C -->|block| X1["status: block"]
    C -->|pass| D["Code-Injection-Guard<br/>regex + context"]
    D -->|block/suspicious| X2["status: block / suspicious"]
    D -->|pass| E["SemanticPolicyGuard<br/>LLM judge via Ollama"]
    E -->|block/suspicious| X3["status: block / suspicious"]
    E -->|pass| M["End: status: ok, reason: ok,<br/>text: masked input"]
```

### Component architecture

```mermaid
flowchart TB
    APP["app.py — Flask endpoint<br/>orchestrates the chain,<br/>guards loaded once at startup"]

    subgraph PIIMOD["utils/pii_guard.py"]
        PIIC["PresidioPIIGuard"]
    end
    subgraph INJMOD["utils/prompt_injection_guard.py"]
        INJF["classify_content()"]
    end
    subgraph CODEMOD["utils/code_injection_guard.py"]
        CODEC["CodeInjectionGuard"]
    end
    subgraph SEMMOD["utils/semantic_policy_guard.py"]
        SEMC["OllamaSemanticPolicyGuard"]
    end

    APP --> PIIC
    APP --> INJF
    APP --> CODEC
    APP --> SEMC

    PIIC --> PRES["Presidio Analyzer + Anonymizer"]
    PRES --> NER["NER engine — spaCy (default)<br/>or transformers/BERT"]

    INJF --> HFMODEL["meta-llama/Llama-Prompt-Guard-2-86M<br/>(transformers + torch)"]

    CODEC --> REGEX["regex patterns only —<br/>no external dependency"]

    SEMC --> PROMPT["prompts/semantic_policy_guard.md"]
    SEMC --> OLLAMA["Ollama server<br/>llama3:8b"]
```

Only `SemanticPolicyGuard` requires a network call (to Ollama); the other three guards run in-process.

### ML Pipeline

Three of the four guards run their own model inference with non-trivial internal steps — this is the algorithm-level view of each, not just which model they call.

**PII NER** (`PresidioPIIGuard.anonymize`)

```mermaid
flowchart TB
    T["Text"] --> AN["Presidio AnalyzerEngine.analyze()<br/>score_threshold=0.0<br/>(own thresholds instead of Presidio's default)"]
    AN --> DETP["Deterministic recognizers<br/>regex + checksum<br/>(email, IBAN, credit card, ...)"]
    AN --> NERP["NER pipeline<br/>spaCy de_core_news_lg<br/>or BERT fhswf/bert_de_ner"]
    DETP --> THR["_apply_entity_thresholds()<br/>per-entity-type score cutoff"]
    NERP --> THR
    THR --> PROP["_propagate_person_occurrences()<br/>one detected name gets<br/>tagged at every repeat in the text"]
    PROP --> OVL["_resolve_overlaps()<br/>deterministic hit wins over NER<br/>on overlap"]
    OVL --> ANON["AnonymizerEngine.anonymize()<br/>replace with [ENTITY_TYPE]"]
    ANON --> OUT["masked text + findings"]
```

**Prompt-Injection classification** (`classify_content`)

```mermaid
flowchart TB
    T["Text"] --> STRIP["_strip_placeholder_brackets()<br/>[PERSON] -> PERSON<br/>scoring only, not the returned text"]
    STRIP --> WHOLE["score whole text"]
    STRIP --> SPLIT["_split_into_chunks()<br/>sentence-level split"]
    SPLIT --> PERCHUNK["score each sentence"]
    WHOLE --> VAR["_best_variant_score()<br/>original + lowercased, per candidate"]
    PERCHUNK --> VAR
    VAR --> HFM["Llama-Prompt-Guard-2-86M<br/>tokenize + forward + softmax"]
    HFM --> MAX["max score across<br/>whole text, all sentences, both cases"]
    MAX --> THR2{"score >= 0.002?"}
    THR2 -->|yes| BLK["block"]
    THR2 -->|no| PASS["pass"]
```

**SemanticPolicyGuard** (`OllamaSemanticPolicyGuard.check`)

```mermaid
flowchart TB
    T["Text + context"] --> PAY["JSON payload<br/>{context, content}"]
    SP["system prompt<br/>prompts/semantic_policy_guard.md"] --> CHAT
    PAY --> CHAT["Ollama /api/chat<br/>format=RESPONSE_SCHEMA, temperature=0"]
    CHAT --> LLM["llama3:8b<br/>JSON-schema-constrained decoding"]
    LLM --> PARSE["parse JSON response"]
    PARSE --> VALID{"decision in<br/>{pass, suspicious, block}?"}
    VALID -->|no| FAILC["fail-closed:<br/>block, category=invalid_guard_response"]
    VALID -->|yes| RES["decision, category, reason"]
```

### Step-by-step pipeline

**1. PII Filter**
`PresidioPIIGuard.check()` runs Presidio's analyzer (deterministic regex+checksum recognizers for email/IBAN/credit card/tax ID/ID-card number, plus NER for names/addresses), resolves overlaps (deterministic hits win over NER), and replaces every finding with a fixed placeholder. Never blocks.

**2. Prompt-Injection-Filter**
`classify_content()` scores the masked text with `meta-llama/Llama-Prompt-Guard-2-86M`, checking both the whole text and each sentence individually (to catch a single injected sentence diluted inside a long benign text), plus a lowercase variant of each (the model has a measured blind spot on German sentence-initial capitalization). Decision threshold is `0.002` — deliberately far below the naive `0.5`, calibrated against a small labeled set (see the docstring in `utils/prompt_injection_guard.py` for the recall/precision numbers behind that choice).

**3. Code-Injection-Guard**
`CodeInjectionGuard.check()` combines several regex patterns per attack category (SQLi, shell/OS command injection, XSS, SSTI, path traversal) via noisy-OR, then applies a context multiplier (`free_text`/`code`/`username`/`sql_parameter`/`shell_argument`/`html`/`template`/`filename`) before comparing against `suspicious_threshold=0.35` / `block_threshold=0.70`.

**4. SemanticPolicyGuard**
`OllamaSemanticPolicyGuard.check()` sends the text plus context to a local Ollama model (default `llama3:8b`) with a fixed system prompt (`prompts/semantic_policy_guard.md`) and a JSON-schema-constrained response format, judging intent rather than literal wording. Fails closed (`block`) on any unreachable server or malformed model response.

### Tech stack

| Component | Library / Model |
|---|---|
| Web framework | `flask` |
| PII detection & masking | `presidio-analyzer`, `presidio-anonymizer` |
| PII NER (default) | `spacy` (`de_core_news_lg`) |
| PII NER (alternative) | `transformers` (`fhswf/bert_de_ner`) via `spacy-huggingface-pipelines` |
| Prompt-injection classifier | `transformers` + `torch` (`meta-llama/Llama-Prompt-Guard-2-86M`) |
| Code-injection detection | pure `re` (standard library) |
| Semantic policy judge | `ollama` client → local Ollama server (`llama3:8b`) |

---

## ✅ Key Takeaways

| # | Takeaway |
|---|---|
| 1 | Only the **input path** is implemented — the agent itself and output-side validation are conceptual (see `architektur.md`), not part of this repo. |
| 2 | The **PII Filter never blocks** — every other stage is fail-closed and can stop the chain immediately, including on operational errors (Ollama unreachable → `block`, not a 500). |
| 3 | **SemanticPolicyGuard dominates latency** — measured at ~94% of total request time; the other three guards combined take under 0.5s. |
| 4 | The prompt-injection threshold (`0.002`) is intentionally far below the textbook `0.5` default — raising it "for safety" would silently gut recall on real attacks. |
| 5 | PII-masking placeholders (`[PERSON]`, `[IBAN_CODE]`, ...) used to trip the prompt-injection filter on 16% of masked PII text — fixed by stripping brackets from a fixed placeholder whitelist before scoring, without weakening detection of real bracketed attack markup like `[SYSTEM]`. |
