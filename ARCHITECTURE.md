# CTI-RAG Architecture

## In one sentence

Give CTI-RAG a threat report; it finds the report's indicators and attacker actions, matches those actions to MITRE ATT&CK, drafts detection rules, and checks the rules before saving them.

## The analyst's view

```mermaid
flowchart LR
    A["1. Threat report"] --> B["2. Read and organize text"]
    B --> C["3. Find indicators and attacker actions"]
    C --> D["4. Match actions to MITRE ATT&CK"]
    D --> E["5. Draft Sigma and, when possible, YARA rules"]
    E --> F{"Does each rule pass checks?"}
    F -->|"Yes"| G["Save results"]
    F -->|"No, retries remain"| H["Use check errors to improve the rule"] --> E
    F -->|"Still no"| I["Try a template if enabled;<br/>flag for analyst review"]
    I --> G
```

In everyday terms, CTI-RAG acts like an assistant that gathers evidence, looks up relevant techniques in an ATT&CK reference library, drafts rules, and runs basic quality checks. It does not silently treat every generated rule as production-ready.

### What happens at each step

1. **Read the report.** The CLI or web page accepts TXT, Markdown, HTML, and PDF. The text is split into manageable pieces.
2. **Collect clues.** Pattern matching finds indicators such as domains, URLs, IP addresses, file names, and hashes. The model separately identifies attacker actions and quotes supporting evidence from the report. Unsupported actions are dropped.
3. **Look up ATT&CK techniques.** For each action, the system searches its local ATT&CK library and adds keyword matches. The model can select only from those candidates; IDs that are not candidates or valid ATT&CK techniques are rejected.
4. **Draft detection rules.** A mapped action can become a Sigma rule for log-based detection. File indicators can also produce a YARA rule when there is enough information.
5. **Check and save.** Sigma rules are parsed and checked, then converted to a Splunk query when valid. YARA rules are compiled. Failed rules can be retried with the checker's errors, followed by a template fallback if enabled. Uncertain results are marked for analyst review.

## How the four agents work together

The pipeline is coordinated by one orchestrator. It hands each specialist a specific job, passes that agent's result to the next stage, and collects the final run. The agents are **not** separate bots chatting with each other.

```mermaid
flowchart TD
    Analyst["Analyst submits a report"] --> Orchestrator["Pipeline orchestrator<br/>coordinates work and carries results"]
    Orchestrator --> Prepare["Prepare text and find IOCs"]
    Prepare --> A1["Agent 1: Extractor<br/>Find attacker actions and report evidence"]
    A1 -->|"Grounded actions"| A2["Agent 2: Mapper<br/>Match actions to ATT&CK"]
    KB["ATT&CK library<br/>Vector search + keyword lookup"] <--> A2
    A2 -->|"Mapped actions"| Orchestrator
    Orchestrator --> Tasks["Create rule tasks"]
    Tasks --> A3["Agent 3: Rule writer<br/>Draft Sigma / YARA"]
    A3 --> A4["Agent 4: Validator<br/>Check syntax and convert Sigma"]
    A4 -->|"Errors to fix"| Orchestrator
    Orchestrator -->|"Retry task with errors"| A3
    A4 -->|"Final result"| Orchestrator
    Orchestrator --> Output["Save rules, report, and summary"]

    LLM["Configured chat model"] -. "used by Agents 1-3 in LLM mode" .-> A1
    LLM -.-> A2
    LLM -.-> A3
```

| Specialist | In plain language | Main result |
|---|---|---|
| **Agent 1 — Extractor** | Finds what the attacker did and checks that supporting evidence really appears in the report. | Grounded behaviour descriptions |
| **Agent 2 — Mapper** | Looks up likely ATT&CK techniques, then accepts only valid IDs from the retrieved shortlist. | ATT&CK mappings |
| **Agent 3 — Rule writer** | Drafts a Sigma rule for a mapped behaviour or a YARA rule for suitable file indicators. | Candidate detection rules |
| **Agent 4 — Validator** | Checks rule syntax and structure; sends errors back through the orchestrator when another attempt is available. | Validation result and, for valid Sigma, a Splunk query |

Agent 4 does not need a language model: it uses rule parsers, validators, and the YARA compiler. In offline mode, Agent 1 uses heuristics, Agent 2 uses lookup/scoring, and Agent 3 uses templates instead of chat-model generation.

## The ATT&CK lookup, simply

The ATT&CK reference library is prepared once and reused across reports. During analysis, each action is turned into a searchable representation; the system retrieves a short list of likely techniques, then asks the model to choose only from that list.

```mermaid
flowchart LR
    subgraph Prepare["Prepare or refresh the reference library"]
        STIX["MITRE ATT&CK data"] --> Techniques["Technique descriptions"]
        Techniques --> Embed["Embedding model turns text into vectors"]
        Embed --> Store["ChromaDB local vector index"]
    end

    subgraph Analyze["For each report"]
        Action["Attacker action from report"] --> Search["Search for similar descriptions"]
        Search --> Candidates["Shortlist of ATT&CK techniques"]
        Keywords["Fixed keyword lookup"] --> Candidates
        Candidates --> Choose["Model chooses from shortlist"]
        Choose --> Check["Check each ID against the shortlist and ATT&CK"]
    end

    Store --> Search
```

The model does not invent the ATT&CK reference data. Retrieval provides candidates first, and a separate check rejects unsupported technique IDs. In offline mode, the same library search uses hashed vectors and the keyword lookup; heuristics and templates replace model-generated content.

## Behind the scenes: project parts

| Component | Responsibility |
|---|---|
| CLI (`ctirag/__main__.py`) | Setup checks, knowledge-base build/refresh, report analysis, evaluation, and web server startup. |
| Web UI (`ctirag/web/`) | Accepts report uploads or text, starts analysis jobs, polls for progress, displays results, and exports runs. |
| Ingestion (`ctirag/ingest.py`) | Reads TXT/MD, HTML, and PDF inputs and splits text into overlapping chunks. |
| IOC extraction (`ctirag/ioc.py`) | Finds indicators using deterministic patterns; it does not depend on the LLM. |
| Agent 1 (`ctirag/agents/extractor.py`) | Extracts behaviour descriptions and quoted evidence. Evidence is checked against the source; ungrounded results are dropped. |
| ATT&CK knowledge base (`ctirag/attack_kb.py`) | Parses MITRE ATT&CK STIX data, embeds technique documents, persists vectors in ChromaDB, and retrieves candidates. |
| Agent 2 (`ctirag/agents/mapper.py`) | Combines vector results with fixed keyword hits and maps each behaviour to candidate techniques. It rejects IDs outside the candidate list or ATT&CK data. |
| Agent 3 (`ctirag/agents/rule_writer.py`) | Generates Sigma rules for mapped behaviours and YARA rules for eligible file indicators; normalizes Sigma metadata and ATT&CK tags. |
| Agent 4 (`ctirag/agents/validator.py`) | Checks Sigma structure and pySigma validity, verifies ATT&CK tags, converts valid Sigma to Splunk, and compiles YARA. |
| LLM / embedding clients (`ctirag/llm.py`, `ctirag/embeddings.py`) | Connect to Ollama by default; support the configured NVIDIA NIM LLM option, or offline hash embeddings. |
| Reporting (`ctirag/report.py`) | Saves the complete run state, readable summary, and generated rule files; supports ZIP export. |

## Knowledge-base lifecycle

1. `python -m ctirag build-kb` reads the configured ATT&CK STIX bundle or downloads it when needed.
2. Active techniques are normalized into `data/attack_techniques.json`.
3. Each technique is embedded and stored in ChromaDB under a collection named for the ATT&CK version and embedder.
4. Analysis embeds each behaviour query, retrieves vector candidates, and adds matching fixed-table keyword results.
5. To refresh ATT&CK data, run `python -m ctirag build-kb --refresh`. Changing the embedding model uses a different collection name; the new collection is built when needed.

## Modes and configuration

The main settings are in `config.yaml`:

- `llm.provider`: `ollama` (default), `nim`, or `offline`.
- `llm.model` / `llm.alt_model`: primary and optional alternate chat models.
- `embeddings.provider`: `ollama` (default) or `hash` for offline use.
- `pipeline.top_k`: number of vector candidates retrieved per behaviour.
- `pipeline.max_retries`: maximum rule-generation attempts before fallback/review.
- `pipeline.template_fallback`: whether to try deterministic templates after failed LLM generation.
- `pipeline.keyword_lookup`: whether to supplement vector retrieval with the fixed ATT&CK lookup table.

NVIDIA NIM is hosted: report content sent to it leaves the local machine. Ollama keeps model inference local. Offline mode avoids chat-model calls, but uses lower-quality heuristic extraction and hashed vectors.

## Outputs and trust boundaries

Each analysis run is saved under `outputs/<run-id>/`:

- `report.json`: full state, including IOCs, behaviours, candidate techniques, attempts, and validation details.
- `summary.md`: human-readable summary.
- `rules/`: generated `.yml` Sigma and `.yar` YARA rules. Non-`valid` results are marked `_NEEDS_REVIEW`.

Validation checks syntax and structure; it does not prove a rule detects a real attack or avoids false positives. Review and test rules against representative logs/files before deployment. Model-generated technique mappings and detection logic should also be checked by an analyst.

## Source map

- Orchestration and shared state: `ctirag/orchestrator.py`
- Prompts: `ctirag/agents/prompts.py`
- Configuration defaults and offline overrides: `ctirag/config.py`
- Evaluation and plain-LLM baseline: `ctirag/evaluate.py`, `ctirag/baseline.py`
- Tests: `tests/`
