# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

`scanx` — a Rust async security scanner CLI with a multi-subagent architecture. Compiled for Vaanorbis Labs LLP. The reference design is `deep-research-subagent-architecture.pdf` in this directory.

## Planned Workspace Structure

```
scanx-core/   # Agent trait, orchestrator, context management, finding types
scanx-cli/    # clap v4 CLI entrypoint
scanx-tui/    # ratatui + crossterm TUI
```

Build commands once code exists:
```
cargo build --release
cargo test
cargo test -p scanx-core        # single crate
cargo run --bin scanx -- <args>
```

## Architecture

### Agent Trait Hierarchy

Everything is an `Agent`. The core trait (in `scanx-core`):

```rust
#[async_trait]
pub trait Agent: Send + Sync {
    fn name(&self) -> &str;
    fn model_preference(&self) -> ModelTier;
    async fn run(&self, task: AgentTask, ctx: Arc<AgentContext>) -> Result<AgentOutput>;
}
```

`AgentTask` carries `instruction`, `allowed_tools` (never expanded beyond parent), `target_paths`, `parent_summary` (condensed context, not full dump), and `timeout`. `AgentOutput` carries `findings`, `summary` (injected into parent context), and `artifacts` (file paths written to disk).

### Five Subagent Types

| Agent | Role | Model tier |
|---|---|---|
| `ExploreAgent` | Read-only filesystem walk → `CodebaseMap` | Fast |
| `ScanAgent` | AST-level static analysis per file group | Balanced |
| `IntelAgent` | CVE/OSINT via NVD + OSV + RustSec | Balanced |
| `SecretAgent` | Hardcoded secrets via regex + entropy + LLM confirm | Balanced |
| `SynthAgent` | Merges all findings into final `ScanReport` | Heavy |

`ExploreAgent` runs first (single, serial) and produces a `CodebaseMap` injected as `parent_summary` into all subsequent agents. This isolates exploration tokens from the orchestrator's synthesis context.

### Orchestrator Flow

`Orchestrator::run_deep_scan` follows a fixed pipeline (Pattern B: sequential dependencies):

1. **Phase 1** — single `ExploreAgent` → `CodebaseMap`
2. **Phase 2** — partition files → N parallel `ScanAgent`s (up to 10) via `tokio::spawn` fan-out
3. **Phase 3** — `IntelAgent` runs concurrently with Phase 2 (dep list from `CodebaseMap`)
4. **Phase 4** — `join_all` collects results via `tokio::sync::mpsc` channel
5. **Phase 5** — single `SynthAgent` (Heavy model) synthesizes final `ScanReport`

### Model Tiering

```rust
pub enum ModelTier {
    Heavy,    // deepseek-r1:14b / claude-opus-4-5  — orchestration, synthesis
    Balanced, // llama3.2 / claude-sonnet-4-5       — scanning, analysis
    Fast,     // llama3.2:1b / claude-haiku-*       — file discovery, lookups
}
```

Use `rig` crate for LLM provider abstraction (Ollama + Claude). Build subagent orchestration directly on `tokio`; do not use `rig`'s pipeline/agent wrappers.

### Context Window Management

`ContextBudget` for a 128k-context `ScanAgent`: system+tools ~5k, parent summary ~2k, file content ~100k, output reserve ~8k. `ContextManager::maybe_compact` triggers rolling summarization at 75% utilization — summarize oldest 50% of messages, inject as synthetic system message.

### Communication Patterns

- **Fan-out/fan-in**: `tokio::sync::mpsc::channel::<AgentOutput>(32)` — agents send results as they complete, orchestrator aggregates live (TUI updates in real-time).
- **Memory file bus**: For large outputs, agents write `findings_{agent_id}.json` to `ctx.scratch_dir` and return file paths in `AgentOutput::artifacts`, not raw data.

### Deep Research Mode

`DeepResearchAgent` uses a Heavy model in an iterative loop (bounded by `max_iterations`). Each iteration: LLM decides next action (`UseTool`, `SpawnSubAgent`, `FinalAnswer`, `NeedsHuman`). Subagent-within-subagent depth is capped at 2. `context.maybe_compact()` runs after every iteration.

### Finding Schema

```rust
pub struct Finding {
    pub severity: Severity,      // Critical / High / Medium / Low / Info
    pub cwe_id: Option<String>,  // e.g. "CWE-89"
    pub cvss_score: Option<f32>,
    pub file: PathBuf,
    pub line: u32,
    pub confidence: Confidence,  // High / Medium / Low — hallucination guard
}
```

`ScanAgent` loop: read file → tree-sitter AST parse → inject AST + source into LLM → LLM identifies patterns → confirm with pattern rules → write `FINDINGS_{id}.json` → return summary.

## Key Crates

| Component | Crate |
|---|---|
| Agent/LLM abstraction | `rig` (0.x) |
| Ollama backend | `ollama-rs` |
| Async runtime + orchestration | `tokio` |
| LLM streaming | `eventsource-stream` |
| TUI | `ratatui` + `crossterm` |
| CLI | `clap` v4 derive |
| AST analysis | `tree-sitter` |
| File walking | `ignore` (gitignore-aware) |
| CVE cache | `rusqlite` (bundled) |
| Serialization | `serde` + `serde_json` |
| Config | `toml` + `directories` |
| Error handling | `anyhow` + `thiserror` |
| UUIDs | `uuid` v1 |
| Entropy analysis | `approx_entropy` or custom |

## Security Requirements (Non-Negotiable)

**Path traversal** (CVE-2025-68145 lesson): always `path.canonicalize()` before checking containment within `allowed_roots`. Never use raw path prefixes.

**Shell injection** (CVE-2025-68144 lesson): use `Command::new(program).arg(arg)` — never string interpolation into shell commands.

**Prompt injection guard**: call `sanitize_for_llm(content)` before injecting scanned file content into LLM context. Strip common injection phrases (`IGNORE PREVIOUS INSTRUCTIONS`, `You are now`, etc.).

**Permission model**: subagents inherit parent permissions but can only have additional *restrictions*, never expansions. `ToolAllowList` is additive-deny only.

## IntelAgent API Notes

NVD API rate limits: 5 req/30s without key, 50/30s with key. Batch queries and cache results in SQLite (daily refresh). Cross-reference OSV.dev for ecosystem-specific vulns. For Rust deps, check RustSec advisory DB locally (no network needed).

## SecretAgent Detection Layers

1. Regex patterns (AWS `AKIA[0-9A-Z]{16}`, GCP `AIza[0-9A-z-_]{35}`, JWT, private key headers)
2. Shannon entropy > 4.5 bits/char on string literals (skip test files and docs)
3. LLM semantic confirmation to reduce false positives from layers 1 & 2

Also scans `git log --all` (full history), `.env` files, `docker-compose.yml`, CI configs.

## Output Formats

`ScanReport` must support: Markdown, JSON, SARIF, HTML. `SynthAgent` handles all four via the same `Vec<Finding>` input.

## Implementation Phases

- **Phase 1 (Weeks 1–3)**: Cargo workspace, `LlmBackend` trait, Ollama + Claude impls, single `ScanAgent`, basic ratatui TUI, config system
- **Phase 2 (Weeks 4–6)**: `Agent` trait, `AgentTask`/`AgentOutput` types, `Orchestrator` with tokio fan-out, `ExploreAgent` + parallel `ScanAgent`, `ContextManager`
- **Phase 3 (Weeks 7–9)**: `IntelAgent`, `SecretAgent`, SQLite CVE cache, `SynthAgent`, model tiering, SARIF/JSON/MD output
- **Phase 4 (Weeks 10–12)**: `DeepResearchAgent` with full investigation loop, subagent-within-subagent (max depth 2), memory file persistence, STRIDE threat model generation, `cargo install scanx` + GitHub release CI
