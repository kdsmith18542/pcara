use std::net::IpAddr;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use pcara_ai::{
    AnthropicProvider, EgressPolicy, GeminiProvider, LocalOpenAiProvider, MiMoProvider,
    MuseProvider, OpenAiProvider, OpenCodeGoProvider, OpenRouterProvider,
};
use pcara_analyzers::{analyze_python_directory, export_sarif, import_sarif};
use pcara_core::{language_inventory, scan, scan_with_cache, EngineError, ScanConfig, ScanResult};
use pcara_cryptosec::{
    apply_triage, build_audit_with_options, build_bundle_with_key, collect_dependency_metadata,
    compare_audits, evaluate_gate, export_triage_decisions, generate_hybrid_keypair_files,
    generate_keypair_files, load_audit_directory, load_bundle_public_key_file,
    load_bundle_signing_key_file, load_revoked_keys_file, load_trusted_bundle_keys_file,
    normalize_cargo_test_output, normalize_forge_test_results, parse_threat_model,
    parse_triage_decisions, render_comparison_markdown, render_gate_text, render_html,
    render_markdown, render_triage_decisions_json, test_results_from_worker,
    verify_bundle_file_with_options, write_audit, write_bundle_file,
    write_sidecar_files_from_audit, AnalyzerInput, AuditOptions, AuditStatus, BundlePublicKey,
    BundleVerifyOptions, CryptoSecError, GateOptions, ReviewServer, WorkerTestFormat,
    BUNDLE_HYBRID_SIGNATURE_ALGORITHM, MAX_AUDIT_SIDECAR_BYTES, MAX_TEST_RESULTS_BYTES,
};
use pcara_cryptosec::{
    check_archive_against_sums, parse_release_signature, sign_release_file,
    verify_release_signature, BundleSigningKey, ReleaseVerifyOptions,
};
use pcara_cryptosec::{
    load_worker_profile, plan_worker_command, run_worker, PlanInputs, WorkerPlatform,
    WorkerRunRequest, WorkerRunStatus, MAX_WORKER_PROFILE_BYTES,
};
use pcara_export::{
    compare_snapshots, detect_artifact, graph_to_dot, graph_to_graphml, graph_to_jsonl, read_json,
    snapshot_report_markdown, snapshot_to_jsonl, validate_document, validate_export_pair,
    write_bytes_file, write_check_output, write_scan_output, ArtifactKind, ExportError,
};
use pcara_extension::{
    load_manifest, validate_request_value, AdapterConfig, ExtensionError, ProcessAdapter,
};
use pcara_project::DiscoveryError;
use pcara_rules::Severity;
use pcara_semantic::LanguageCapability;
use pcara_store::{StoreError, Workspace};
use serde::Serialize;
use serde_json::Value;

mod config;
mod mcp;
mod polyforge;
mod ui;

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_GATE_FAILED: i32 = 3;
const EXIT_PARTIAL: i32 = 4;

const DEFAULT_AI_REVIEW_PROVIDER: &str = "opencodego";
const DEFAULT_OPENCODE_GO_MODEL: &str = "deepseek-v4.1-flash";

#[derive(Debug, Parser)]
#[command(
    name = "pcara",
    version,
    about = "PCARA repository intelligence engine (Phase 2 HTTP bridge slice)",
    long_about = "Deterministic, local repository analysis. No database server, queue, vector store, network or AI is required."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyse a repository and write snapshot.json plus graph.json.
    Scan(ScanArgs),
    /// Scan, then run the open rule checks; write findings.json, findings.sarif
    /// and check.json next to the snapshot.
    Check(CheckArgs),
    /// Report detected languages and achieved capability tiers.
    Languages(LanguagesArgs),
    /// Validate a snapshot, graph, or an export directory pair.
    Validate(ValidateArgs),
    /// Export a graph in JSON, JSONL, DOT or GraphML.
    Graph(GraphArgs),
    /// Export a snapshot or human report (JSONL, Markdown, DOT, GraphML).
    Export(ExportArgs),
    /// Write the embedded published JSON Schemas to a directory.
    Schemas(SchemaArgs),
    /// Validate an external extension manifest or run a bounded process adapter.
    Extension(ExtensionArgs),
    /// Run the ported legacy v1 Python analyzer and emit normalized findings.
    AnalyzeV1(AnalyzeV1Args),
    /// Import SARIF 2.1.0 results as normalized findings or export findings as SARIF.
    Sarif(SarifArgs),
    /// Optional CryptoSec static-audit module (EVM contracts and Rust projects).
    #[command(name = "cryptosec")]
    CryptoSec(CryptoSecArgs),
    /// PolyForge passive workspace, graph, task plan, affected, lockfile and CI helper.
    #[command(name = "polyforge")]
    PolyForge(polyforge::PolyForgeArgs),
    /// Sign PCARA's own release checksums, or verify a downloaded release
    /// (hybrid Ed25519 + ML-DSA-65, ADR-0030).
    Release(ReleaseArgs),
    /// Inspect optional AI provider/egress status without making network calls.
    Ai(AiArgs),
    /// Compare two snapshots at file and symbol identity level.
    Compare(CompareArgs),
    /// Run a deterministic read-only graph query.
    Query(QueryArgs),
    /// Compute reverse blast-radius impact for a changed file or symbol.
    Impact(ImpactArgs),
    /// Inspect or operate a local SQLite/content-addressed workspace.
    Workspace(WorkspaceArgs),
    /// Check local readiness: schemas, grammars, workspace and version.
    Doctor(DoctorArgs),
    /// Run a local stdio Model Context Protocol (MCP) server for AI harnesses.
    Mcp(McpArgs),
    /// Serve a read-only local browser dashboard for PCARA exports and CryptoSec audits.
    Ui(UiArgs),
}

#[derive(Debug, clap::Args)]
struct ScanArgs {
    /// Repository directory to analyse.
    path: PathBuf,
    /// Directory to write snapshot.json and graph.json into.
    ///
    /// Defaults to `pcara-out` in the current working directory.
    #[arg(long, value_name = "DIR", default_value = "pcara-out")]
    output: PathBuf,
    /// Also store the immutable snapshot/graph in `<workspace>/.pcara`.
    #[arg(long, value_name = "DIR")]
    workspace: Option<PathBuf>,
    /// Disable incremental parse-cache reads/writes for this scan.
    #[arg(long)]
    no_cache: bool,
    /// Analysis profile name recorded in the snapshot.
    #[arg(
        long,
        default_value = "default",
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    profile: String,
    /// Overwrite a non-empty output directory.
    #[arg(long)]
    force: bool,
    /// Print a machine-readable summary to stdout.
    #[arg(long)]
    json: bool,
    /// Exit 0 even when some files were only partially analysed.
    #[arg(long)]
    allow_partial: bool,
    /// Maximum size of one file in bytes.
    #[arg(long, default_value_t = pcara_project::DEFAULT_MAX_FILE_SIZE_BYTES)]
    max_file_size: u64,
    /// Follow symbolic links, refusing targets outside the repository root.
    #[arg(long)]
    follow_symlinks: bool,
    /// Include hidden files and directories.
    #[arg(long)]
    include_hidden: bool,
}

#[derive(Debug, clap::Args)]
struct CheckArgs {
    #[command(flatten)]
    scan: ScanArgs,
    /// Exit 3 when any finding has this severity or higher.
    #[arg(long, value_name = "SEVERITY", value_parser = ["info", "low", "medium", "high", "critical"])]
    fail_on: Option<String>,
}

#[derive(Debug, clap::Args)]
struct LanguagesArgs {
    /// Repository directory to inspect.
    path: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct ValidateArgs {
    /// Snapshot/graph files, or an export directory containing both.
    #[arg(required = true, num_args = 1..=2)]
    paths: Vec<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct GraphArgs {
    /// graph.json, an export directory, or a repository to scan.
    path: PathBuf,
    /// Output format: json, jsonl, dot or graphml.
    #[arg(long, default_value = "json")]
    format: String,
    /// Write to a file instead of stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct ExportArgs {
    /// snapshot.json, graph.json, or an export directory.
    path: PathBuf,
    /// Output format: jsonl, markdown, dot or graphml.
    #[arg(long, default_value = "markdown")]
    format: String,
    /// Write to a file instead of stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct SchemaArgs {
    /// Directory to write `project-snapshot.schema.json` and `graph.schema.json` into.
    #[arg(long, default_value = ".")]
    output: PathBuf,
}

#[derive(Debug, clap::Args)]
struct AnalyzeV1Args {
    /// Repository directory to analyze.
    path: PathBuf,
    /// Comma-separated analysis types (syntax, dependency, complexity, security, architecture).
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "syntax_analysis,dependency_analysis,complexity_analysis,security_analysis,architecture_analysis"
    )]
    analysis_types: Vec<String>,
    /// Print the full machine-readable result (legacy-shaped output, findings, edges, diagnostics).
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct AiArgs {
    #[command(subcommand)]
    command: AiCommand,
}

#[derive(Debug, Subcommand)]
enum AiCommand {
    /// Show configured provider adapters and the default restrictive egress policy.
    Status {
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, clap::Args)]
struct SarifArgs {
    #[command(subcommand)]
    command: SarifCommand,
}

#[derive(Debug, Subcommand)]
enum SarifCommand {
    /// Import SARIF 2.1.0 results and map them to normalized findings.
    Import {
        /// Path to the SARIF JSON document.
        path: PathBuf,
        /// Snapshot ID (`pcara:sha256:...`) recorded on imported findings.
        #[arg(long)]
        snapshot_id: String,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Export normalized findings (JSON array or object with `findings`) as SARIF 2.1.0.
    Export {
        /// Path to normalized findings JSON.
        findings: PathBuf,
        /// Write SARIF to a file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, clap::Args)]
struct ReleaseArgs {
    #[command(subcommand)]
    command: ReleaseCommand,
}

#[derive(Debug, Subcommand)]
enum ReleaseCommand {
    /// Sign a release's SHA256SUMS with a hybrid key (the release key's owner runs this).
    Sign(ReleaseSignArgs),
    /// Verify a release's SHA256SUMS signature against trusted keys, and
    /// check downloaded archives against SHA256SUMS.
    Verify(ReleaseVerifyArgs),
}

#[derive(Debug, clap::Args)]
struct ReleaseSignArgs {
    /// The release checksum file (normally SHA256SUMS).
    file: PathBuf,
    /// Release tag the signature is bound to, for example v0.3.0.
    #[arg(long)]
    tag: String,
    /// Hybrid private key file written by `pcara cryptosec keygen`. Ed25519-only keys are refused.
    #[arg(long, value_name = "FILE")]
    signing_key: PathBuf,
    /// Where to write the signature (normally SHA256SUMS.sig.json).
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
    /// Overwrite an existing output file.
    #[arg(long)]
    force: bool,
    /// Print a JSON summary to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct ReleaseVerifyArgs {
    /// The release checksum file (normally SHA256SUMS).
    file: PathBuf,
    /// The signature file (normally SHA256SUMS.sig.json).
    #[arg(long, value_name = "FILE")]
    signature: PathBuf,
    /// Trusted release public key file (hybrid key text).
    #[arg(long, value_name = "FILE", required_unless_present = "trusted_keys")]
    public_key: Option<PathBuf>,
    /// Trusted release keys file, for example release-keys/trusted.txt.
    #[arg(long, value_name = "FILE")]
    trusted_keys: Option<PathBuf>,
    /// Revoked keys file, for example release-keys/revoked.txt. Revocation wins over trust.
    #[arg(long, value_name = "FILE")]
    revoked_keys: Option<PathBuf>,
    /// Require the signature to be for this release tag.
    #[arg(long)]
    tag: Option<String>,
    /// Downloaded archive to check against its line in the checksum file (repeatable).
    #[arg(long, value_name = "FILE")]
    archive: Vec<PathBuf>,
    /// Print a JSON summary to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecArgs {
    #[command(subcommand)]
    command: CryptoSecCommand,
}

#[derive(Debug, Subcommand)]
enum CryptoSecCommand {
    /// Classify an EVM or Rust project and normalize imported analyzer results into a static audit.
    Audit(CryptoSecAuditArgs),
    /// Apply human triage decisions to an existing audit and rebuild its artifacts.
    Triage(CryptoSecTriageArgs),
    /// Render a self-contained HTML or Markdown report from an existing audit.
    Report(CryptoSecReportArgs),
    /// Generate a report-bundle signing keypair (hybrid Ed25519 + ML-DSA-65 by default).
    Keygen(CryptoSecKeygenArgs),
    /// Inspect an Ed25519 or hybrid public key and print its key ID.
    InspectKey(CryptoSecInspectKeyArgs),
    /// Build a deterministic, optionally signed report bundle from an audit.
    Bundle(CryptoSecBundleArgs),
    /// Verify a CryptoSec report bundle manifest, file digests, signature and optional revocation list.
    VerifyBundle(CryptoSecVerifyBundleArgs),
    /// Start a loopback-only interactive review server for an audit directory.
    Review(CryptoSecReviewArgs),
    /// Evaluate CI policy criteria against an existing audit and exit 3 on failure.
    Gate(CryptoSecGateArgs),
    /// Compare two audits as a deterministic retest diff.
    Compare(CryptoSecCompareArgs),
    /// Export latest manual-review triage decisions as triage JSON.
    Decisions(CryptoSecDecisionsArgs),
    /// Collect static Foundry/Hardhat dependency metadata from a repository.
    Dependencies(CryptoSecDependenciesArgs),
    /// Normalize externally recorded Foundry `forge test --json` results.
    TestResults(CryptoSecTestResultsArgs),
    /// Opt-in sandboxed worker (ADR-0027): validate profiles and plan sandbox runs.
    Worker(CryptoSecWorkerArgs),
    /// Opt-in AI review of an audit (ADR-0028); sends source to a model only with explicit flags.
    AiReview(CryptoSecAiReviewArgs),
}

#[derive(Debug, clap::Args)]
struct CryptoSecAiReviewArgs {
    /// Existing audit directory (from `pcara cryptosec audit`).
    audit_dir: PathBuf,
    /// Repository the audit was built from; rescanned and checked against the audit's snapshot.
    #[arg(long, value_name = "DIR")]
    repo: PathBuf,
    /// Where to write the `cryptosec-ai-review` JSON; attach it with `cryptosec audit --ai-review`.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
    /// Model provider: `opencodego` (OPENCODE_API_KEY, default), `openrouter`
    /// (OPENROUTER_API_KEY), `openai` (OPENAI_API_KEY), `anthropic`
    /// (ANTHROPIC_API_KEY), `muse` (MODEL_API_KEY), `mimo` (MIMO_API_KEY),
    /// `gemini` (GEMINI_API_KEY), `local` (PCARA_LOCAL_AI_URL) or `replay:FILE`
    /// (recorded answers, no network).
    #[arg(long, value_name = "PROVIDER", default_value = "opencodego")]
    provider: String,
    /// Model to request. Defaults to `deepseek-v4.1-flash` for the default
    /// `opencodego` provider; required for every other provider.
    #[arg(long, value_name = "MODEL")]
    model: Option<String>,
    /// Allow source code to be sent to this hosted provider (the operator must
    /// choose a zero-retention model/account where the provider has no per-request
    /// zero-retention flag).
    #[arg(long, value_name = "PROVIDER")]
    allow_source_egress: Option<String>,
    /// Stop when this many tokens are used (a hosted provider needs this or --max-cost).
    #[arg(long, value_name = "N")]
    max_tokens: Option<u64>,
    /// Stop when this cost is reached, in the provider's reported units.
    #[arg(long, value_name = "AMOUNT")]
    max_cost: Option<f64>,
    /// Most risky areas to review.
    #[arg(long, value_name = "N", default_value_t = pcara_cryptosec::DEFAULT_MAX_AREAS)]
    max_areas: usize,
    /// Overwrite an existing output file.
    #[arg(long)]
    force: bool,
    /// Print the review JSON to stdout as well.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecWorkerArgs {
    #[command(subcommand)]
    command: CryptoSecWorkerCommand,
}

#[derive(Debug, Subcommand)]
enum CryptoSecWorkerCommand {
    /// Validate a worker profile and print its digest. Runs nothing.
    ValidateProfile(CryptoSecWorkerProfileArgs),
    /// Print the OCI runtime spec and runsc arguments for one allowed command. Runs nothing.
    Plan(CryptoSecWorkerPlanArgs),
    /// Run one allowed command under gVisor and write executed-worker evidence (Linux, root).
    Run(CryptoSecWorkerRunArgs),
    /// Rewrite an exported root filesystem tar into a canonical one and print its SHA-256.
    PrepareImage(CryptoSecWorkerPrepareImageArgs),
}

#[derive(Debug, clap::Args)]
struct CryptoSecWorkerPrepareImageArgs {
    /// Uncompressed root filesystem tar, for example `docker export` of a pinned image.
    input: PathBuf,
    /// Canonical tar to write; its SHA-256 is the profile's `image.rootfs_sha256`.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
    /// Overwrite an existing output file.
    #[arg(long)]
    force: bool,
    /// Print a JSON summary instead of text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecWorkerRunArgs {
    /// Worker profile JSON (cryptosec-worker-profile 1.0.0).
    profile: PathBuf,
    /// Allowed command id from the profile.
    #[arg(long, value_name = "ID")]
    command: String,
    /// Toolchain root filesystem archive; must match the profile's image digest.
    #[arg(long, value_name = "ARCHIVE")]
    image: PathBuf,
    /// Repository directory, mounted read-only.
    #[arg(long, value_name = "DIR")]
    repo: PathBuf,
    /// Dependency archive as NAME=ARCHIVE (repeatable); must match the profile's digest.
    #[arg(long, value_name = "NAME=ARCHIVE")]
    dependency: Vec<String>,
    /// Empty or missing directory for worker-result.json, logs and outputs.
    #[arg(long, value_name = "DIR", default_value = "cryptosec-worker-out")]
    out: PathBuf,
    /// runsc binary (default: runsc on PATH). Its version must match the profile.
    #[arg(long, value_name = "PATH")]
    runsc: Option<PathBuf>,
    /// Parent directory for the private work directory (default: the system temp dir).
    #[arg(long, value_name = "DIR")]
    work_dir: Option<PathBuf>,
    /// Print worker-result.json instead of a text summary.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecWorkerProfileArgs {
    /// Worker profile JSON (cryptosec-worker-profile 1.0.0).
    profile: PathBuf,
    /// Print a JSON summary instead of text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecWorkerPlanArgs {
    /// Worker profile JSON (cryptosec-worker-profile 1.0.0).
    profile: PathBuf,
    /// Allowed command id from the profile.
    #[arg(long, value_name = "ID")]
    command: String,
    /// Unpacked toolchain root filesystem directory.
    #[arg(long, value_name = "DIR")]
    rootfs: PathBuf,
    /// Repository directory, mounted read-only.
    #[arg(long, value_name = "DIR")]
    repo: PathBuf,
    /// Unpacked dependency directory as NAME=DIR (repeatable).
    #[arg(long, value_name = "NAME=DIR")]
    dependency: Vec<String>,
    /// gVisor platform to plan for (default: the profile's, with auto resolved from /dev/kvm).
    #[arg(long, value_name = "PLATFORM")]
    platform: Option<String>,
}

#[derive(Debug, clap::Args)]
struct CryptoSecAuditArgs {
    /// Repository directory to classify and audit.
    path: PathBuf,
    /// Directory for audit.json, findings.json, findings.sarif and report.md.
    #[arg(long, value_name = "DIR", default_value = "cryptosec-out")]
    output: PathBuf,
    /// Import SARIF 2.1.0 results produced by a static analyzer (repeatable).
    #[arg(long, value_name = "FILE")]
    sarif: Vec<PathBuf>,
    /// Import Slither `--json` output (repeatable).
    #[arg(long, value_name = "FILE")]
    slither_json: Vec<PathBuf>,
    /// Tool version to record with imported Slither JSON output.
    #[arg(long, value_name = "VERSION")]
    slither_version: Option<String>,
    /// Project-specific threat model JSON (assets/actors/trust_boundaries/assumptions).
    #[arg(long, value_name = "FILE")]
    threat_model: Option<PathBuf>,
    /// Attach validated dependency metadata JSON produced by `pcara cryptosec dependencies` as a recorded sidecar.
    #[arg(long, value_name = "FILE")]
    dependencies: Option<PathBuf>,
    /// Attach validated `cryptosec-economic-inputs` JSON as the `economic-inputs.json` sidecar.
    #[arg(long, value_name = "FILE")]
    economic_inputs: Option<PathBuf>,
    /// Attach validated recorded test-results JSON produced by `pcara cryptosec test-results` as a recorded sidecar.
    #[arg(long, value_name = "FILE")]
    test_results: Option<PathBuf>,
    /// Attach worker-result.json from `pcara cryptosec worker run` as executed-worker evidence.
    #[arg(long, value_name = "FILE")]
    worker_result: Option<PathBuf>,
    /// Attach an AI review of this audit from `pcara cryptosec ai-review` (ADR-0028).
    #[arg(long, value_name = "FILE")]
    ai_review: Option<PathBuf>,
    /// Overwrite a non-empty output directory.
    #[arg(long)]
    force: bool,
    /// Exit 0 even when the PCARA scan analysis is partial.
    #[arg(long)]
    allow_partial: bool,
    /// Print the audit manifest JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecTriageArgs {
    /// Existing CryptoSec audit directory containing audit.json and findings.json.
    audit_dir: PathBuf,
    /// Triage decisions JSON file.
    #[arg(long, value_name = "FILE")]
    decisions: PathBuf,
    /// Output directory (defaults to updating the audit directory in place).
    #[arg(long, value_name = "DIR")]
    output: Option<PathBuf>,
    /// Overwrite a non-empty separate output directory.
    #[arg(long)]
    force: bool,
    /// Print the updated audit manifest JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecReportArgs {
    /// Existing CryptoSec audit directory containing audit.json and findings.json.
    audit_dir: PathBuf,
    /// Report format: html (offline self-contained triage report) or markdown.
    #[arg(long, default_value = "html")]
    format: String,
    /// Write the report to a file instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum CryptoSecKeyAlgorithm {
    /// Ed25519 + ML-DSA-65 (FIPS 204); both halves sign and both must verify.
    Hybrid,
    /// Ed25519 only (not post-quantum).
    Ed25519,
}

#[derive(Debug, clap::Args)]
struct CryptoSecKeygenArgs {
    /// Write the private key (mode 0600 on Unix). Hybrid: `ed25519+ml-dsa-65:<seed hex>:<seed hex>`; Ed25519: 64 hex characters.
    #[arg(long, value_name = "FILE")]
    private_key: PathBuf,
    /// Write the public key. Hybrid: `ed25519+ml-dsa-65:<ed25519 hex>:<ml-dsa-65 hex>`; Ed25519: 64 hex characters.
    #[arg(long, value_name = "FILE")]
    public_key: PathBuf,
    /// Key algorithm.
    #[arg(long, value_enum, default_value_t = CryptoSecKeyAlgorithm::Hybrid)]
    algorithm: CryptoSecKeyAlgorithm,
    /// Overwrite existing key files.
    #[arg(long)]
    force: bool,
    /// Print key paths, public key and key ID as JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecInspectKeyArgs {
    /// Ed25519 (64 hex characters) or hybrid public key file.
    #[arg(long, value_name = "FILE")]
    public_key: PathBuf,
    /// Revoked keys text file to check this key against (JSON adds `revoked`; text adds revocation status).
    #[arg(long, value_name = "FILE")]
    revoked_keys: Option<PathBuf>,
    /// Print key details JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecBundleArgs {
    /// Existing CryptoSec audit directory containing audit.json and findings.json.
    audit_dir: PathBuf,
    /// Output report bundle archive (.tar.gz).
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
    /// Hybrid (Ed25519 + ML-DSA-65) or Ed25519 private key file to sign the bundle.
    #[arg(long, value_name = "FILE")]
    signing_key: Option<PathBuf>,
    /// Overwrite an existing output bundle file.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecVerifyBundleArgs {
    /// CryptoSec report bundle archive (.tar.gz) to verify.
    bundle: PathBuf,
    /// Trusted public key file (Ed25519 or hybrid) expected to have signed the bundle. A hybrid key only accepts hybrid signatures.
    #[arg(long, value_name = "FILE")]
    public_key: Option<PathBuf>,
    /// Trusted keys text file (one Ed25519 or hybrid public key per line, `#` comments allowed); any key in the set may sign.
    #[arg(long, value_name = "FILE")]
    trusted_keys: Option<PathBuf>,
    /// Revoked keys text file (one Ed25519 public key, hybrid public key or `key:sha256:...` key ID per line, `#` comments allowed); signers in this list are rejected even if trusted. Revoking an Ed25519 key also revokes hybrid keys built on it.
    #[arg(long, value_name = "FILE")]
    revoked_keys: Option<PathBuf>,
    /// Reject unsigned bundles even without an expected public key.
    #[arg(long)]
    require_signed: bool,
    /// Reject unsigned and Ed25519-only bundles; require a hybrid Ed25519 + ML-DSA-65 signature.
    #[arg(long)]
    require_post_quantum: bool,
    /// Print verification result JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecReviewArgs {
    /// Existing CryptoSec audit directory containing audit.json and findings.json.
    audit_dir: PathBuf,
    /// Loopback IP address to bind (non-loopback addresses are refused).
    #[arg(long, default_value = "127.0.0.1")]
    bind: IpAddr,
    /// TCP port to bind (0 chooses an ephemeral port).
    #[arg(long, default_value_t = 8765)]
    port: u16,
    /// Print the ready server URL as JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecGateArgs {
    /// Existing CryptoSec audit directory containing audit.json and findings.json.
    audit_dir: PathBuf,
    /// Fail when an open finding has severity at or above this level (critical, high, medium, low, informational).
    #[arg(long, value_name = "LEVEL")]
    fail_on_severity: Option<String>,
    /// Fail when a finding has this status (repeatable, exact match).
    #[arg(long = "fail-on-status", value_name = "STATUS")]
    fail_on_statuses: Vec<String>,
    /// Fail when any finding lacks manual-review evidence.
    #[arg(long)]
    require_reviewed: bool,
    /// Print gate result JSON to stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct CryptoSecCompareArgs {
    /// Baseline CryptoSec audit directory.
    baseline: PathBuf,
    /// Current CryptoSec audit directory.
    current: PathBuf,
    /// Output format: json or markdown.
    #[arg(long, default_value = "json")]
    format: String,
    /// Write comparison output to a file instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct CryptoSecDecisionsArgs {
    /// Existing CryptoSec audit directory containing audit.json and findings.json.
    audit_dir: PathBuf,
    /// Write decisions JSON to a file instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct CryptoSecDependenciesArgs {
    /// Repository directory to inspect statically (no package manager/build execution).
    path: PathBuf,
    /// Write dependency metadata JSON to a file instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct CryptoSecTestResultsArgs {
    /// Recorded output file (`forge test --json`, or `cargo test` stdout with --format cargo-test),
    /// or with --from-worker a `cryptosec worker run` output directory.
    input: PathBuf,
    /// Output format: forge-json (default) or cargo-test.
    #[arg(long, value_name = "FORMAT", default_value = "forge-json")]
    format: String,
    /// Read the test output from a `cryptosec worker run` output directory (checks its digests).
    #[arg(long)]
    from_worker: bool,
    /// cargo's stderr for recorded `cargo test` output, to name each test binary.
    #[arg(long, value_name = "FILE")]
    stderr: Option<PathBuf>,
    /// Tool version (Forge or cargo) to record with the results.
    #[arg(long, value_name = "VERSION", visible_alias = "tool-version")]
    forge_version: Option<String>,
    /// Write normalized test results JSON to a file instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct ExtensionArgs {
    #[command(subcommand)]
    command: ExtensionCommand,
}

#[derive(Debug, Subcommand)]
enum ExtensionCommand {
    /// Validate an extension manifest against the published schema and Tier-B policy.
    Validate {
        /// Path to the extension manifest JSON.
        manifest: PathBuf,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run a manifest entrypoint for one wire-protocol request.
    Run {
        /// Path to the extension manifest JSON.
        #[arg(long)]
        manifest: PathBuf,
        /// Path to the extension request JSON.
        #[arg(long)]
        request: PathBuf,
        /// Print the normalized response JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, clap::Args)]
struct CompareArgs {
    /// First snapshot.json.
    snapshot_a: PathBuf,
    /// Second snapshot.json.
    snapshot_b: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct QueryArgs {
    /// graph.json, an export directory, or a repository to scan.
    path: PathBuf,
    /// Query expression: `nodes ...`, `edges ...`, `cycles`, `components`, or `path from=... to=...`.
    #[arg(long)]
    expression: String,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct ImpactArgs {
    /// graph.json, an export directory, or a repository to scan.
    path: PathBuf,
    /// Changed file path, symbol qualified name, node id, or label.
    #[arg(long)]
    changed: String,
    /// Maximum reverse dependency depth.
    #[arg(long, default_value_t = 2)]
    depth: usize,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct WorkspaceArgs {
    #[command(subcommand)]
    command: WorkspaceCommand,
}

#[derive(Debug, Subcommand)]
enum WorkspaceCommand {
    /// Show workspace schema, artifacts and stored snapshots.
    Inspect {
        /// Repository root or `.pcara` directory.
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify schema, artifact digests and snapshot/graph consistency.
    Verify {
        /// Repository root or `.pcara` directory.
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Back up the database and content-addressed artifacts.
    Backup {
        /// Repository root or `.pcara` directory.
        path: PathBuf,
        /// Backup destination directory.
        destination: PathBuf,
    },
    /// Export a stored snapshot and graph back to an export directory.
    Export {
        /// Repository root or `.pcara` directory.
        path: PathBuf,
        /// Snapshot ID to export.
        snapshot_id: String,
        /// Destination export directory.
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, clap::Args)]
struct DoctorArgs {
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct McpArgs {
    /// Expose the opt-in `pcara_cryptosec_ai_review` MCP tool. It still requires
    /// explicit source-egress and token/cost budget arguments.
    #[arg(long)]
    allow_ai_review: bool,
}

#[derive(Debug, clap::Args)]
struct UiArgs {
    /// Repository directory to inspect.
    #[arg(value_name = "PATH", default_value = ".")]
    root: PathBuf,
    /// PCARA export directory containing snapshot.json, graph.json, check.json
    /// and findings.json (default: `<root>/pcara-out` when it exists).
    #[arg(long, value_name = "DIR")]
    export: Option<PathBuf>,
    /// CryptoSec audit directory (default: `<root>/cryptosec-out` when it exists).
    #[arg(long, value_name = "DIR")]
    audit: Option<PathBuf>,
    /// Loopback port; 0 picks an ephemeral port.
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Print the bound URL as JSON and flush it before serving.
    #[arg(long)]
    json: bool,
}

#[derive(Debug)]
enum CliError {
    Engine(EngineError),
    Export(ExportError),
    Store(StoreError),
    Extension(ExtensionError),
    CryptoSec(CryptoSecError),
    Json(serde_json::Error),
    Io(std::io::Error),
    Query(String),
    Usage(String),
}

impl CliError {
    fn exit_code(&self) -> i32 {
        match self {
            Self::Engine(EngineError::Discovery(
                DiscoveryError::InvalidRoot { .. } | DiscoveryError::NotADirectory(_),
            )) => EXIT_USAGE,
            Self::Export(ExportError::OutputExists(_) | ExportError::OutputIsFile(_))
            | Self::CryptoSec(
                CryptoSecError::OutputExists(_)
                | CryptoSecError::OutputIsFile(_)
                | CryptoSecError::OutputFileExists(_)
                | CryptoSecError::OutputIsDirectory(_)
                | CryptoSecError::NoSoliditySources(_)
                | CryptoSecError::InvalidTriage(_)
                | CryptoSecError::InvalidThreatModel(_)
                | CryptoSecError::InvalidKey(_)
                | CryptoSecError::InvalidGate(_)
                | CryptoSecError::InvalidDependencies(_)
                | CryptoSecError::InvalidEconomicInputs(_)
                | CryptoSecError::InvalidTestResults(_)
                | CryptoSecError::InvalidWorkerProfile(_)
                | CryptoSecError::InvalidWorkerResult(_)
                | CryptoSecError::InvalidAiReview(_),
            )
            | Self::Usage(_) => EXIT_USAGE,
            _ => EXIT_ERROR,
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Engine(error) => write!(formatter, "{error}"),
            Self::Export(error) => write!(formatter, "{error}"),
            Self::Store(error) => write!(formatter, "{error}"),
            Self::Extension(error) => write!(formatter, "{error}"),
            Self::CryptoSec(error) => write!(formatter, "{error}"),
            Self::Json(error) => write!(formatter, "{error}"),
            Self::Io(error) => write!(formatter, "{error}"),
            Self::Query(message) => write!(formatter, "{message}"),
            Self::Usage(message) => write!(formatter, "{message}"),
        }
    }
}

impl From<EngineError> for CliError {
    fn from(error: EngineError) -> Self {
        Self::Engine(error)
    }
}

impl From<ExportError> for CliError {
    fn from(error: ExportError) -> Self {
        Self::Export(error)
    }
}

impl From<StoreError> for CliError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<serde_json::Error> for CliError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<ExtensionError> for CliError {
    fn from(error: ExtensionError) -> Self {
        Self::Extension(error)
    }
}

impl From<CryptoSecError> for CliError {
    fn from(error: CryptoSecError) -> Self {
        Self::CryptoSec(error)
    }
}

impl From<std::io::Error> for CliError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Parser visitors use a bounded recursion depth, but Windows gives the main
/// thread a 1 MiB stack by default (versus 8 MiB on Unix). Run the CLI on a
/// dedicated worker thread with explicit headroom so deeply nested input
/// reaches the documented partial-analysis path on every platform.
const CLI_STACK_SIZE_BYTES: usize = 32 * 1024 * 1024;

fn main() {
    let cli = Cli::parse();
    config::apply_stored_credentials_to_env();
    let worker = std::thread::Builder::new()
        .name("pcara-main".to_string())
        .stack_size(CLI_STACK_SIZE_BYTES)
        .spawn(move || run(cli));
    let result = match worker {
        Ok(handle) => match handle.join() {
            Ok(result) => result,
            Err(_) => {
                eprintln!("pcara: internal error: worker thread panicked");
                std::process::exit(EXIT_ERROR);
            }
        },
        Err(error) => {
            eprintln!("pcara: could not start worker thread: {error}");
            std::process::exit(EXIT_ERROR);
        }
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("pcara: {error}");
            std::process::exit(error.exit_code());
        }
    }
}

fn run(cli: Cli) -> Result<i32, CliError> {
    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Check(args) => run_check(args),
        Command::Languages(args) => run_languages(args),
        Command::Validate(args) => run_validate(args),
        Command::Graph(args) => run_graph(args),
        Command::Export(args) => run_export(args),
        Command::Schemas(args) => run_schemas(args),
        Command::Extension(args) => run_extension(args),
        Command::AnalyzeV1(args) => run_analyze_v1(args),
        Command::Sarif(args) => run_sarif(args),
        Command::CryptoSec(args) => run_cryptosec(args),
        Command::PolyForge(args) => polyforge::run(args),
        Command::Release(args) => run_release(args),
        Command::Ai(args) => run_ai(args),
        Command::Compare(args) => run_compare(args),
        Command::Query(args) => run_query(args),
        Command::Impact(args) => run_impact(args),
        Command::Workspace(args) => run_workspace(args),
        Command::Doctor(args) => run_doctor(args),
        Command::Mcp(args) => mcp::run(args.allow_ai_review),
        Command::Ui(args) => ui::run(args),
    }
}

#[derive(Clone, Serialize)]
struct ScanSummary {
    snapshot_id: String,
    output_dir: String,
    snapshot_path: String,
    graph_path: String,
    files: u64,
    analyzed_files: u64,
    symbols: u64,
    imports: u64,
    references: u64,
    bridges: u64,
    languages: Vec<String>,
    partial: bool,
    partial_reasons: Vec<String>,
    cache_hits: u64,
    cache_misses: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_db: Option<String>,
}

fn canonicalize_output(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let normalized = normalize_lexically(&absolute);
    let mut existing = normalized.as_path();
    let mut suffix = Vec::new();
    while !existing.exists() {
        let name = existing.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "output path has no existing ancestor",
            )
        })?;
        suffix.push(name.to_os_string());
        existing = existing.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "output path has no existing ancestor",
            )
        })?;
    }
    let mut canonical = existing.canonicalize()?;
    for name in suffix.iter().rev() {
        canonical.push(name);
    }
    Ok(canonical)
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            std::path::Component::RootDir => result.push(std::path::MAIN_SEPARATOR.to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                result.pop();
            }
            std::path::Component::Normal(part) => result.push(part),
        }
    }
    result
}

/// A finished scan whose snapshot and graph are already on disk.
struct ScanRun {
    result: ScanResult,
    scan_root: PathBuf,
    output_dir: PathBuf,
    summary: ScanSummary,
}

fn scan_and_write(args: &ScanArgs) -> Result<ScanRun, CliError> {
    let scan_absolute = args
        .path
        .canonicalize()
        .unwrap_or_else(|_| std::path::absolute(&args.path).unwrap_or_else(|_| args.path.clone()));
    let output_absolute = canonicalize_output(&args.output).map_err(|source| {
        CliError::Usage(format!(
            "cannot resolve --output {}: {source}",
            args.output.display()
        ))
    })?;
    if output_absolute == scan_absolute {
        return Err(CliError::Usage(
            "--output must not be the scan root; choose a subdirectory or a path outside the repository"
                .to_string(),
        ));
    }
    let mut excluded_absolute_paths = vec![output_absolute.clone()];
    if let Some(workspace) = &args.workspace {
        let workspace_absolute = normalize_lexically(&std::path::absolute(workspace)?);
        excluded_absolute_paths.push(workspace_absolute.join(".pcara"));
    }
    let config = ScanConfig {
        profile: args.profile.clone(),
        max_file_size_bytes: args.max_file_size,
        follow_symlinks: args.follow_symlinks,
        include_hidden: args.include_hidden,
        excluded_absolute_paths,
        ..ScanConfig::default()
    };
    let mut workspace_store = if let Some(workspace) = &args.workspace {
        Some(Workspace::at_repo(workspace)?)
    } else {
        None
    };
    let result = if let Some(store) = workspace_store.as_mut() {
        if args.no_cache {
            scan(&args.path, &config)?
        } else {
            scan_with_cache(&args.path, &config, Some(store))?
        }
    } else {
        scan(&args.path, &config)?
    };
    let (snapshot_path, graph_path) = write_scan_output(
        &output_absolute,
        &result.snapshot,
        &result.graph,
        args.force,
    )?;
    let workspace_db = if let Some(store) = workspace_store.as_mut() {
        let record = store.store_scan(&result.snapshot, &result.graph)?;
        Some(record.db_path)
    } else {
        None
    };

    let summary = ScanSummary {
        snapshot_id: result.snapshot.snapshot_id.clone(),
        output_dir: args.output.display().to_string(),
        snapshot_path: snapshot_path.display().to_string(),
        graph_path: graph_path.display().to_string(),
        files: result.snapshot.inventory.file_count,
        analyzed_files: result.snapshot.inventory.analyzed_file_count,
        symbols: result.snapshot.inventory.symbol_count,
        imports: result.snapshot.inventory.import_count,
        references: result.snapshot.inventory.reference_count,
        bridges: result.snapshot.bridges.len() as u64,
        languages: result.snapshot.inventory.language_ids.clone(),
        partial: result.partial,
        partial_reasons: result.partial_reasons.clone(),
        cache_hits: result.cache_hits,
        cache_misses: result.cache_misses,
        workspace_db,
    };
    Ok(ScanRun {
        result,
        scan_root: scan_absolute,
        output_dir: output_absolute,
        summary,
    })
}

fn run_scan(args: ScanArgs) -> Result<i32, CliError> {
    let run = scan_and_write(&args)?;
    let summary = &run.summary;
    let result = &run.result;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).expect("summary is serializable")
        );
    } else {
        eprintln!(
            "pcara: scanned {} files ({} analysed), {} symbols, {} imports, {} references, {} bridges -> {}",
            summary.files,
            summary.analyzed_files,
            summary.symbols,
            summary.imports,
            summary.references,
            summary.bridges,
            args.output.display()
        );
        if let Some(db) = &summary.workspace_db {
            eprintln!(
                "pcara: stored immutable snapshot in {} (parse cache {} hit(s), {} miss(es))",
                db, summary.cache_hits, summary.cache_misses
            );
        }
        if result.partial {
            eprintln!(
                "pcara: analysis is partial in {} file(s); use --allow-partial to exit 0",
                result.partial_reasons.len()
            );
            for reason in &result.partial_reasons {
                eprintln!("  - {reason}");
            }
        }
    }

    if result.partial && !args.allow_partial {
        Ok(EXIT_PARTIAL)
    } else {
        Ok(EXIT_OK)
    }
}

#[derive(Serialize)]
struct CheckSummary {
    #[serde(flatten)]
    scan: ScanSummary,
    findings_path: String,
    sarif_path: String,
    report_path: String,
    findings: usize,
    by_severity: std::collections::BTreeMap<&'static str, usize>,
    files_skipped: usize,
    fail_on: Option<String>,
    failed: bool,
}

/// Read a scanned file again for the rules. The path must stay inside the
/// scan root; the rules then check the bytes against the snapshot hash.
fn read_source(root: &Path, relative: &str) -> Option<Vec<u8>> {
    let path = root.join(relative).canonicalize().ok()?;
    if !path.starts_with(root) {
        return None;
    }
    std::fs::read(path).ok()
}

fn run_check(args: CheckArgs) -> Result<i32, CliError> {
    // Resolve the gate first: an unparsable threshold must never become a
    // silently disabled gate, and should not cost a scan.
    let threshold = args
        .fail_on
        .as_deref()
        .map(|text| {
            Severity::parse(text)
                .ok_or_else(|| CliError::Usage(format!("unknown --fail-on severity `{text}`")))
        })
        .transpose()?;
    let run = scan_and_write(&args.scan)?;
    let root = run.scan_root.clone();
    let report = pcara_rules::check(&run.result.snapshot, &|file| read_source(&root, &file.path));
    let findings = report.normalized_findings();
    let sarif = export_sarif(&findings)
        .map_err(|error| CliError::Query(format!("SARIF export failed: {error}")))?;
    let paths = write_check_output(
        &run.output_dir,
        &findings,
        &report.report_document(),
        &sarif,
    )?;

    let by_severity = report.severity_counts();
    let failed = threshold.is_some_and(|severity| report.count_at_or_above(severity) > 0);

    if args.scan.json {
        let summary = CheckSummary {
            scan: run.summary.clone(),
            findings_path: paths.findings.display().to_string(),
            sarif_path: paths.sarif.display().to_string(),
            report_path: paths.report.display().to_string(),
            findings: findings.len(),
            by_severity,
            files_skipped: report.coverage.files_skipped.len(),
            fail_on: args.fail_on.clone(),
            failed,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).expect("summary is serializable")
        );
    } else {
        let counts: Vec<String> = ["critical", "high", "medium", "low", "info"]
            .iter()
            .filter_map(|severity| {
                by_severity
                    .get(severity)
                    .map(|count| format!("{count} {severity}"))
            })
            .collect();
        eprintln!(
            "pcara: scanned {} files ({} analysed), {} symbols -> {}",
            run.summary.files,
            run.summary.analyzed_files,
            run.summary.symbols,
            args.scan.output.display()
        );
        eprintln!(
            "pcara: {} finding(s){} -> {}, {}, {}",
            findings.len(),
            if counts.is_empty() {
                String::new()
            } else {
                format!(" ({})", counts.join(", "))
            },
            paths.findings.display(),
            paths.sarif.display(),
            paths.report.display()
        );
        if !report.coverage.files_skipped.is_empty() {
            eprintln!(
                "pcara: {} file(s) were not checked; see coverage.files_skipped in {}",
                report.coverage.files_skipped.len(),
                paths.report.display()
            );
        }
        if run.result.partial {
            eprintln!(
                "pcara: analysis is partial in {} file(s); use --allow-partial to exit 0",
                run.result.partial_reasons.len()
            );
            for reason in &run.result.partial_reasons {
                eprintln!("  - {reason}");
            }
        }
        if failed {
            eprintln!(
                "pcara: findings at or above {} severity; exiting {EXIT_GATE_FAILED}",
                args.fail_on.as_deref().unwrap_or_default()
            );
        }
    }

    if failed {
        Ok(EXIT_GATE_FAILED)
    } else if run.result.partial && !args.scan.allow_partial {
        Ok(EXIT_PARTIAL)
    } else {
        Ok(EXIT_OK)
    }
}

fn run_languages(args: LanguagesArgs) -> Result<i32, CliError> {
    let config = ScanConfig::default();
    let languages: Vec<LanguageCapability> = language_inventory(&args.path, &config)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&languages).expect("languages are serializable")
        );
        return Ok(EXIT_OK);
    }

    if languages.is_empty() {
        println!("No supported languages detected in {}", args.path.display());
        return Ok(EXIT_OK);
    }

    println!(
        "{:<14} {:>5}  {:<10} {:<9} {:<9} {:<11} {:<11} {:<12} {:<12}",
        "LANGUAGE",
        "FILES",
        "SYNTAX",
        "SYMBOLS",
        "IMPORTS",
        "REFERENCES",
        "CALL GRAPH",
        "DATA FLOW",
        "BRIDGES"
    );
    for language in &languages {
        println!(
            "{:<14} {:>5}  {:<10} {:<9} {:<9} {:<11} {:<11} {:<12} {:<12}",
            language.language_id,
            language.file_count,
            status(language, "syntax"),
            status(language, "symbols"),
            status(language, "imports"),
            status(language, "references"),
            status(language, "call-graph"),
            status(language, "data-flow"),
            status(language, "bridge-extraction"),
        );
    }
    println!();
    println!("Capability tiers are achieved levels, not aspirational support.");
    Ok(EXIT_OK)
}

fn status(language: &LanguageCapability, capability: &str) -> String {
    language
        .capabilities
        .iter()
        .find(|candidate| candidate.id == capability)
        .map(|candidate| candidate.status.as_str().to_string())
        .unwrap_or_else(|| "unsupported".to_string())
}

fn report_errors(artifact: &str, path: &Path, errors: &[String], json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "artifact": artifact,
                "path": path.display().to_string(),
                "valid": false,
                "errors": errors,
            }))
            .expect("validation report is serializable")
        );
    } else {
        eprintln!(
            "invalid {}: {} ({} error(s))",
            artifact,
            path.display(),
            errors.len()
        );
        for error in errors {
            eprintln!("  - {error}");
        }
    }
}

fn validate_single_file(path: &Path, json: bool) -> Result<i32, CliError> {
    let value = read_json(path)?;
    let report = validate_document(&value)?;
    if report.is_valid() {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "artifact": report.artifact.as_str(),
                    "path": path.display().to_string(),
                    "valid": true,
                    "errors": [],
                })
            );
        } else {
            println!("valid {}: {}", report.artifact.as_str(), path.display());
        }
        return Ok(EXIT_OK);
    }
    report_errors(report.artifact.as_str(), path, &report.errors, json);
    Ok(EXIT_ERROR)
}

fn validate_pair(snapshot_path: &Path, graph_path: &Path, json: bool) -> Result<i32, CliError> {
    let snapshot_value = read_json(snapshot_path)?;
    let graph_value = read_json(graph_path)?;
    let report = validate_export_pair(&snapshot_value, &graph_value)?;
    if report.is_valid() {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "artifact": "export-pair",
                    "snapshot": snapshot_path.display().to_string(),
                    "graph": graph_path.display().to_string(),
                    "valid": true,
                    "errors": [],
                }))
                .expect("validation report is serializable")
            );
        } else {
            println!(
                "valid export pair: {} + {}",
                snapshot_path.display(),
                graph_path.display()
            );
        }
        return Ok(EXIT_OK);
    }
    let errors = report.all_errors();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "artifact": "export-pair",
                "snapshot": snapshot_path.display().to_string(),
                "graph": graph_path.display().to_string(),
                "valid": false,
                "errors": errors,
            }))
            .expect("validation report is serializable")
        );
    } else {
        eprintln!(
            "invalid export pair: {} + {} ({} error(s))",
            snapshot_path.display(),
            graph_path.display(),
            errors.len()
        );
        for error in &errors {
            eprintln!("  - {error}");
        }
    }
    Ok(EXIT_ERROR)
}

fn run_validate(args: ValidateArgs) -> Result<i32, CliError> {
    match args.paths.as_slice() {
        [path] if path.is_dir() => {
            let snapshot = path.join("snapshot.json");
            let graph = path.join("graph.json");
            if snapshot.is_file() && graph.is_file() {
                validate_pair(&snapshot, &graph, args.json)
            } else if snapshot.is_file() {
                validate_single_file(&snapshot, args.json)
            } else if graph.is_file() {
                validate_single_file(&graph, args.json)
            } else {
                Err(CliError::Usage(format!(
                    "{} contains neither snapshot.json nor graph.json",
                    path.display()
                )))
            }
        }
        [path] => validate_single_file(path, args.json),
        [first, second] => {
            let first_value = read_json(first)?;
            let second_value = read_json(second)?;
            let first_kind = detect_artifact(&first_value);
            let second_kind = detect_artifact(&second_value);
            match (first_kind, second_kind) {
                (Some(ArtifactKind::Snapshot), Some(ArtifactKind::Graph)) => {
                    validate_pair(first, second, args.json)
                }
                (Some(ArtifactKind::Graph), Some(ArtifactKind::Snapshot)) => {
                    validate_pair(second, first, args.json)
                }
                _ => Err(CliError::Usage(
                    "validate with two files expects one snapshot and one graph".to_string(),
                )),
            }
        }
        _ => Err(CliError::Usage(
            "validate accepts at most two paths".to_string(),
        )),
    }
}

fn load_graph_source(path: &Path) -> Result<(Value, String), CliError> {
    if path.is_dir() {
        let graph_path = path.join("graph.json");
        if graph_path.is_file() {
            return Ok((read_json(&graph_path)?, graph_path.display().to_string()));
        }
        let result = scan(path, &ScanConfig::default())?;
        let value = serde_json::to_value(&result.graph)?;
        return Ok((value, path.display().to_string()));
    }
    let value = read_json(path)?;
    let report = validate_document(&value)?;
    if report.artifact != ArtifactKind::Graph {
        return Err(CliError::Usage(format!(
            "{} is not a graph export",
            path.display()
        )));
    }
    if !report.is_valid() {
        return Err(CliError::Usage(format!(
            "{} is an invalid graph: {}",
            path.display(),
            report.errors.join("; ")
        )));
    }
    Ok((value, path.display().to_string()))
}

fn run_graph(args: GraphArgs) -> Result<i32, CliError> {
    let (graph, _) = load_graph_source(&args.path)?;
    let text = match args.format.as_str() {
        "json" => String::from_utf8(pcara_export::canonical_json_bytes(&graph)?)
            .expect("canonical JSON is UTF-8"),
        "jsonl" => graph_to_jsonl(&graph)?,
        "dot" => graph_to_dot(&graph),
        "graphml" => graph_to_graphml(&graph),
        other => {
            return Err(CliError::Usage(format!(
                "unsupported graph format {other:?}; use json, jsonl, dot or graphml"
            )));
        }
    };
    if let Some(output) = args.output {
        write_bytes_file(&output, text.as_bytes())?;
    } else {
        print!("{text}");
    }
    Ok(EXIT_OK)
}

fn load_graph_typed(path: &Path) -> Result<pcara_semantic::Graph, CliError> {
    if path.is_dir() {
        let graph_path = path.join("graph.json");
        if graph_path.is_file() {
            let value = read_json(&graph_path)?;
            let report = validate_document(&value)?;
            if report.artifact != ArtifactKind::Graph || !report.is_valid() {
                return Err(CliError::Query(format!(
                    "{} is not a valid graph: {}",
                    graph_path.display(),
                    report.errors.join("; ")
                )));
            }
            return Ok(serde_json::from_value(value)?);
        }
        let result = scan(path, &ScanConfig::default())?;
        return Ok(result.graph);
    }
    let value = read_json(path)?;
    let report = validate_document(&value)?;
    if report.artifact != ArtifactKind::Graph || !report.is_valid() {
        return Err(CliError::Query(format!(
            "{} is not a valid graph: {}",
            path.display(),
            report.errors.join("; ")
        )));
    }
    Ok(serde_json::from_value(value)?)
}

fn run_query(args: QueryArgs) -> Result<i32, CliError> {
    let graph = load_graph_typed(&args.path)?;
    let result = pcara_graph::query(&graph, &args.expression).map_err(CliError::Query)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).expect("query result is serializable")
        );
    } else {
        println!("expression: {}", result.expression);
        println!("nodes: {}", result.nodes.len());
        println!("edges: {}", result.edges.len());
        if let Some(path) = &result.path {
            println!("path: {}", path.join(" -> "));
        }
        if let Some(cycles) = &result.cycles {
            println!("cycles: {}", cycles.len());
            for cycle in cycles {
                println!("  {}", cycle.join(" -> "));
            }
        }
        if let Some(components) = &result.components {
            println!("components: {}", components.len());
            for component in components {
                println!("  [{}]", component.join(", "));
            }
        }
        for node in &result.nodes {
            println!(
                "node {} {} {}",
                node.kind.as_str(),
                node.node_id,
                node.label
            );
        }
        for edge in &result.edges {
            println!(
                "edge {} {} -> {} ({})",
                edge.kind.as_str(),
                edge.source,
                edge.target,
                edge.edge_id
            );
        }
    }
    Ok(EXIT_OK)
}

fn run_impact(args: ImpactArgs) -> Result<i32, CliError> {
    let graph = load_graph_typed(&args.path)?;
    let report = pcara_graph::impact(&graph, &args.changed, args.depth).map_err(CliError::Query)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("impact report is serializable")
        );
    } else {
        println!(
            "changed: {} (max depth {})",
            report.changed, report.max_depth
        );
        for entry in &report.impacted {
            println!(
                "{:>2} {} {} {}",
                entry.distance,
                entry.node.kind.as_str(),
                entry.node.node_id,
                entry.node.label
            );
        }
    }
    Ok(EXIT_OK)
}

fn load_export_pair(path: &Path) -> Result<(Option<Value>, Option<Value>), CliError> {
    if path.is_dir() {
        let snapshot_path = path.join("snapshot.json");
        let graph_path = path.join("graph.json");
        let snapshot = if snapshot_path.is_file() {
            Some(read_json(&snapshot_path)?)
        } else {
            None
        };
        let graph = if graph_path.is_file() {
            Some(read_json(&graph_path)?)
        } else {
            None
        };
        if snapshot.is_none() && graph.is_none() {
            return Err(CliError::Usage(format!(
                "{} contains neither snapshot.json nor graph.json",
                path.display()
            )));
        }
        return Ok((snapshot, graph));
    }
    let value = read_json(path)?;
    let sibling_dir = path.parent().unwrap_or_else(|| Path::new("."));
    match detect_artifact(&value) {
        Some(ArtifactKind::Snapshot) => {
            let graph_path = sibling_dir.join("graph.json");
            let graph = if graph_path.is_file() && graph_path != path {
                Some(read_json(&graph_path)?)
            } else {
                None
            };
            Ok((Some(value), graph))
        }
        Some(ArtifactKind::Graph) => {
            let snapshot_path = sibling_dir.join("snapshot.json");
            let snapshot = if snapshot_path.is_file() && snapshot_path != path {
                Some(read_json(&snapshot_path)?)
            } else {
                None
            };
            Ok((snapshot, Some(value)))
        }
        None => Err(CliError::Usage(format!(
            "{} is neither a snapshot nor a graph export",
            path.display()
        ))),
    }
}

fn run_export(args: ExportArgs) -> Result<i32, CliError> {
    let (snapshot, graph) = load_export_pair(&args.path)?;
    let text = match args.format.as_str() {
        "jsonl" => {
            let snapshot = snapshot.as_ref().ok_or_else(|| {
                CliError::Usage("jsonl export currently requires a snapshot export".to_string())
            })?;
            let report = validate_document(snapshot)?;
            if !report.is_valid() {
                return Err(CliError::Usage(format!(
                    "snapshot is invalid: {}",
                    report.errors.join("; ")
                )));
            }
            snapshot_to_jsonl(snapshot)?
        }
        "markdown" => {
            let snapshot = snapshot.as_ref().ok_or_else(|| {
                CliError::Usage("markdown report requires a snapshot export".to_string())
            })?;
            let report = validate_document(snapshot)?;
            if !report.is_valid() {
                return Err(CliError::Usage(format!(
                    "snapshot is invalid: {}",
                    report.errors.join("; ")
                )));
            }
            snapshot_report_markdown(snapshot, graph.as_ref())
        }
        "dot" => {
            let graph = graph
                .as_ref()
                .ok_or_else(|| CliError::Usage("dot export requires a graph export".to_string()))?;
            graph_to_dot(graph)
        }
        "graphml" => {
            let graph = graph.as_ref().ok_or_else(|| {
                CliError::Usage("graphml export requires a graph export".to_string())
            })?;
            graph_to_graphml(graph)
        }
        other => {
            return Err(CliError::Usage(format!(
                "unsupported export format {other:?}; use jsonl, markdown, dot or graphml"
            )));
        }
    };
    if let Some(output) = args.output {
        write_bytes_file(&output, text.as_bytes())?;
    } else {
        print!("{text}");
    }
    Ok(EXIT_OK)
}

fn run_schemas(args: SchemaArgs) -> Result<i32, CliError> {
    let paths = pcara_export::write_schemas(&args.output)?;
    for path in paths {
        println!("wrote {}", path.display());
    }
    Ok(EXIT_OK)
}

fn run_analyze_v1(args: AnalyzeV1Args) -> Result<i32, CliError> {
    let scan_result = scan(&args.path, &ScanConfig::default())?;
    let output = analyze_python_directory(
        &scan_result.snapshot.snapshot_id,
        &args.path,
        &args.analysis_types,
    )
    .map_err(|error| CliError::Usage(error.to_string()))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!(
            "v1 Python analyzer: {} files, {} findings, {} edges, {} diagnostics",
            output.files_analyzed,
            output.findings.len(),
            output.graph_edges.len(),
            output.diagnostics.len()
        );
        for finding in &output.findings {
            println!(
                "  {} [{}] {} -> {}",
                finding["finding_id"].as_str().unwrap_or(""),
                finding["severity"].as_str().unwrap_or(""),
                finding["rule_id"].as_str().unwrap_or(""),
                finding["locations"][0]["file_path"].as_str().unwrap_or("")
            );
        }
    }
    Ok(EXIT_OK)
}

fn ai_status_value() -> Value {
    let opencodego = config::provider_configured("opencodego");
    let openrouter = config::provider_configured("openrouter");
    let openai = config::provider_configured("openai");
    let anthropic = config::provider_configured("anthropic");
    let muse = config::provider_configured("muse");
    let mimo = config::provider_configured("mimo");
    let gemini = config::provider_configured("gemini");
    let local_openai = LocalOpenAiProvider::from_env().is_some();
    let configured =
        opencodego || openrouter || openai || anthropic || muse || mimo || gemini || local_openai;
    let policy = EgressPolicy::default();
    serde_json::json!({
        "provider_configured": configured,
        "offline_default": true,
        "no_network_calls_made": true,
        "providers": {
            "opencodego": opencodego,
            "openrouter": openrouter,
            "openai": openai,
            "anthropic": anthropic,
            "muse": muse,
            "mimo": mimo,
            "gemini": gemini,
            "local_openai": local_openai,
        },
        "default_review_provider": DEFAULT_AI_REVIEW_PROVIDER,
        "default_review_model": DEFAULT_OPENCODE_GO_MODEL,
        "policy_id": policy.policy_id(),
        "data_classes": ["public", "metadata", "excerpt", "full-source", "sensitive"],
    })
}

fn run_ai(args: AiArgs) -> Result<i32, CliError> {
    match args.command {
        AiCommand::Status { json } => {
            let status = ai_status_value();
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else if status["provider_configured"] == true {
                println!("AI providers configured by environment; no calls were made.");
            } else {
                println!(
                    "No AI provider configured (offline default). Deterministic PCARA commands work without AI."
                );
            }
            Ok(EXIT_OK)
        }
    }
}

fn run_sarif(args: SarifArgs) -> Result<i32, CliError> {
    match args.command {
        SarifCommand::Import {
            path,
            snapshot_id,
            json,
        } => {
            let document = read_json(&path)?;
            let result = import_sarif(&document, &snapshot_id)
                .map_err(|error| CliError::Usage(error.to_string()))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!(
                    "SARIF import: {} findings, {} diagnostics for {}",
                    result.findings.len(),
                    result.diagnostics.len(),
                    result.snapshot_id
                );
                for finding in &result.findings {
                    println!(
                        "  {} [{} / {}] {} -> {}",
                        finding["finding_id"].as_str().unwrap_or(""),
                        finding["severity"].as_str().unwrap_or(""),
                        finding["status"].as_str().unwrap_or(""),
                        finding["rule_id"].as_str().unwrap_or(""),
                        finding["locations"][0]["file_path"]
                            .as_str()
                            .unwrap_or("<graph entity>")
                    );
                }
            }
            Ok(EXIT_OK)
        }
        SarifCommand::Export { findings, output } => {
            let value = read_json(&findings)?;
            let array = if let Some(array) = value.as_array() {
                array
            } else if let Some(array) = value.get("findings").and_then(Value::as_array) {
                array
            } else {
                return Err(CliError::Usage(
                    "findings input must be a JSON array or an object with a findings array"
                        .to_string(),
                ));
            };
            let sarif = export_sarif(array).map_err(|error| CliError::Usage(error.to_string()))?;
            let text = format!("{}\n", serde_json::to_string_pretty(&sarif)?);
            if let Some(output) = output {
                write_bytes_file(&output, text.as_bytes())?;
            } else {
                print!("{text}");
            }
            Ok(EXIT_OK)
        }
    }
}

fn run_release(args: ReleaseArgs) -> Result<i32, CliError> {
    match args.command {
        ReleaseCommand::Sign(args) => run_release_sign(args),
        ReleaseCommand::Verify(args) => run_release_verify(args),
    }
}

fn file_name_of(path: &Path, flag: &str) -> Result<String, CliError> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
        .ok_or_else(|| CliError::Usage(format!("{flag} {} has no file name", path.display())))
}

fn read_input(path: &Path, flag: &str) -> Result<Vec<u8>, CliError> {
    std::fs::read(path)
        .map_err(|error| CliError::Usage(format!("cannot read {flag} {}: {error}", path.display())))
}

fn run_release_sign(args: ReleaseSignArgs) -> Result<i32, CliError> {
    let key = load_bundle_signing_key_file(&args.signing_key)
        .map_err(|error| map_key_file_error(error, "--signing-key", &args.signing_key))?;
    let BundleSigningKey::Hybrid(key) = key else {
        return Err(CliError::Usage(
            "--signing-key must be a hybrid ed25519+ml-dsa-65 key; release signatures are never Ed25519-only".to_string(),
        ));
    };
    if args.output.is_dir() {
        return Err(CliError::CryptoSec(CryptoSecError::OutputIsDirectory(
            args.output.display().to_string(),
        )));
    }
    if args.output.exists() && !args.force {
        return Err(CliError::CryptoSec(CryptoSecError::OutputFileExists(
            args.output.display().to_string(),
        )));
    }
    let name = file_name_of(&args.file, "FILE")?;
    let bytes = read_input(&args.file, "FILE")?;
    let signature = sign_release_file(&bytes, &name, &args.tag, &key)?;
    let text = format!("{}\n", serde_json::to_string_pretty(&signature)?);
    write_bytes_file(&args.output, text.as_bytes())?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "ok": true,
                "tag": signature.tag,
                "file": signature.file,
                "file_sha256": signature.file_sha256,
                "key_id": signature.key_id,
                "signature": args.output.display().to_string(),
            }))?
        );
    } else {
        eprintln!(
            "pcara release sign: signed {} for {} with {}",
            signature.file, signature.tag, signature.key_id
        );
        eprintln!("  wrote {}", args.output.display());
    }
    Ok(EXIT_OK)
}

fn run_release_verify(args: ReleaseVerifyArgs) -> Result<i32, CliError> {
    let mut trusted_keys = Vec::new();
    if let Some(path) = &args.public_key {
        trusted_keys.push(
            load_bundle_public_key_file(path)
                .map_err(|error| map_key_file_error(error, "--public-key", path))?,
        );
    }
    if let Some(path) = &args.trusted_keys {
        trusted_keys.extend(
            load_trusted_bundle_keys_file(path)
                .map_err(|error| map_key_file_error(error, "--trusted-keys", path))?,
        );
    }
    let revoked_key_ids = match &args.revoked_keys {
        Some(path) => load_revoked_keys_file(path)
            .map_err(|error| map_key_file_error(error, "--revoked-keys", path))?,
        None => Vec::new(),
    };
    let name = file_name_of(&args.file, "FILE")?;
    let sums = read_input(&args.file, "FILE")?;
    let signature = parse_release_signature(&read_input(&args.signature, "--signature")?)?;
    let verification = verify_release_signature(
        &sums,
        &name,
        &signature,
        &ReleaseVerifyOptions {
            trusted_keys,
            revoked_key_ids,
            expected_tag: args.tag.clone(),
        },
    )?;
    let mut archives = Vec::new();
    for path in &args.archive {
        let archive_name = file_name_of(path, "--archive")?;
        let digest = pcara_semantic::sha256_hex(&read_input(path, "--archive")?);
        check_archive_against_sums(&sums, &archive_name, &digest)?;
        archives.push(serde_json::json!({ "file": archive_name, "sha256": digest }));
    }
    if args.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "ok": true,
                "tag": verification.tag,
                "file": verification.file,
                "file_sha256": verification.file_sha256,
                "key_id": verification.key_id,
                "ed25519_key_id": verification.ed25519_key_id,
                "algorithm": BUNDLE_HYBRID_SIGNATURE_ALGORITHM,
                "archives": archives,
            }))?
        );
    } else {
        eprintln!(
            "pcara release verify: {} for {} is signed by trusted key {} (Ed25519 and ML-DSA-65 both verified)",
            verification.file, verification.tag, verification.key_id
        );
        for archive in &archives {
            eprintln!(
                "  {} matches its checksum",
                archive["file"].as_str().unwrap_or("")
            );
        }
    }
    Ok(EXIT_OK)
}

fn run_cryptosec(args: CryptoSecArgs) -> Result<i32, CliError> {
    match args.command {
        CryptoSecCommand::Audit(args) => run_cryptosec_audit(args),
        CryptoSecCommand::AiReview(args) => run_cryptosec_ai_review(args),
        CryptoSecCommand::Triage(args) => run_cryptosec_triage(args),
        CryptoSecCommand::Report(args) => run_cryptosec_report(args),
        CryptoSecCommand::Keygen(args) => run_cryptosec_keygen(args),
        CryptoSecCommand::InspectKey(args) => run_cryptosec_inspect_key(args),
        CryptoSecCommand::Bundle(args) => run_cryptosec_bundle(args),
        CryptoSecCommand::VerifyBundle(args) => run_cryptosec_verify_bundle(args),
        CryptoSecCommand::Review(args) => run_cryptosec_review(args),
        CryptoSecCommand::Gate(args) => run_cryptosec_gate(args),
        CryptoSecCommand::Compare(args) => run_cryptosec_compare(args),
        CryptoSecCommand::Decisions(args) => run_cryptosec_decisions(args),
        CryptoSecCommand::Dependencies(args) => run_cryptosec_dependencies(args),
        CryptoSecCommand::TestResults(args) => run_cryptosec_test_results(args),
        CryptoSecCommand::Worker(args) => match args.command {
            CryptoSecWorkerCommand::ValidateProfile(args) => run_cryptosec_worker_validate(args),
            CryptoSecWorkerCommand::Plan(args) => run_cryptosec_worker_plan(args),
            CryptoSecWorkerCommand::Run(args) => run_cryptosec_worker_run(args),
            CryptoSecWorkerCommand::PrepareImage(args) => run_cryptosec_worker_prepare_image(args),
        },
    }
}

fn read_worker_profile(path: &Path) -> Result<pcara_cryptosec::ValidatedProfile, CliError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        CliError::Usage(format!(
            "cannot read worker profile {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(CliError::Usage(format!(
            "{} is not a worker profile file",
            path.display()
        )));
    }
    if metadata.len() > MAX_WORKER_PROFILE_BYTES as u64 {
        return Err(CliError::Usage(format!(
            "worker profile exceeds the maximum size of {MAX_WORKER_PROFILE_BYTES} bytes"
        )));
    }
    let bytes = std::fs::read(path).map_err(|error| {
        CliError::Usage(format!(
            "cannot read worker profile {}: {error}",
            path.display()
        ))
    })?;
    Ok(load_worker_profile(&bytes)?)
}

fn run_cryptosec_worker_validate(args: CryptoSecWorkerProfileArgs) -> Result<i32, CliError> {
    let validated = read_worker_profile(&args.profile)?;
    let profile = &validated.profile;
    if args.json {
        let summary = serde_json::json!({
            "valid": true,
            "name": profile.name,
            "digest": validated.digest,
            "backend": profile.backend.kind,
            "runtime_version": profile.backend.runtime_version,
            "image_sha256": profile.image.rootfs_sha256,
            "commands": profile.commands.iter().map(|command| command.id.as_str()).collect::<Vec<_>>(),
            "network": profile.network,
        });
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "worker profile {} is valid ({}): {} command(s), runsc {}, network {}",
            profile.name,
            validated.digest,
            profile.commands.len(),
            profile.backend.runtime_version,
            profile.network
        );
    }
    Ok(EXIT_OK)
}

fn run_cryptosec_worker_plan(args: CryptoSecWorkerPlanArgs) -> Result<i32, CliError> {
    let validated = read_worker_profile(&args.profile)?;
    let platform = match args.platform.as_deref() {
        Some("systrap") => WorkerPlatform::Systrap,
        Some("kvm") => WorkerPlatform::Kvm,
        Some(other) => {
            return Err(CliError::Usage(format!(
                "unknown gVisor platform {other}; use systrap or kvm"
            )))
        }
        None => match validated.profile.backend.platform {
            WorkerPlatform::Auto => {
                if std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/kvm")
                    .is_ok()
                {
                    WorkerPlatform::Kvm
                } else {
                    WorkerPlatform::Systrap
                }
            }
            platform => platform,
        },
    };
    let resolve = |path: &Path, what: &str| {
        let resolved = path.canonicalize().map_err(|error| {
            CliError::Usage(format!("cannot resolve {what} {}: {error}", path.display()))
        })?;
        if !resolved.is_dir() {
            return Err(CliError::Usage(format!(
                "{what} {} is not a directory",
                path.display()
            )));
        }
        Ok(resolved)
    };
    let mut dependencies = std::collections::BTreeMap::new();
    for entry in &args.dependency {
        let (name, dir) = entry
            .split_once('=')
            .ok_or_else(|| CliError::Usage(format!("--dependency {entry} must be NAME=DIR")))?;
        if dependencies
            .insert(name.to_string(), resolve(Path::new(dir), "dependency")?)
            .is_some()
        {
            return Err(CliError::Usage(format!("--dependency {name} given twice")));
        }
    }
    let inputs = PlanInputs {
        rootfs: resolve(&args.rootfs, "rootfs")?,
        repository: resolve(&args.repo, "repository")?,
        dependencies,
        scratch: None,
    };
    let plan = plan_worker_command(&validated, &args.command, &inputs, platform)?;
    println!("{}", serde_json::to_string_pretty(&plan)?);
    Ok(EXIT_OK)
}

fn run_cryptosec_worker_prepare_image(
    args: CryptoSecWorkerPrepareImageArgs,
) -> Result<i32, CliError> {
    if !args.input.is_file() {
        return Err(CliError::Usage(format!(
            "{} is not a root filesystem tar",
            args.input.display()
        )));
    }
    if args.output.exists() && !args.force {
        return Err(CliError::Usage(format!(
            "{} exists; pass --force to overwrite it",
            args.output.display()
        )));
    }
    let result = pcara_cryptosec::normalize_rootfs(&args.input, &args.output)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!(
            "rootfs_sha256 {} ({} entries, {} bytes; dropped {}) -> {}",
            result.sha256,
            result.entries,
            result.bytes,
            if result.dropped.is_empty() {
                "nothing".to_string()
            } else {
                result.dropped.join(", ")
            },
            args.output.display()
        );
    }
    Ok(EXIT_OK)
}

fn find_on_path(program: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(program))
            .find(|candidate| candidate.is_file())
    })
}

/// Set on the copy of `pcara` that runs inside the worker's user namespace.
#[cfg(target_os = "linux")]
const WORKER_USERNS_ENV: &str = "PCARA_WORKER_USERNS";

/// Without root, run this same command again inside a new user, mount and
/// cgroup namespace (subordinate ids from /etc/subuid and /etc/subgid map the
/// sandbox's user), where it may mount the scratch tmpfs; the sandbox's
/// cgroup then comes from the caller's delegated cgroup v2 subtree.
#[cfg(target_os = "linux")]
fn rerun_worker_in_user_namespace() -> Result<Option<i32>, CliError> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let already = std::env::var_os(WORKER_USERNS_ENV).is_some();
    let Some((setpriv, unshare)) = user_namespace_tools(&status, already, system_tool)? else {
        return Ok(None);
    };
    let exe = std::env::current_exe()?;
    let status = std::process::Command::new(setpriv)
        .args(["--pdeathsig", "KILL", "--"])
        .arg(unshare)
        .args(["--map-auto", "--map-root-user", "--mount", "--cgroup", "--"])
        .arg(exe)
        .args(std::env::args_os().skip(1))
        .env(WORKER_USERNS_ENV, "1")
        .status()?;
    Ok(Some(status.code().unwrap_or(EXIT_ERROR)))
}

/// A system tool from the standard directories, never from `PATH`.
#[cfg(target_os = "linux")]
fn system_tool(name: &str) -> Option<std::path::PathBuf> {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
}

/// `setpriv` and `unshare` to rerun the worker in a user namespace, or
/// `None` when it is root (by `/proc/self/status`) or already rerun.
#[cfg(target_os = "linux")]
fn user_namespace_tools(
    status: &str,
    already: bool,
    tool: fn(&str) -> Option<std::path::PathBuf>,
) -> Result<Option<(std::path::PathBuf, std::path::PathBuf)>, CliError> {
    let euid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|fields| fields.split_whitespace().nth(1));
    if euid == Some("0") || already {
        return Ok(None);
    }
    let (Some(setpriv), Some(unshare)) = (tool("setpriv"), tool("unshare")) else {
        return Err(CliError::Usage(
            "running the worker without root needs setpriv and unshare (util-linux)".to_string(),
        ));
    };
    if tool("newuidmap").is_none() || tool("newgidmap").is_none() {
        return Err(CliError::Usage(
            "running the worker without root needs newuidmap and newgidmap (the uidmap package) and subordinate ids for this user in /etc/subuid and /etc/subgid; or run it as root".to_string(),
        ));
    }
    Ok(Some((setpriv, unshare)))
}

fn run_cryptosec_worker_run(args: CryptoSecWorkerRunArgs) -> Result<i32, CliError> {
    #[cfg(target_os = "linux")]
    if let Some(code) = rerun_worker_in_user_namespace()? {
        return Ok(code);
    }
    let profile = read_worker_profile(&args.profile)?;
    let runsc = match args.runsc {
        Some(path) => path,
        None => find_on_path("runsc").ok_or_else(|| {
            CliError::Usage(
                "runsc is not on PATH; install the pinned gVisor release or pass --runsc"
                    .to_string(),
            )
        })?,
    };
    let mut dependency_archives = std::collections::BTreeMap::new();
    for entry in &args.dependency {
        let (name, archive) = entry
            .split_once('=')
            .ok_or_else(|| CliError::Usage(format!("--dependency {entry} must be NAME=ARCHIVE")))?;
        if dependency_archives
            .insert(name.to_string(), PathBuf::from(archive))
            .is_some()
        {
            return Err(CliError::Usage(format!("--dependency {name} given twice")));
        }
    }
    let result = run_worker(&WorkerRunRequest {
        profile,
        command_id: args.command,
        image_archive: args.image,
        repository: args.repo,
        dependency_archives,
        output: args.out.clone(),
        runsc,
        work_parent: args.work_dir,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        let status = match result.status {
            WorkerRunStatus::Succeeded => "succeeded",
            WorkerRunStatus::Failed => "failed",
            WorkerRunStatus::Killed => "killed",
            WorkerRunStatus::TimedOut => "timed out",
        };
        let collected = result
            .outputs
            .iter()
            .filter(|output| output.state == "collected")
            .count();
        println!(
            "command {} {status} in {:.1} s (exit {}); {collected} of {} outputs collected; stdout {} bytes{}, stderr {} bytes{}; evidence in {}",
            result.command_id,
            result.wall_milliseconds as f64 / 1000.0,
            result
                .exit_code
                .map_or_else(|| "none".to_string(), |code| code.to_string()),
            result.outputs.len(),
            result.stdout.bytes_seen,
            if result.stdout.truncated { " (truncated)" } else { "" },
            result.stderr.bytes_seen,
            if result.stderr.truncated { " (truncated)" } else { "" },
            args.out.display()
        );
    }
    Ok(if result.status == WorkerRunStatus::Succeeded {
        EXIT_OK
    } else {
        EXIT_ERROR
    })
}

fn read_cryptosec_sidecar_input(path: &Path, flag: &str) -> Result<Vec<u8>, CliError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        CliError::Usage(format!("cannot read {flag} {}: {error}", path.display()))
    })?;
    if !metadata.is_file() {
        return Err(CliError::Usage(format!(
            "{flag} {} is not a file",
            path.display()
        )));
    }
    if metadata.len() > MAX_AUDIT_SIDECAR_BYTES as u64 {
        return Err(CliError::Usage(format!(
            "{flag} {} exceeds the maximum sidecar size of {MAX_AUDIT_SIDECAR_BYTES} bytes",
            path.display()
        )));
    }
    std::fs::read(path)
        .map_err(|error| CliError::Usage(format!("cannot read {flag} {}: {error}", path.display())))
}

fn run_cryptosec_audit(args: CryptoSecAuditArgs) -> Result<i32, CliError> {
    if args.slither_version.is_some() && args.slither_json.is_empty() {
        return Err(CliError::Usage(
            "--slither-version requires --slither-json".to_string(),
        ));
    }
    let scan_absolute = args
        .path
        .canonicalize()
        .unwrap_or_else(|_| std::path::absolute(&args.path).unwrap_or_else(|_| args.path.clone()));
    let output_absolute = canonicalize_output(&args.output).map_err(|source| {
        CliError::Usage(format!(
            "cannot resolve --output {}: {source}",
            args.output.display()
        ))
    })?;
    if output_absolute == scan_absolute {
        return Err(CliError::Usage(
            "--output must not be the scan root; choose a subdirectory or a path outside the repository"
                .to_string(),
        ));
    }
    let config = ScanConfig {
        excluded_absolute_paths: vec![output_absolute.clone()],
        ..ScanConfig::default()
    };
    let scan_result = scan(&args.path, &config)?;
    let mut inputs = Vec::new();
    for sarif_path in &args.sarif {
        let bytes = std::fs::read(sarif_path).map_err(|error| {
            CliError::Usage(format!(
                "cannot read --sarif {}: {error}",
                sarif_path.display()
            ))
        })?;
        let file_name = sarif_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("analyzer.sarif.json")
            .to_string();
        inputs.push(AnalyzerInput::sarif(file_name, bytes));
    }
    for slither_path in &args.slither_json {
        let bytes = std::fs::read(slither_path).map_err(|error| {
            CliError::Usage(format!(
                "cannot read --slither-json {}: {error}",
                slither_path.display()
            ))
        })?;
        let file_name = slither_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("slither.json")
            .to_string();
        inputs.push(AnalyzerInput::slither_json(
            file_name,
            bytes,
            args.slither_version.clone(),
        ));
    }
    let threat_model = if let Some(threat_model_path) = &args.threat_model {
        let bytes = std::fs::read(threat_model_path).map_err(|error| {
            CliError::Usage(format!(
                "cannot read --threat-model {}: {error}",
                threat_model_path.display()
            ))
        })?;
        Some(parse_threat_model(&bytes)?)
    } else {
        None
    };
    let dependencies_sidecar = match &args.dependencies {
        Some(path) => Some(read_cryptosec_sidecar_input(path, "--dependencies")?),
        None => None,
    };
    let economic_inputs_sidecar = match &args.economic_inputs {
        Some(path) => Some(read_cryptosec_sidecar_input(path, "--economic-inputs")?),
        None => None,
    };
    let test_results_sidecar = match &args.test_results {
        Some(path) => Some(read_cryptosec_sidecar_input(path, "--test-results")?),
        None => None,
    };
    let worker_result_sidecar = match &args.worker_result {
        Some(path) => Some(read_cryptosec_sidecar_input(path, "--worker-result")?),
        None => None,
    };
    let ai_review_sidecar = match &args.ai_review {
        Some(path) => Some(read_cryptosec_sidecar_input(path, "--ai-review")?),
        None => None,
    };
    let product = build_audit_with_options(
        &args.path,
        &scan_result.snapshot,
        scan_result.partial,
        &inputs,
        &AuditOptions {
            threat_model,
            dependencies_sidecar,
            test_results_sidecar,
            worker_result_sidecar,
            ai_review_sidecar,
            economic_inputs_sidecar,
        },
    )?;
    let written = write_audit(&output_absolute, &product, args.force)?;
    let manifest = &product.manifest;
    if args.json {
        print!("{}", product.manifest_json);
    } else {
        eprintln!(
            "pcara cryptosec: status={} snapshot={} -> {}",
            manifest.status.as_str(),
            manifest.snapshot_id,
            args.output.display()
        );
        eprintln!(
            "  scope: {} Solidity files ({}, {} test), frameworks: {}",
            manifest.scope.solidity_file_count,
            manifest.scope.source_files.len(),
            manifest.scope.test_files.len(),
            if manifest.project.frameworks.is_empty() {
                "none detected".to_string()
            } else {
                manifest.project.frameworks.join(", ")
            }
        );
        eprintln!(
            "  findings: {} total ({} candidate, {} validated)",
            manifest.findings_summary.total,
            manifest.findings_summary.candidate_count,
            manifest.findings_summary.validated_count
        );
        if let Some(sidecars) = &manifest.sidecars {
            if let Some(dependencies) = &sidecars.dependencies {
                eprintln!(
                    "  sidecar dependencies: {} declared dependency record(s), {} remapping(s), {} warning(s)",
                    dependencies.dependency_count,
                    dependencies.remapping_count,
                    dependencies.warning_count
                );
            }
            if let Some(test_results) = &sidecars.test_results {
                eprintln!(
                    "  sidecar test results: forge@{} recorded {} test(s): {} passed, {} failed, {} skipped, {} warning(s)",
                    test_results.tool.version,
                    test_results.summary.tests,
                    test_results.summary.passed,
                    test_results.summary.failed,
                    test_results.summary.skipped,
                    test_results.warning_count
                );
            }
            if let Some(inputs) = &sidecars.economic_inputs {
                eprintln!(
                    "  sidecar economic inputs: {} assumption(s), {} limitation(s)",
                    inputs.assumption_count, inputs.limitation_count
                );
            }
        }
        for diagnostic in &manifest.diagnostics {
            eprintln!(
                "  {} [{}] {}",
                diagnostic.severity, diagnostic.code, diagnostic.message
            );
        }
        if manifest.status == AuditStatus::StaticAnalysisNotRun {
            eprintln!(
                "pcara cryptosec: warning: no static analyzer results were supplied; this output is not a static audit"
            );
        } else {
            eprintln!(
                "pcara cryptosec: static analysis candidates only; not a completed professional audit"
            );
        }
        for path in &written {
            eprintln!("  wrote {}", path.display());
        }
        if scan_result.partial && !args.allow_partial {
            eprintln!("pcara: scan analysis is partial; use --allow-partial to exit 0");
        }
    }
    if scan_result.partial && !args.allow_partial {
        Ok(EXIT_PARTIAL)
    } else {
        Ok(EXIT_OK)
    }
}

fn run_cryptosec_triage(args: CryptoSecTriageArgs) -> Result<i32, CliError> {
    let audit_input = args.audit_dir.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve audit directory {}: {error}",
            args.audit_dir.display()
        ))
    })?;
    if !audit_input.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not an audit directory",
            args.audit_dir.display()
        )));
    }
    let (manifest, findings) = load_audit_directory(&audit_input)?;
    let decision_bytes = std::fs::read(&args.decisions).map_err(|error| {
        CliError::Usage(format!(
            "cannot read --decisions {}: {error}",
            args.decisions.display()
        ))
    })?;
    let decisions = parse_triage_decisions(&decision_bytes)?;
    let product = apply_triage(&manifest, findings, &decisions)?;
    let (output_absolute, in_place) = if let Some(output) = &args.output {
        let output_absolute = canonicalize_output(output).map_err(|source| {
            CliError::Usage(format!(
                "cannot resolve --output {}: {source}",
                output.display()
            ))
        })?;
        let in_place = output_absolute == audit_input;
        (output_absolute, in_place)
    } else {
        (audit_input.clone(), true)
    };
    let mut written = write_audit(&output_absolute, &product, args.force || in_place)?;
    if !in_place {
        written.extend(write_sidecar_files_from_audit(
            &audit_input,
            &output_absolute,
            &product.manifest,
        )?);
    }
    let updated = &product.manifest;
    if args.json {
        print!("{}", product.manifest_json);
    } else {
        eprintln!(
            "pcara cryptosec triage: {} decision(s), audit {} -> {}",
            decisions.len(),
            updated.audit_id,
            output_absolute.display()
        );
        eprintln!(
            "  findings: {} total ({} candidate, {} validated)",
            updated.findings_summary.total,
            updated.findings_summary.candidate_count,
            updated.findings_summary.validated_count
        );
        for (status, count) in &updated.findings_summary.by_status {
            eprintln!("  status {status}: {count}");
        }
        for path in &written {
            eprintln!("  wrote {}", path.display());
        }
        eprintln!(
            "pcara cryptosec: triage decisions are manual-review annotations, not proof of exploitability or a completed professional audit"
        );
    }
    Ok(EXIT_OK)
}

fn run_cryptosec_report(args: CryptoSecReportArgs) -> Result<i32, CliError> {
    let audit_dir = args.audit_dir.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve audit directory {}: {error}",
            args.audit_dir.display()
        ))
    })?;
    if !audit_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not an audit directory",
            args.audit_dir.display()
        )));
    }
    let (manifest, findings) = load_audit_directory(&audit_dir)?;
    let report = match args.format.as_str() {
        "html" => render_html(&manifest, &findings),
        "markdown" => render_markdown(&manifest, &findings),
        other => {
            return Err(CliError::Usage(format!(
                "unsupported report format {other:?}; use html or markdown"
            )))
        }
    };
    if let Some(output) = args.output {
        write_bytes_file(&output, report.as_bytes())?;
        eprintln!(
            "pcara cryptosec report: {} ({} bytes) -> {}",
            args.format,
            report.len(),
            output.display()
        );
    } else {
        print!("{report}");
    }
    Ok(EXIT_OK)
}

fn map_key_file_error(error: CryptoSecError, flag: &str, path: &Path) -> CliError {
    match error {
        CryptoSecError::Io { .. } => {
            CliError::Usage(format!("cannot read {flag} {}: {error}", path.display()))
        }
        other => CliError::CryptoSec(other),
    }
}

fn run_cryptosec_keygen(args: CryptoSecKeygenArgs) -> Result<i32, CliError> {
    let generated = match args.algorithm {
        CryptoSecKeyAlgorithm::Hybrid => {
            generate_hybrid_keypair_files(&args.private_key, &args.public_key, args.force)?
        }
        CryptoSecKeyAlgorithm::Ed25519 => {
            generate_keypair_files(&args.private_key, &args.public_key, args.force)?
        }
    };
    let hybrid = args.algorithm == CryptoSecKeyAlgorithm::Hybrid;
    if args.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "ok": true,
                "algorithm": generated.algorithm,
                "post_quantum": hybrid,
                "public_key": generated.public_key,
                "key_id": generated.key_id,
                "private_key_path": generated.private_key_path.display().to_string(),
                "public_key_path": generated.public_key_path.display().to_string(),
            }))?
        );
        std::io::Write::flush(&mut std::io::stdout())?;
    } else {
        if hybrid {
            eprintln!(
                "pcara cryptosec keygen: wrote hybrid Ed25519 + ML-DSA-65 keypair (post-quantum)"
            );
        } else {
            eprintln!("pcara cryptosec keygen: wrote Ed25519 keypair");
        }
        eprintln!(
            "  private key: {} (mode 0600 on Unix; keep secret)",
            generated.private_key_path.display()
        );
        if hybrid {
            eprintln!(
                "  public key: {} ({} hex characters)",
                generated.public_key_path.display(),
                generated.public_key.len()
            );
        } else {
            eprintln!(
                "  public key: {} -> {}",
                generated.public_key,
                generated.public_key_path.display()
            );
        }
        eprintln!("  key id: {}", generated.key_id);
        if !hybrid {
            eprintln!(
                "pcara cryptosec: note: Ed25519-only keys are not post-quantum; omit --algorithm for a hybrid key"
            );
        }
        eprintln!("pcara cryptosec: the private key signs report bundle IDs; never share it");
    }
    Ok(EXIT_OK)
}

fn run_cryptosec_inspect_key(args: CryptoSecInspectKeyArgs) -> Result<i32, CliError> {
    let key = load_bundle_public_key_file(&args.public_key)
        .map_err(|error| map_key_file_error(error, "--public-key", &args.public_key))?;
    let public_key = key.to_text();
    let key_id = key.key_id();
    let ed25519_key_id = match &key {
        BundlePublicKey::Hybrid(hybrid) => Some(hybrid.ed25519_key_id()),
        BundlePublicKey::Ed25519(_) => None,
    };
    let revoked = if let Some(path) = &args.revoked_keys {
        let revoked_ids = load_revoked_keys_file(path)
            .map_err(|error| map_key_file_error(error, "--revoked-keys", path))?;
        Some(key.is_revoked(&revoked_ids))
    } else {
        None
    };
    if args.json {
        let mut value = serde_json::json!({
            "ok": true,
            "algorithm": key.algorithm(),
            "post_quantum": key.is_post_quantum(),
            "public_key": public_key,
            "key_id": key_id,
            "path": args.public_key.display().to_string(),
        });
        if let Some(object) = value.as_object_mut() {
            if let Some(ed25519_key_id) = &ed25519_key_id {
                object.insert(
                    "ed25519_key_id".to_string(),
                    serde_json::Value::String(ed25519_key_id.clone()),
                );
            }
            if let Some(revoked) = revoked {
                object.insert("revoked".to_string(), serde_json::Value::Bool(revoked));
            }
        }
        println!("{}", serde_json::to_string(&value)?);
    } else {
        eprintln!("pcara cryptosec inspect-key: {key_id}");
        eprintln!(
            "  algorithm: {}{}",
            key.algorithm(),
            if key.is_post_quantum() {
                " (post-quantum hybrid)"
            } else {
                " (not post-quantum)"
            }
        );
        match &key {
            BundlePublicKey::Ed25519(_) => eprintln!("  public key: {public_key}"),
            BundlePublicKey::Hybrid(hybrid) => {
                eprintln!(
                    "  ed25519 public key: {}",
                    pcara_cryptosec::public_key_hex(hybrid.ed25519())
                );
                if let Some(ed25519_key_id) = &ed25519_key_id {
                    eprintln!("  ed25519 key id: {ed25519_key_id}");
                }
            }
        }
        eprintln!("  file: {}", args.public_key.display());
        if let Some(revoked) = revoked {
            eprintln!(
                "  revocation status: {}",
                if revoked { "revoked" } else { "not revoked" }
            );
        }
    }
    Ok(EXIT_OK)
}

fn run_cryptosec_bundle(args: CryptoSecBundleArgs) -> Result<i32, CliError> {
    let audit_dir = args.audit_dir.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve audit directory {}: {error}",
            args.audit_dir.display()
        ))
    })?;
    if !audit_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not an audit directory",
            args.audit_dir.display()
        )));
    }
    let signing_key = if let Some(path) = &args.signing_key {
        Some(
            load_bundle_signing_key_file(path)
                .map_err(|error| map_key_file_error(error, "--signing-key", path))?,
        )
    } else {
        None
    };
    let product = build_bundle_with_key(&audit_dir, signing_key.as_ref())?;
    write_bundle_file(&args.output, &product, args.force)?;
    let algorithm = product
        .manifest
        .signature
        .as_ref()
        .map(|signature| signature.algorithm.as_str());
    let signed = algorithm.is_some();
    eprintln!(
        "pcara cryptosec bundle: {} ({} bytes, {}) -> {}",
        product.manifest.bundle_id,
        product.archive.len(),
        match algorithm {
            Some(algorithm) => format!("signed {algorithm}"),
            None => "unsigned".to_string(),
        },
        args.output.display()
    );
    if algorithm.is_some_and(|algorithm| algorithm != BUNDLE_HYBRID_SIGNATURE_ALGORITHM) {
        eprintln!(
            "pcara cryptosec: note: Ed25519-only signature is not post-quantum; sign with a hybrid key from `pcara cryptosec keygen` to add ML-DSA-65"
        );
    }
    if !signed {
        eprintln!(
            "pcara cryptosec: warning: bundle is unsigned; artifact integrity is not authenticated by a signer"
        );
    }
    eprintln!(
        "pcara cryptosec: report bundle contains static analysis candidates only; not a completed professional audit"
    );
    Ok(EXIT_OK)
}

fn run_cryptosec_verify_bundle(args: CryptoSecVerifyBundleArgs) -> Result<i32, CliError> {
    let bundle_path = args.bundle.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve bundle {}: {error}",
            args.bundle.display()
        ))
    })?;
    if !bundle_path.is_file() {
        return Err(CliError::Usage(format!(
            "{} is not a bundle file",
            args.bundle.display()
        )));
    }
    let mut trusted_keys = Vec::new();
    if let Some(path) = &args.public_key {
        trusted_keys.push(
            load_bundle_public_key_file(path)
                .map_err(|error| map_key_file_error(error, "--public-key", path))?,
        );
    }
    if let Some(path) = &args.trusted_keys {
        trusted_keys.extend(
            load_trusted_bundle_keys_file(path)
                .map_err(|error| map_key_file_error(error, "--trusted-keys", path))?,
        );
    }
    let mut revoked_key_ids = Vec::new();
    if let Some(path) = &args.revoked_keys {
        revoked_key_ids = load_revoked_keys_file(path)
            .map_err(|error| map_key_file_error(error, "--revoked-keys", path))?;
    }
    let options = BundleVerifyOptions {
        trusted_keys,
        revoked_key_ids,
        require_post_quantum: args.require_post_quantum,
    };
    let revoked_key_ids = &options.revoked_key_ids;
    let verification = verify_bundle_file_with_options(&bundle_path, &options)?;
    if args.require_signed && !verification.signed {
        return Err(CliError::CryptoSec(CryptoSecError::InvalidSignature(
            "bundle is unsigned (--require-signed)".to_string(),
        )));
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&verification)?);
    } else {
        eprintln!(
            "pcara cryptosec verify-bundle: verified {}",
            verification.bundle_id
        );
        eprintln!("  audit: {}", verification.audit_id);
        eprintln!("  snapshot: {}", verification.snapshot_id);
        eprintln!("  archive sha256: {}", verification.archive_sha256);
        eprintln!(
            "  files: {} ({})",
            verification.files.len(),
            verification.files.join(", ")
        );
        if verification.signed && verification.post_quantum {
            eprintln!(
                "  signature: verified hybrid Ed25519 + ML-DSA-65, both halves (post-quantum; Ed25519 half {})",
                verification.public_key.as_deref().unwrap_or("unknown")
            );
            if let Some(key_id) = &verification.signer_key_id {
                eprintln!("  signer key id: {key_id}");
            }
        } else if verification.signed {
            eprintln!(
                "  signature: verified Ed25519 ({}; not post-quantum)",
                verification.public_key.as_deref().unwrap_or("unknown")
            );
            if let Some(key_id) = &verification.signer_key_id {
                eprintln!("  signer key id: {key_id}");
            }
        } else {
            eprintln!("  signature: none (unsigned bundle)");
        }
        if verification.trusted_public_key {
            eprintln!("  signer identity: matched trusted public key");
        }
        if !revoked_key_ids.is_empty() {
            eprintln!(
                "  revocation list: checked {} revoked key(s)",
                revoked_key_ids.len()
            );
        }
        for warning in &verification.warnings {
            eprintln!("  warning: {warning}");
        }
    }
    Ok(EXIT_OK)
}

fn run_cryptosec_review(args: CryptoSecReviewArgs) -> Result<i32, CliError> {
    if !args.bind.is_loopback() {
        return Err(CliError::Usage(
            "--bind must be a loopback address (127.0.0.1 or ::1); the local review server refuses non-loopback network exposure"
                .to_string(),
        ));
    }
    let audit_dir = args.audit_dir.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve audit directory {}: {error}",
            args.audit_dir.display()
        ))
    })?;
    if !audit_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not an audit directory",
            args.audit_dir.display()
        )));
    }
    let server = ReviewServer::bind(&audit_dir, args.bind, args.port)?;
    let url = server.url();
    let address = server.local_addr();
    let audit_id = server.audit_id().to_string();
    if args.json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "ok": true,
                "url": url,
                "bind": address.ip().to_string(),
                "port": address.port(),
                "audit_id": audit_id,
                "audit_dir": audit_dir.display().to_string(),
            }))?
        );
        std::io::Write::flush(&mut std::io::stdout())?;
    } else {
        eprintln!("pcara cryptosec review: local review server ready");
        eprintln!("  audit: {audit_id}");
        eprintln!("  open: {url}");
        eprintln!("  security: loopback-only binding, per-session token URL + request header, no external assets; Ctrl-C to stop");
        eprintln!("pcara cryptosec: triage decisions are manual-review annotations, not proof of exploitability or a completed professional audit");
    }
    server.serve()?;
    Ok(EXIT_OK)
}

fn run_cryptosec_gate(args: CryptoSecGateArgs) -> Result<i32, CliError> {
    let audit_dir = args.audit_dir.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve audit directory {}: {error}",
            args.audit_dir.display()
        ))
    })?;
    if !audit_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not an audit directory",
            args.audit_dir.display()
        )));
    }
    let (manifest, findings) = load_audit_directory(&audit_dir)?;
    let result = evaluate_gate(
        &manifest,
        &findings,
        &GateOptions {
            fail_on_severity: args.fail_on_severity,
            fail_on_statuses: args.fail_on_statuses,
            require_reviewed: args.require_reviewed,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print!("{}", render_gate_text(&result));
    }
    if result.ok {
        Ok(EXIT_OK)
    } else {
        Ok(EXIT_GATE_FAILED)
    }
}

fn run_cryptosec_compare(args: CryptoSecCompareArgs) -> Result<i32, CliError> {
    let baseline_dir = args.baseline.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve baseline audit directory {}: {error}",
            args.baseline.display()
        ))
    })?;
    let current_dir = args.current.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve current audit directory {}: {error}",
            args.current.display()
        ))
    })?;
    if !baseline_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not an audit directory",
            args.baseline.display()
        )));
    }
    if !current_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not an audit directory",
            args.current.display()
        )));
    }
    let (baseline_manifest, baseline_findings) = load_audit_directory(&baseline_dir)?;
    let (current_manifest, current_findings) = load_audit_directory(&current_dir)?;
    let comparison = compare_audits(
        &baseline_manifest,
        &baseline_findings,
        &current_manifest,
        &current_findings,
    )?;
    let rendered = match args.format.as_str() {
        "json" => format!(
            "{}
",
            serde_json::to_string_pretty(&comparison)?
        ),
        "markdown" => render_comparison_markdown(&comparison),
        other => {
            return Err(CliError::Usage(format!(
                "unsupported comparison format {other:?}; use json or markdown"
            )))
        }
    };
    if let Some(output) = &args.output {
        write_bytes_file(output, rendered.as_bytes())?;
        eprintln!(
            "pcara cryptosec compare: {} new, {} resolved, {} persisting, {} status changed -> {}",
            comparison.summary.new_findings,
            comparison.summary.resolved_findings,
            comparison.summary.persisting_findings,
            comparison.summary.status_changed,
            output.display()
        );
    } else {
        print!("{rendered}");
    }
    Ok(EXIT_OK)
}

fn run_cryptosec_decisions(args: CryptoSecDecisionsArgs) -> Result<i32, CliError> {
    let audit_dir = args.audit_dir.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve audit directory {}: {error}",
            args.audit_dir.display()
        ))
    })?;
    if !audit_dir.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not an audit directory",
            args.audit_dir.display()
        )));
    }
    let (_manifest, findings) = load_audit_directory(&audit_dir)?;
    let decisions = export_triage_decisions(&findings)?;
    let rendered = render_triage_decisions_json(&decisions)?;
    if let Some(output) = &args.output {
        write_bytes_file(output, rendered.as_bytes())?;
        eprintln!(
            "pcara cryptosec decisions: {} reviewed finding(s) -> {}",
            decisions.len(),
            output.display()
        );
    } else {
        print!("{rendered}");
    }
    Ok(EXIT_OK)
}

fn run_cryptosec_ai_review(args: CryptoSecAiReviewArgs) -> Result<i32, CliError> {
    let (manifest, findings) = load_audit_directory(&args.audit_dir)?;
    if args.output.exists() && !args.force {
        return Err(CliError::Usage(format!(
            "{} exists; pass --force to overwrite",
            args.output.display()
        )));
    }
    let root = args.repo.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve --repo {}: {error}",
            args.repo.display()
        ))
    })?;
    let audit_absolute = args
        .audit_dir
        .canonicalize()
        .unwrap_or_else(|_| args.audit_dir.clone());
    let config = ScanConfig {
        excluded_absolute_paths: vec![audit_absolute],
        ..ScanConfig::default()
    };
    let scan_result = scan(&root, &config)?;
    if scan_result.snapshot.snapshot_id != manifest.snapshot_id {
        return Err(CliError::Usage(format!(
            "the repository now scans as {}, but the audit was built from {}; review the same tree the audit saw",
            scan_result.snapshot.snapshot_id, manifest.snapshot_id
        )));
    }
    let provider_name = args.provider.as_str();
    let provider: Box<dyn pcara_ai::ModelProvider> = match provider_name {
        "opencodego" => Box::new(OpenCodeGoProvider::from_env().ok_or_else(|| {
            CliError::Usage("--provider opencodego needs OPENCODE_API_KEY".to_string())
        })?),
        "openrouter" => Box::new(OpenRouterProvider::from_env().ok_or_else(|| {
            CliError::Usage("--provider openrouter needs OPENROUTER_API_KEY".to_string())
        })?),
        "openai" => Box::new(OpenAiProvider::from_env().ok_or_else(|| {
            CliError::Usage("--provider openai needs OPENAI_API_KEY".to_string())
        })?),
        "anthropic" => Box::new(AnthropicProvider::from_env().ok_or_else(|| {
            CliError::Usage("--provider anthropic needs ANTHROPIC_API_KEY".to_string())
        })?),
        "muse" => Box::new(MuseProvider::from_env().ok_or_else(|| {
            CliError::Usage("--provider muse needs MODEL_API_KEY".to_string())
        })?),
        "mimo" => Box::new(MiMoProvider::from_env().ok_or_else(|| {
            CliError::Usage("--provider mimo needs MIMO_API_KEY".to_string())
        })?),
        "gemini" => Box::new(GeminiProvider::from_env().ok_or_else(|| {
            CliError::Usage("--provider gemini needs GEMINI_API_KEY".to_string())
        })?),
        "local" => Box::new(LocalOpenAiProvider::from_env().ok_or_else(|| {
            CliError::Usage("--provider local needs PCARA_LOCAL_AI_URL".to_string())
        })?),
        other => match other.strip_prefix("replay:") {
            Some(path) => {
                let bytes = std::fs::read(path).map_err(|error| {
                    CliError::Usage(format!("cannot read replay file {path}: {error}"))
                })?;
                Box::new(pcara_cryptosec::ReplayProvider::from_json(&bytes)?)
            }
            None => {
                return Err(CliError::Usage(format!(
                    "unknown --provider {other}; use opencodego, openrouter, openai, anthropic, muse, mimo, gemini, local or replay:FILE"
                )))
            }
        },
    };
    let model = match args.model {
        Some(model) => model,
        None if provider_name == DEFAULT_AI_REVIEW_PROVIDER => {
            DEFAULT_OPENCODE_GO_MODEL.to_string()
        }
        None => {
            return Err(CliError::Usage(format!(
                "--provider {provider_name} needs --model; only {DEFAULT_AI_REVIEW_PROVIDER} has a default model ({DEFAULT_OPENCODE_GO_MODEL})"
            )))
        }
    };
    let mut options = pcara_cryptosec::AiReviewOptions::new(model);
    options.max_areas = args.max_areas;
    options.allow_source_egress = args.allow_source_egress.clone();
    options.budget = pcara_ai::RunBudget {
        max_tokens: args.max_tokens,
        max_cost: args.max_cost,
    };
    let outcome = pcara_cryptosec::run_ai_review(
        &root,
        &scan_result.snapshot,
        &manifest.audit_id,
        &findings,
        provider.as_ref(),
        &options,
    )?;
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&outcome.document)
            .map_err(|error| CliError::Usage(error.to_string()))?
    );
    write_bytes_file(&args.output, json.as_bytes())?;
    if args.json {
        print!("{json}");
    }
    let summary = &outcome.document["summary"];
    eprintln!(
        "pcara cryptosec ai-review: {} of {} area(s) reviewed with {} ({}); {} confirmed, {} likely, {} candidate, {} dropped by the evidence check -> {}",
        summary["areas_reviewed"],
        summary["areas_selected"],
        outcome.document["provider"]["adapter"].as_str().unwrap_or("?"),
        if outcome.document["provider"]["local"] == true {
            "local"
        } else {
            "hosted, source sent with --allow-source-egress"
        },
        outcome.confirmed,
        outcome.likely,
        outcome.candidate,
        outcome.dropped,
        args.output.display()
    );
    eprintln!(
        "  attach it with: pcara cryptosec audit ... --ai-review {}",
        args.output.display()
    );
    Ok(EXIT_OK)
}

fn run_cryptosec_dependencies(args: CryptoSecDependenciesArgs) -> Result<i32, CliError> {
    let root = args.path.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve repository {}: {error}",
            args.path.display()
        ))
    })?;
    if !root.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not a repository directory",
            args.path.display()
        )));
    }
    let product = collect_dependency_metadata(&root)?;
    if let Some(output) = &args.output {
        write_bytes_file(output, product.json.as_bytes())?;
        eprintln!(
            "pcara cryptosec dependencies: {} dependencies, {} remappings, {} warning(s) -> {}",
            product.report.dependencies.len(),
            product.report.remappings.len(),
            product.report.warnings.len(),
            output.display()
        );
    } else {
        print!("{}", product.json);
    }
    Ok(EXIT_OK)
}

fn run_cryptosec_test_results(args: CryptoSecTestResultsArgs) -> Result<i32, CliError> {
    let cargo = match args.format.as_str() {
        "forge-json" => false,
        "cargo-test" => true,
        other => {
            return Err(CliError::Usage(format!(
                "unknown test output format {other}; use forge-json or cargo-test"
            )))
        }
    };
    if args.from_worker {
        if args.stderr.is_some() {
            return Err(CliError::Usage(
                "--stderr is read from the worker directory with --from-worker".to_string(),
            ));
        }
        let format = if cargo {
            WorkerTestFormat::CargoTest
        } else {
            WorkerTestFormat::ForgeJson
        };
        let product = test_results_from_worker(&args.input, format, args.forge_version.as_deref())?;
        return emit_test_results(&product, args.output.as_deref());
    }
    if args.stderr.is_some() && !cargo {
        return Err(CliError::Usage(
            "--stderr is only used with --format cargo-test".to_string(),
        ));
    }
    let input = args.input.canonicalize().map_err(|error| {
        CliError::Usage(format!(
            "cannot resolve recorded test results {}: {error}",
            args.input.display()
        ))
    })?;
    if !input.is_file() {
        return Err(CliError::Usage(format!(
            "{} is not a recorded test results file",
            args.input.display()
        )));
    }
    let metadata = std::fs::metadata(&input).map_err(|error| {
        CliError::Usage(format!(
            "cannot inspect recorded test results {}: {error}",
            args.input.display()
        ))
    })?;
    if metadata.len() > MAX_TEST_RESULTS_BYTES as u64 {
        return Err(CliError::Usage(format!(
            "recorded test results exceed the maximum size of {MAX_TEST_RESULTS_BYTES} bytes"
        )));
    }
    let bytes = std::fs::read(&input).map_err(|error| {
        CliError::Usage(format!(
            "cannot read recorded test results {}: {error}",
            args.input.display()
        ))
    })?;
    let file_name = input
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("forge-test.json");
    let product = if cargo {
        let stderr = match &args.stderr {
            Some(path) => Some(read_cryptosec_sidecar_input(path, "--stderr")?),
            None => None,
        };
        normalize_cargo_test_output(
            file_name,
            &bytes,
            stderr.as_deref(),
            args.forge_version.as_deref(),
        )?
    } else {
        normalize_forge_test_results(file_name, &bytes, args.forge_version.as_deref())?
    };
    emit_test_results(&product, args.output.as_deref())
}

fn emit_test_results(
    product: &pcara_cryptosec::TestResultsProduct,
    output: Option<&Path>,
) -> Result<i32, CliError> {
    if let Some(output) = output {
        write_bytes_file(output, product.json.as_bytes())?;
        eprintln!(
            "pcara cryptosec test-results: {} suite(s), {} test(s): {} passed, {} failed, {} skipped, {} warning(s) -> {}",
            product.report.summary.suites,
            product.report.summary.tests,
            product.report.summary.passed,
            product.report.summary.failed,
            product.report.summary.skipped,
            product.report.warnings.len(),
            output.display()
        );
    } else {
        print!("{}", product.json);
    }
    Ok(EXIT_OK)
}

fn run_extension(args: ExtensionArgs) -> Result<i32, CliError> {
    match args.command {
        ExtensionCommand::Validate { manifest, json } => {
            let manifest = load_manifest(&manifest)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "id": manifest.id,
                        "version": manifest.version,
                        "category": manifest.category,
                        "protocol_versions": manifest.protocol_versions,
                        "entrypoint": manifest.entrypoint,
                    }))?
                );
            } else {
                println!(
                    "valid extension manifest: {}@{} ({})",
                    manifest.id, manifest.version, manifest.category
                );
            }
            Ok(EXIT_OK)
        }
        ExtensionCommand::Run {
            manifest,
            request,
            json,
        } => {
            let manifest = load_manifest(&manifest)?;
            let request_value = read_json(&request)?;
            let request = validate_request_value(&request_value)?;
            let adapter = ProcessAdapter::new(manifest, AdapterConfig::default());
            let output = adapter.run_detailed(&request, None)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::to_value(&output.response)?)?
                );
            } else {
                println!(
                    "extension {}@{} status={} findings={} facts={} complete={}",
                    output.response.extension.id,
                    output.response.extension.version,
                    output.response.status,
                    output.response.findings.len(),
                    output.response.facts.len(),
                    output.response.completeness.complete
                );
                if !output.stderr.is_empty() {
                    eprintln!("extension stderr: {}", output.stderr);
                }
            }
            Ok(EXIT_OK)
        }
    }
}

fn run_compare(args: CompareArgs) -> Result<i32, CliError> {
    let snapshot_a = read_json(&args.snapshot_a)?;
    let snapshot_b = read_json(&args.snapshot_b)?;
    let report_a = validate_document(&snapshot_a)?;
    let report_b = validate_document(&snapshot_b)?;
    if !report_a.is_valid() || !report_b.is_valid() {
        for (path, report) in [(&args.snapshot_a, &report_a), (&args.snapshot_b, &report_b)] {
            if !report.is_valid() {
                report_errors(report.artifact.as_str(), path, &report.errors, false);
            }
        }
        return Ok(EXIT_ERROR);
    }
    let report = compare_snapshots(&snapshot_a, &snapshot_b)?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("compare report is serializable")
        );
    } else {
        println!("snapshot A: {}", report.snapshot_a);
        println!("snapshot B: {}", report.snapshot_b);
        println!("changed: {}", if report.changed { "yes" } else { "no" });
        println!(
            "files: {} added, {} removed, {} modified, {} unchanged",
            report.files.added.len(),
            report.files.removed.len(),
            report.files.modified.len(),
            report.files.unchanged.len()
        );
        for entry in &report.files.added {
            println!("  + {}", entry.path);
        }
        for entry in &report.files.removed {
            println!("  - {}", entry.path);
        }
        for entry in &report.files.modified {
            println!("  ~ {}", entry.path);
        }
        println!(
            "symbols: {} added, {} removed, {} modified, {} unchanged",
            report.symbols.added.len(),
            report.symbols.removed.len(),
            report.symbols.modified.len(),
            report.symbols.unchanged
        );
    }
    Ok(EXIT_OK)
}

fn open_existing_workspace(path: &Path) -> Result<Workspace, CliError> {
    if path.join("workspace.db").is_file() {
        return Ok(Workspace::open_dir(path)?);
    }
    let nested = path.join(".pcara");
    if nested.join("workspace.db").is_file() {
        return Ok(Workspace::open_dir(&nested)?);
    }
    Err(CliError::Usage(format!(
        "no workspace found at {} or {}",
        path.display(),
        nested.display()
    )))
}

fn run_workspace(args: WorkspaceArgs) -> Result<i32, CliError> {
    match args.command {
        WorkspaceCommand::Inspect { path, json } => {
            let workspace = open_existing_workspace(&path)?;
            let info = workspace.inspect()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&info).expect("workspace info is serializable")
                );
            } else {
                println!("workspace: {}", info.workspace_root);
                println!("database: {}", info.database_path);
                println!("artifacts: {}", info.artifacts_path);
                println!("schema version: {}", info.schema_version);
                println!(
                    "snapshots: {}; artifacts: {} ({} bytes); parse cache entries: {}",
                    info.snapshot_count,
                    info.artifact_count,
                    info.total_artifact_bytes,
                    info.parse_cache_entries
                );
                for snapshot in &info.snapshots {
                    println!(
                        "  {} files={} symbols={} bridges={} completeness={} created={}",
                        snapshot.snapshot_id,
                        snapshot.file_count,
                        snapshot.symbol_count,
                        snapshot.bridge_count,
                        snapshot.completeness,
                        snapshot.created_at
                    );
                }
            }
            Ok(EXIT_OK)
        }
        WorkspaceCommand::Verify { path, json } => {
            let workspace = open_existing_workspace(&path)?;
            let report = workspace.verify()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .expect("verification report is serializable")
                );
            } else {
                for check in &report.checks {
                    println!("ok   {check}");
                }
                for error in &report.errors {
                    println!("FAIL {error}");
                }
                println!();
                println!(
                    "{}",
                    if report.ok {
                        "workspace verification passed."
                    } else {
                        "workspace verification failed."
                    }
                );
            }
            Ok(if report.ok { EXIT_OK } else { EXIT_ERROR })
        }
        WorkspaceCommand::Backup { path, destination } => {
            let workspace = open_existing_workspace(&path)?;
            workspace.backup(&destination)?;
            println!(
                "workspace backed up to {} (database + artifacts)",
                destination.display()
            );
            Ok(EXIT_OK)
        }
        WorkspaceCommand::Export {
            path,
            snapshot_id,
            output,
            force,
        } => {
            let workspace = open_existing_workspace(&path)?;
            let (snapshot_path, graph_path) =
                workspace.export_snapshot(&snapshot_id, &output, force)?;
            println!("exported snapshot to {}", snapshot_path.display());
            println!("exported graph to {}", graph_path.display());
            Ok(EXIT_OK)
        }
    }
}

fn run_doctor(args: DoctorArgs) -> Result<i32, CliError> {
    let report = pcara_core::doctor();
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": report.ok(),
                "checks": report.checks.iter().map(|check| serde_json::json!({
                    "name": check.name,
                    "ok": check.ok,
                    "detail": check.detail,
                })).collect::<Vec<_>>(),
            }))
            .expect("doctor report is serializable")
        );
    } else {
        for check in &report.checks {
            println!(
                "{} {:<10} {}",
                if check.ok { "ok  " } else { "FAIL" },
                check.name,
                check.detail
            );
        }
        println!();
        println!(
            "{}",
            if report.ok() {
                "pcara is ready for local scans."
            } else {
                "one or more checks failed."
            }
        );
    }
    Ok(if report.ok() { EXIT_OK } else { EXIT_ERROR })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn every_tool(name: &str) -> Option<PathBuf> {
        Some(PathBuf::from("/usr/bin").join(name))
    }

    fn no_uidmap(name: &str) -> Option<PathBuf> {
        if name.starts_with("new") {
            None
        } else {
            every_tool(name)
        }
    }

    fn no_tools(_: &str) -> Option<PathBuf> {
        None
    }

    #[test]
    fn worker_reruns_in_a_user_namespace_only_without_root() {
        let user = "Name:\tpcara\nUid:\t1000\t1000\t1000\t1000\n";
        let root = "Uid:\t1000\t0\t0\t0\n";
        assert!(user_namespace_tools(root, false, every_tool)
            .expect("root")
            .is_none());
        assert!(user_namespace_tools(user, true, every_tool)
            .expect("rerun")
            .is_none());
        let (setpriv, unshare) = user_namespace_tools(user, false, every_tool)
            .expect("tools")
            .expect("rerun needed");
        assert!(setpriv.ends_with("setpriv") && unshare.ends_with("unshare"));
        let error = user_namespace_tools(user, false, no_tools).expect_err("no tools");
        assert!(error.to_string().contains("setpriv and unshare"), "{error}");
        let error = user_namespace_tools(user, false, no_uidmap).expect_err("no uidmap");
        assert!(error.to_string().contains("newuidmap"), "{error}");
        assert!(system_tool("definitely-not-a-pcara-tool").is_none());
    }
}
