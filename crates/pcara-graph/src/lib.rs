//! Deterministic in-memory graph derived from a snapshot.
//!
//! The graph is a projection, not a second source of truth. Every node and
//! edge is derived from snapshot facts and carries the evidence of those facts.

use std::collections::{BTreeMap, BTreeSet};

use pcara_semantic::{
    stable_id, Confidence, EdgeKind, Evidence, Graph, GraphEdge, GraphNode, NodeKind, Resolution,
    Snapshot, Symbol, SCHEMA_VERSION,
};

/// Build the graph: files, symbols, packages, external modules and
/// packages, `contains`, `imports`, `references` and `depends_on` edges.
pub fn build(snapshot: &Snapshot) -> Graph {
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut file_paths: BTreeMap<&str, &str> = BTreeMap::new();

    for file in &snapshot.files {
        file_paths.insert(file.file_id.as_str(), file.path.as_str());
        nodes.insert(
            file.file_id.clone(),
            GraphNode {
                node_id: file.file_id.clone(),
                kind: NodeKind::File,
                label: file.path.clone(),
                path: Some(file.path.clone()),
                language: file.language.clone(),
                symbol_kind: None,
                external: false,
            },
        );
    }

    for package in &snapshot.packages {
        nodes.insert(
            package.package_id.clone(),
            GraphNode {
                node_id: package.package_id.clone(),
                kind: NodeKind::Package,
                label: package.name.clone(),
                path: Some(package.manifest_path.clone()),
                language: Some("rust".to_string()),
                symbol_kind: None,
                external: false,
            },
        );
    }

    let mut symbol_by_id: BTreeMap<&str, &Symbol> = BTreeMap::new();
    for symbol in &snapshot.symbols {
        symbol_by_id.insert(symbol.symbol_id.as_str(), symbol);
        nodes.insert(
            symbol.symbol_id.clone(),
            GraphNode {
                node_id: symbol.symbol_id.clone(),
                kind: NodeKind::Symbol,
                label: symbol.qualified_name.clone(),
                path: file_paths
                    .get(symbol.file_id.as_str())
                    .map(|path| (*path).to_string()),
                language: Some(symbol.language.clone()),
                symbol_kind: Some(symbol.kind.as_str().to_string()),
                external: false,
            },
        );
    }

    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut edge_ids: BTreeSet<String> = BTreeSet::new();

    for symbol in &snapshot.symbols {
        let (source, discriminator) = match &symbol.parent_symbol_id {
            Some(parent) => (parent.clone(), symbol.symbol_id.clone()),
            None => (symbol.file_id.clone(), symbol.symbol_id.clone()),
        };
        push_edge(
            &mut edges,
            &mut edge_ids,
            source,
            symbol.symbol_id.clone(),
            EdgeKind::Contains,
            Confidence::High,
            Resolution::Resolved,
            vec![Evidence::derived()],
            &discriminator,
        );
    }

    // A file belongs to the package whose root is its deepest ancestor.
    let package_roots: BTreeMap<&str, &str> = snapshot
        .packages
        .iter()
        .map(|package| (package.root.as_str(), package.package_id.as_str()))
        .collect();
    for file in &snapshot.files {
        let Some(package_id) = owning_package(&file.path, &package_roots) else {
            continue;
        };
        push_edge(
            &mut edges,
            &mut edge_ids,
            package_id.to_string(),
            file.file_id.clone(),
            EdgeKind::Contains,
            Confidence::High,
            Resolution::Resolved,
            vec![Evidence::derived()],
            &file.file_id,
        );
    }

    for package in &snapshot.packages {
        for dependency in &package.dependencies {
            let (target, resolution, confidence) = match &dependency.target_package_id {
                Some(target) if nodes.contains_key(target) => {
                    (target.clone(), Resolution::Resolved, Confidence::High)
                }
                _ => {
                    let external_id =
                        stable_id("package", &["cargo", "external", &dependency.package]);
                    nodes
                        .entry(external_id.clone())
                        .or_insert_with(|| GraphNode {
                            node_id: external_id.clone(),
                            kind: NodeKind::Package,
                            label: dependency.package.clone(),
                            path: None,
                            language: Some("rust".to_string()),
                            symbol_kind: None,
                            external: true,
                        });
                    (external_id, Resolution::Unresolved, Confidence::Low)
                }
            };
            push_edge(
                &mut edges,
                &mut edge_ids,
                package.package_id.clone(),
                target,
                EdgeKind::DependsOn,
                confidence,
                resolution,
                vec![package.evidence.clone()],
                &format!("{}:{}", dependency.scope.as_str(), dependency.name),
            );
        }
    }

    for dependency in &snapshot.imports {
        let (target, resolution, confidence) = match &dependency.target_file_id {
            Some(file_id) if nodes.contains_key(file_id) => {
                (file_id.clone(), dependency.resolution, Confidence::High)
            }
            _ => {
                let language = snapshot
                    .files
                    .iter()
                    .find(|file| file.file_id == dependency.source_file_id)
                    .and_then(|file| file.language.as_deref())
                    .unwrap_or("unknown");
                let module_id = stable_id("module", &[language, &dependency.target]);
                nodes.entry(module_id.clone()).or_insert_with(|| GraphNode {
                    node_id: module_id.clone(),
                    kind: NodeKind::Module,
                    label: dependency.target.clone(),
                    path: None,
                    language: Some(language.to_string()),
                    symbol_kind: None,
                    external: true,
                });
                (module_id, Resolution::Unresolved, Confidence::Low)
            }
        };
        push_edge(
            &mut edges,
            &mut edge_ids,
            dependency.source_file_id.clone(),
            target,
            EdgeKind::Imports,
            confidence,
            resolution,
            vec![dependency.evidence.clone()],
            &dependency.dependency_id,
        );
    }

    for reference in &snapshot.references {
        let Some(target) = &reference.target_symbol_id else {
            continue;
        };
        if !nodes.contains_key(target) {
            continue;
        }
        let source = reference
            .from_symbol_id
            .clone()
            .unwrap_or_else(|| reference.file_id.clone());
        if !nodes.contains_key(&source) {
            continue;
        }
        push_edge(
            &mut edges,
            &mut edge_ids,
            source,
            target.clone(),
            EdgeKind::References,
            Confidence::Low,
            reference.resolution,
            vec![reference.evidence.clone()],
            &reference.reference_id,
        );
    }

    let mut nodes: Vec<GraphNode> = nodes.into_values().collect();
    for node in &nodes {
        if node.kind == NodeKind::Symbol {
            debug_assert!(symbol_by_id.contains_key(node.node_id.as_str()));
        }
    }
    nodes.sort_by(|a, b| {
        (a.kind.as_str(), a.label.as_str(), a.node_id.as_str()).cmp(&(
            b.kind.as_str(),
            b.label.as_str(),
            b.node_id.as_str(),
        ))
    });
    edges.sort_by(|a, b| {
        (
            a.source.as_str(),
            a.target.as_str(),
            a.kind.as_str(),
            a.edge_id.as_str(),
        )
            .cmp(&(
                b.source.as_str(),
                b.target.as_str(),
                b.kind.as_str(),
                b.edge_id.as_str(),
            ))
    });

    Graph {
        schema_version: SCHEMA_VERSION.to_string(),
        snapshot_id: snapshot.snapshot_id.clone(),
        producer: snapshot.producer.clone(),
        nodes,
        edges,
    }
}

fn owning_package<'a>(path: &str, roots: &BTreeMap<&str, &'a str>) -> Option<&'a str> {
    let mut dir = path;
    while let Some((parent, _)) = dir.rsplit_once('/') {
        if let Some(package) = roots.get(parent) {
            return Some(package);
        }
        dir = parent;
    }
    roots.get(".").copied()
}

#[allow(clippy::too_many_arguments)]
fn push_edge(
    edges: &mut Vec<GraphEdge>,
    edge_ids: &mut BTreeSet<String>,
    source: String,
    target: String,
    kind: EdgeKind,
    confidence: Confidence,
    resolution: Resolution,
    evidence: Vec<Evidence>,
    discriminator: &str,
) {
    let edge_id = stable_id("edge", &[&source, &target, kind.as_str(), discriminator]);
    if !edge_ids.insert(edge_id.clone()) {
        return;
    }
    edges.push(GraphEdge {
        edge_id,
        source,
        target,
        kind,
        confidence,
        resolution,
        evidence,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcara_semantic::{
        compute_snapshot_id, Dependency, DependencyKind, FileRecord, ParseStatus, Producer,
        RepositoryIdentity, ScanPolicy,
    };

    fn snapshot() -> Snapshot {
        let file = FileRecord {
            file_id: stable_id("file", &["app.py"]),
            path: "app.py".to_string(),
            content_sha256: pcara_semantic::sha256_hex(b"x = 1\n"),
            size_bytes: 6,
            language: Some("python".to_string()),
            generated: Some(false),
            vendored: false,
            parse_status: ParseStatus::Parsed,
            parse_errors: Vec::new(),
        };
        let module = Symbol {
            symbol_id: stable_id("symbol", &["app.py", "module", "app", "0"]),
            file_id: file.file_id.clone(),
            language: "python".to_string(),
            kind: pcara_semantic::SymbolKind::Module,
            name: "app".to_string(),
            qualified_name: "app".to_string(),
            parent_symbol_id: None,
            range: pcara_semantic::SourceRange::new(1, 1, 2, 1, 0, 6),
            signature: None,
            exported: None,
            evidence: Evidence::tree_sitter("tree-sitter-python", "0.25.0"),
        };
        let dependency = Dependency {
            dependency_id: stable_id("dep", &["app.py", "import", "os", "0"]),
            source_file_id: file.file_id.clone(),
            target: "os".to_string(),
            target_file_id: None,
            kind: DependencyKind::Import,
            range: pcara_semantic::SourceRange::new(1, 1, 1, 10, 0, 9),
            resolution: Resolution::Unresolved,
            evidence: Evidence::tree_sitter("tree-sitter-python", "0.25.0"),
        };
        let files = vec![file];
        let snapshot_id = compute_snapshot_id(&files, "default");
        Snapshot {
            schema_version: SCHEMA_VERSION.to_string(),
            snapshot_id,
            producer: Producer::default(),
            repository: RepositoryIdentity {
                root_name: "fixture".to_string(),
                vcs: "none".to_string(),
                revision: None,
                dirty: None,
            },
            profile: "default".to_string(),
            policy: ScanPolicy {
                profile_id: "default".to_string(),
                exclusions_sha256: pcara_semantic::sha256_hex(b""),
                max_file_size_bytes: 1024,
                follow_symlinks: false,
                include_hidden: false,
                excluded_directory_names: vec![],
            },
            created_at: "2026-12-03T00:00:00Z".to_string(),
            inventory: pcara_semantic::Inventory::compute(
                &files,
                std::slice::from_ref(&module),
                std::slice::from_ref(&dependency),
                &[],
                &[],
            ),
            files,
            symbols: vec![module],
            imports: vec![dependency],
            references: vec![],
            packages: vec![],
            languages: vec![],
            diagnostics: vec![],
            exclusions: vec![],
            limitations: vec![],
        }
    }

    #[test]
    fn builds_external_module_node_for_unresolved_import() {
        let graph = build(&snapshot());
        assert!(graph.nodes.iter().any(|node| node.kind == NodeKind::Module));
        assert!(graph
            .edges
            .iter()
            .any(|edge| edge.kind == EdgeKind::Imports));
    }

    #[test]
    fn output_is_sorted_and_stable() {
        let first = build(&snapshot());
        let second = build(&snapshot());
        assert_eq!(first, second);
        let mut sorted_nodes = first.nodes.clone();
        sorted_nodes.sort_by(|a, b| {
            (a.kind.as_str(), a.label.as_str(), a.node_id.as_str()).cmp(&(
                b.kind.as_str(),
                b.label.as_str(),
                b.node_id.as_str(),
            ))
        });
        assert_eq!(first.nodes, sorted_nodes);
    }
}
