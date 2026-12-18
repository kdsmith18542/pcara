//! Rust `use` paths to the files and symbols they name. Everything here is
//! name-based over facts the parsers already extracted (module declarations,
//! inline modules, declared items and Cargo packages); nothing is
//! type-checked, macro-expanded or run.
//!
//! The generic binding pass in `lib.rs` resolves Python, TypeScript and
//! Solidity bindings. Rust needs its own pass because a path such as
//! `crate::ledger::Account` is relative to the module tree, not to one file.

use std::collections::BTreeMap;

use pcara_semantic::{
    BindingKind, Dependency, DependencyKind, FileRecord, ImportBinding, Package, Resolution,
    Symbol, SymbolKind,
};

/// A scope that can hold items: a file's top level, or an inline module
/// (`mod x { ... }`) inside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Scope<'a> {
    file_id: &'a str,
    module: Option<&'a str>,
}

/// Where a binding points: the file, and the symbol when one is named.
type Target<'a> = (&'a str, Option<&'a str>);

struct Index<'a> {
    paths: BTreeMap<&'a str, &'a str>,
    file_ids: BTreeMap<&'a str, &'a str>,
    symbols: BTreeMap<&'a str, &'a Symbol>,
    /// Symbol standing for each file as a whole.
    file_module: BTreeMap<&'a str, &'a Symbol>,
    /// Items declared directly in a scope, by name.
    items: BTreeMap<Scope<'a>, BTreeMap<&'a str, Vec<&'a Symbol>>>,
    /// `mod name;` declarations: (declaring file, inline path) to file.
    rust_mods: BTreeMap<(&'a str, &'a str), &'a str>,
    /// File to the file and inline path that declares it.
    rust_parent: BTreeMap<&'a str, (&'a str, &'a str)>,
    /// Names a file imports and so makes available to importers of it.
    reexports: BTreeMap<&'a str, BTreeMap<&'a str, Vec<&'a str>>>,
    packages: &'a [Package],
}

/// Resolve the bindings of every Rust `use` and `extern crate`.
///
/// Re-exports (`pub use`) can only be followed once the re-exporting file's
/// own bindings are resolved, so the pass repeats until nothing changes.
/// Chains longer than the repeat limit stay unresolved.
pub(crate) fn resolve(
    files: &[FileRecord],
    languages: &BTreeMap<&str, &str>,
    symbols: &[Symbol],
    imports: &mut [Dependency],
    packages: &[Package],
) {
    let rust_files: Vec<&str> = files
        .iter()
        .filter(|file| languages.get(file.path.as_str()) == Some(&"rust"))
        .map(|file| file.file_id.as_str())
        .collect();
    if rust_files.is_empty() {
        return;
    }
    for _ in 0..4 {
        let resolved: Vec<Option<(Vec<ImportBinding>, Option<String>)>> = {
            let index = Index::new(files, symbols, imports, packages);
            imports
                .iter()
                .map(|dependency| {
                    rust_files
                        .contains(&dependency.source_file_id.as_str())
                        .then(|| index.resolve_dependency(dependency))
                })
                .collect()
        };
        let mut changed = false;
        for (dependency, resolved) in imports.iter_mut().zip(resolved) {
            let Some((bindings, target_file_id)) = resolved else {
                continue;
            };
            if dependency.bindings != bindings {
                dependency.bindings = bindings;
                changed = true;
            }
            if dependency.target_file_id.is_none() {
                if let Some(file_id) = target_file_id {
                    dependency.target_file_id = Some(file_id);
                    dependency.resolution = Resolution::Resolved;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

impl<'a> Index<'a> {
    fn new(
        files: &'a [FileRecord],
        symbols: &'a [Symbol],
        imports: &'a [Dependency],
        packages: &'a [Package],
    ) -> Self {
        let mut index = Index {
            paths: BTreeMap::new(),
            file_ids: BTreeMap::new(),
            symbols: BTreeMap::new(),
            file_module: BTreeMap::new(),
            items: BTreeMap::new(),
            rust_mods: BTreeMap::new(),
            rust_parent: BTreeMap::new(),
            reexports: BTreeMap::new(),
            packages,
        };
        for file in files {
            index.paths.insert(&file.file_id, &file.path);
            index.file_ids.insert(&file.path, &file.file_id);
        }
        for symbol in symbols {
            index.symbols.insert(&symbol.symbol_id, symbol);
            // A file can hold several top-level modules (inline `mod x { }`),
            // so the one spanning the most bytes stands for the file.
            if symbol.kind == SymbolKind::Module && symbol.parent_symbol_id.is_none() {
                let span = symbol.range.end_byte - symbol.range.start_byte;
                let replace =
                    index
                        .file_module
                        .get(symbol.file_id.as_str())
                        .is_none_or(|current| {
                            let current_span = current.range.end_byte - current.range.start_byte;
                            (span, std::cmp::Reverse(symbol.range.start_byte))
                                > (current_span, std::cmp::Reverse(current.range.start_byte))
                        });
                if replace {
                    index.file_module.insert(&symbol.file_id, symbol);
                }
            }
        }
        for symbol in symbols {
            if index
                .file_module
                .get(symbol.file_id.as_str())
                .is_some_and(|module| module.symbol_id == symbol.symbol_id)
            {
                continue;
            }
            let scope = Scope {
                file_id: &symbol.file_id,
                module: symbol.parent_symbol_id.as_deref(),
            };
            index
                .items
                .entry(scope)
                .or_default()
                .entry(&symbol.name)
                .or_default()
                .push(symbol);
        }
        for dependency in imports {
            for binding in &dependency.bindings {
                if binding.kind == BindingKind::Wildcard {
                    continue;
                }
                if let Some(target) = binding.target_symbol_id.as_deref() {
                    let targets = index
                        .reexports
                        .entry(&dependency.source_file_id)
                        .or_default()
                        .entry(&binding.local)
                        .or_default();
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
            }
            if dependency.kind != DependencyKind::Module {
                continue;
            }
            let Some(target) = &dependency.target_file_id else {
                continue;
            };
            index
                .rust_mods
                .insert((&dependency.source_file_id, &dependency.target), target);
            let inline = dependency
                .target
                .rsplit_once("::")
                .map(|(inline, _)| inline)
                .unwrap_or("");
            index
                .rust_parent
                .insert(target, (&dependency.source_file_id, inline));
        }
        index
    }

    fn resolve_dependency(&self, dependency: &Dependency) -> (Vec<ImportBinding>, Option<String>) {
        let mut target_file = None;
        let bindings = dependency
            .bindings
            .iter()
            .map(|binding| {
                let mut binding = binding.clone();
                if let Some((file_id, symbol_id)) = self.resolve_rust(dependency, &binding) {
                    binding.target_file_id = Some(file_id.to_string());
                    binding.target_symbol_id = symbol_id.map(str::to_string);
                    if target_file.is_none() {
                        target_file = Some(file_id.to_string());
                    }
                }
                binding
            })
            .collect();
        (bindings, target_file)
    }

    fn unique_item(&self, scope: Scope<'a>, name: &str) -> Option<&'a Symbol> {
        match self.items.get(&scope)?.get(name)?.as_slice() {
            [symbol] => Some(symbol),
            _ => None,
        }
    }

    fn file_module_id(&self, file_id: &str) -> Option<&'a str> {
        self.file_module
            .get(file_id)
            .map(|symbol| symbol.symbol_id.as_str())
    }

    fn resolve_rust(&self, dependency: &Dependency, binding: &ImportBinding) -> Option<Target<'a>> {
        let source = self
            .paths
            .get_key_value(dependency.source_file_id.as_str())
            .map(|(id, _)| *id)?;
        if binding.kind == BindingKind::Module {
            // `extern crate name;`
            let root = self.crate_root_by_name(source, &dependency.target)?;
            return Some((root, self.file_module_id(root)));
        }
        let segments: Vec<&str> = dependency.target.split("::").collect();
        let (last, path) = segments.split_last()?;
        let here = self.enclosing_scope(source, dependency);
        let mut scope = self.rust_start(source, here, path.first().copied().unwrap_or(last))?;
        let skip = usize::from(!path.is_empty() && self.is_path_root(path[0], source));
        for segment in path.iter().skip(skip) {
            scope = self.rust_step(scope, segment)?;
        }
        if binding.kind == BindingKind::Wildcard {
            // A glob is recorded against the module it opens. Names it might
            // bring in are not attributed.
            return Some((scope.file_id, None));
        }
        if path.is_empty() && self.is_path_root(last, source) {
            // `use crate_name;` or a bare `use self;`-style root.
            return Some((scope.file_id, self.file_module_id(scope.file_id)));
        }
        if let Some(symbol) = self.unique_item(scope, last) {
            if symbol.kind != SymbolKind::Module || symbol.file_id == scope.file_id {
                return Some((&symbol.file_id, Some(symbol.symbol_id.as_str())));
            }
        }
        if let Some(module_scope) = self.rust_step(scope, last) {
            let module = module_scope
                .module
                .or_else(|| self.file_module_id(module_scope.file_id));
            return Some((module_scope.file_id, module));
        }
        if scope.module.is_none() {
            return self.reexport(scope.file_id, last);
        }
        None
    }

    /// A name another file imports and so passes on (`pub use`).
    /// Name-based only.
    fn reexport(&self, file_id: &'a str, name: &str) -> Option<Target<'a>> {
        let [target] = self.reexports.get(file_id)?.get(name)?.as_slice() else {
            return None;
        };
        let symbol = self.symbols.get(target)?;
        Some((&symbol.file_id, Some(symbol.symbol_id.as_str())))
    }

    /// Where a path starts: `crate`, `self`, `super`, a crate name, or (Rust
    /// 2018) a name visible in the current module.
    fn rust_start(&self, source: &'a str, here: Scope<'a>, first: &str) -> Option<Scope<'a>> {
        match first {
            "crate" => Some(Scope {
                file_id: self.rust_crate_root(source),
                module: None,
            }),
            "self" => Some(here),
            "super" => self.rust_parent_scope(here),
            name => {
                if let Some(root) = self.crate_root_by_name(source, name) {
                    return Some(Scope {
                        file_id: root,
                        module: None,
                    });
                }
                Some(here)
            }
        }
    }

    fn rust_step(&self, scope: Scope<'a>, segment: &str) -> Option<Scope<'a>> {
        match segment {
            "self" => Some(scope),
            "super" => self.rust_parent_scope(scope),
            "crate" => Some(Scope {
                file_id: self.rust_crate_root(scope.file_id),
                module: None,
            }),
            name => {
                let inline = self
                    .items
                    .get(&scope)
                    .and_then(|items| items.get(name))
                    .and_then(|symbols| {
                        symbols
                            .iter()
                            .find(|symbol| symbol.kind == SymbolKind::Module)
                    });
                if let Some(module) = inline {
                    // An inline `mod x { }` is a scope of its own; a
                    // `mod x;` declaration resolves to its file below.
                    if self.items.contains_key(&Scope {
                        file_id: scope.file_id,
                        module: Some(&module.symbol_id),
                    }) {
                        return Some(Scope {
                            file_id: scope.file_id,
                            module: Some(&module.symbol_id),
                        });
                    }
                }
                let mut key = self.inline_path(scope);
                if !key.is_empty() {
                    key.push_str("::");
                }
                key.push_str(name);
                let file = self
                    .rust_mods
                    .iter()
                    .find(|((file, target), _)| *file == scope.file_id && *target == key)
                    .map(|(_, file)| *file)?;
                Some(Scope {
                    file_id: file,
                    module: None,
                })
            }
        }
    }

    fn rust_parent_scope(&self, scope: Scope<'a>) -> Option<Scope<'a>> {
        if let Some(module) = scope.module.and_then(|id| self.symbols.get(id)) {
            let parent = module
                .parent_symbol_id
                .as_deref()
                .and_then(|id| self.symbols.get(id))
                .filter(|parent| parent.kind == SymbolKind::Module)
                .map(|parent| parent.symbol_id.as_str());
            return Some(Scope {
                file_id: scope.file_id,
                module: parent,
            });
        }
        let (parent_file, inline) = self.rust_parent.get(scope.file_id)?;
        let mut parent = Scope {
            file_id: parent_file,
            module: None,
        };
        for segment in inline.split("::").filter(|segment| !segment.is_empty()) {
            parent = self.rust_step(parent, segment)?;
        }
        Some(parent)
    }

    /// Inline module names from the file's top level down to `scope`.
    fn inline_path(&self, scope: Scope<'a>) -> String {
        let mut names = Vec::new();
        let mut current = scope.module.and_then(|id| self.symbols.get(id));
        while let Some(symbol) = current {
            if symbol.kind != SymbolKind::Module {
                break;
            }
            names.push(symbol.name.as_str());
            current = symbol
                .parent_symbol_id
                .as_deref()
                .and_then(|id| self.symbols.get(id));
        }
        names.reverse();
        names.join("::")
    }

    /// The innermost inline module whose body holds the `use`.
    fn enclosing_scope(&self, file_id: &'a str, dependency: &Dependency) -> Scope<'a> {
        let start = dependency.range.start_byte;
        let module = self
            .symbols
            .values()
            .filter(|symbol| {
                symbol.file_id == file_id
                    && symbol.kind == SymbolKind::Module
                    && Some(symbol.symbol_id.as_str()) != self.file_module_id(file_id)
                    && symbol.range.start_byte < start
                    && start < symbol.range.end_byte
            })
            .min_by_key(|symbol| symbol.range.end_byte - symbol.range.start_byte)
            .map(|symbol| symbol.symbol_id.as_str());
        Scope { file_id, module }
    }

    fn rust_crate_root(&self, file_id: &'a str) -> &'a str {
        let mut current = file_id;
        // Module declarations form a tree; the bound only guards a cycle.
        for _ in 0..256 {
            match self.rust_parent.get(current) {
                Some((parent, _)) => current = parent,
                None => break,
            }
        }
        current
    }

    fn is_path_root(&self, segment: &str, source: &str) -> bool {
        matches!(segment, "crate" | "self" | "super")
            || self.crate_root_by_name(source, segment).is_some()
    }

    /// The library root of a crate the source file's package depends on, or
    /// of the source's own package when it names itself.
    fn crate_root_by_name(&self, source: &str, name: &str) -> Option<&'a str> {
        let path = self.paths.get(source)?;
        let owner = self
            .packages
            .iter()
            .filter(|package| {
                package.root == "."
                    || path
                        .strip_prefix(package.root.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .max_by_key(|package| package.root.len())?;
        let target = if owner.name.replace('-', "_") == name {
            owner
        } else {
            let dependency = owner
                .dependencies
                .iter()
                .find(|dependency| dependency.name.replace('-', "_") == name)?;
            let id = dependency.target_package_id.as_deref()?;
            self.packages
                .iter()
                .find(|package| package.package_id == id)?
        };
        let lib = if target.root == "." {
            "src/lib.rs".to_string()
        } else {
            format!("{}/src/lib.rs", target.root)
        };
        self.file_ids.get(lib.as_str()).copied()
    }
}
