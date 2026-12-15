//! Lightweight Python router composition for HTTP route extraction.
//!
//! FastAPI applications commonly define routes on `APIRouter(prefix=...)`
//! objects and compose them with `include_router(..., prefix=...)`. Reading
//! those declarations lets the HTTP extractor recover the repository-visible
//! route template instead of only the decorator-local path. This is a passive
//! source scan, not a Python interpreter: unknown expressions simply resolve
//! to an empty prefix.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::{parse_first_string, SourceFile};

#[derive(Clone, Debug, Default)]
pub(crate) struct PythonRouteIndex {
    route_prefixes: BTreeMap<(String, String), Vec<String>>,
}

impl PythonRouteIndex {
    pub(crate) fn prefixes_for(&self, file_path: &str, object: &str) -> Option<&[String]> {
        self.route_prefixes
            .get(&(file_path.to_string(), object.to_string()))
            .map(Vec::as_slice)
    }

    pub(crate) fn build(sources: &[SourceFile<'_>]) -> Self {
        let python_sources: Vec<&SourceFile<'_>> = sources
            .iter()
            .filter(|source| source.path.to_ascii_lowercase().ends_with(".py"))
            .collect();
        if python_sources.is_empty() {
            return Self::default();
        }

        let mut module_to_file: BTreeMap<String, String> = BTreeMap::new();
        let mut raw_files: BTreeMap<String, RawFile> = BTreeMap::new();
        for source in &python_sources {
            if let Ok(text) = std::str::from_utf8(source.content) {
                module_to_file.insert(module_path(source.path), source.path.to_string());
                raw_files.insert(source.path.to_string(), parse_raw_file(text));
            }
        }

        // First construct per-file import/constant tables so prefix expressions
        // such as `settings.API_V1_STR` can be resolved across files.
        let mut infos: BTreeMap<String, FileInfo> = BTreeMap::new();
        for (path, raw) in &raw_files {
            let mut imports = BTreeMap::new();
            for (local, module, name) in &raw.imports_spec {
                match name {
                    Some(name) => {
                        let nested = format!("{module}.{name}");
                        if let Some(file) = resolve_module(&module_to_file, &nested) {
                            imports.insert(local.clone(), ImportTarget::Module(file));
                        } else if let Some(file) = resolve_module(&module_to_file, module) {
                            imports.insert(
                                local.clone(),
                                ImportTarget::Symbol {
                                    file,
                                    name: name.clone(),
                                },
                            );
                        }
                    }
                    None => {
                        if let Some(file) = resolve_module(&module_to_file, module) {
                            imports.insert(local.clone(), ImportTarget::Module(file));
                        }
                    }
                }
            }
            infos.insert(
                path.clone(),
                FileInfo {
                    imports,
                    constants: raw.constants.clone(),
                    objects: BTreeMap::new(),
                    includes: Vec::new(),
                },
            );
        }

        for (path, raw) in &raw_files {
            let mut objects = BTreeMap::new();
            for (name, object) in &raw.objects {
                let prefix = eval_prefix(object.prefix_expr.as_deref(), path, &infos);
                objects.insert(name.clone(), (object.kind.clone(), prefix));
            }
            let mut includes = Vec::new();
            for (parent, child_expr, prefix_expr) in &raw.includes {
                let prefix = eval_prefix(prefix_expr.as_deref(), path, &infos);
                includes.push((parent.clone(), child_expr.clone(), prefix));
            }
            if let Some(info) = infos.get_mut(path) {
                info.objects = objects;
                info.includes = includes;
            }
        }

        let mut route_prefixes: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
        let mut collected: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();

        let mut queue: VecDeque<(String, String, String)> = VecDeque::new();
        let mut activated: BTreeSet<(String, String)> = BTreeSet::new();
        for (file, info) in &infos {
            for (name, (kind, own_prefix)) in &info.objects {
                if *kind == ObjectKind::FastApi && activated.insert((file.clone(), name.clone())) {
                    collected
                        .entry((file.clone(), name.clone()))
                        .or_default()
                        .insert(own_prefix.clone());
                    queue.push_back((file.clone(), name.clone(), own_prefix.clone()));
                }
            }
        }
        process_queue(&mut queue, &mut activated, &mut collected, &infos);

        // Include routers that were never attached to a FastAPI app using their
        // own declared prefix, and follow any composition rooted at them.
        for (file, info) in &infos {
            for (name, (_, own_prefix)) in &info.objects {
                if activated.insert((file.clone(), name.clone())) {
                    collected
                        .entry((file.clone(), name.clone()))
                        .or_default()
                        .insert(own_prefix.clone());
                    queue.push_back((file.clone(), name.clone(), own_prefix.clone()));
                }
            }
        }
        process_queue(&mut queue, &mut activated, &mut collected, &infos);

        for (key, values) in collected {
            route_prefixes.insert(key, values.into_iter().collect());
        }
        Self { route_prefixes }
    }
}

fn process_queue(
    queue: &mut VecDeque<(String, String, String)>,
    activated: &mut BTreeSet<(String, String)>,
    collected: &mut BTreeMap<(String, String), BTreeSet<String>>,
    infos: &BTreeMap<String, FileInfo>,
) {
    while let Some((file, parent, base_prefix)) = queue.pop_front() {
        let Some(info) = infos.get(&file) else {
            continue;
        };
        for (include_parent, child_expr, include_prefix) in &info.includes {
            if include_parent != &parent {
                continue;
            }
            let Some((child_file, child_name)) = resolve_object_ref(&file, child_expr, infos)
            else {
                continue;
            };
            let Some(child_info) = infos.get(&child_file) else {
                continue;
            };
            let Some((_, own_prefix)) = child_info.objects.get(&child_name) else {
                continue;
            };
            let full = join_paths(&[&base_prefix, include_prefix, own_prefix]);
            let key = (child_file.clone(), child_name.clone());
            if collected
                .entry(key.clone())
                .or_default()
                .insert(full.clone())
            {
                activated.insert(key);
                queue.push_back((child_file, child_name, full));
            }
        }
    }
}

#[derive(Clone, Debug)]
struct RawFile {
    imports_spec: Vec<(String, String, Option<String>)>,
    objects: BTreeMap<String, RawObject>,
    constants: BTreeMap<String, String>,
    includes: Vec<(String, String, Option<String>)>,
}

#[derive(Clone, Debug)]
struct RawObject {
    kind: ObjectKind,
    prefix_expr: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ObjectKind {
    FastApi,
    ApiRouter,
}

#[derive(Clone, Debug)]
enum ImportTarget {
    Module(String),
    Symbol { file: String, name: String },
}

#[derive(Clone, Debug, Default)]
struct FileInfo {
    imports: BTreeMap<String, ImportTarget>,
    objects: BTreeMap<String, (ObjectKind, String)>,
    constants: BTreeMap<String, String>,
    includes: Vec<(String, String, String)>,
}

fn module_path(path: &str) -> String {
    let without_ext = path.strip_suffix(".py").unwrap_or(path);
    let trimmed = without_ext.strip_suffix("/__init__").unwrap_or(without_ext);
    trimmed.trim_matches('/').replace('/', ".")
}

fn resolve_module(module_to_file: &BTreeMap<String, String>, module: &str) -> Option<String> {
    if let Some(path) = module_to_file.get(module) {
        return Some(path.clone());
    }
    let suffix = format!(".{module}");
    module_to_file
        .iter()
        .filter(|(file_module, _)| file_module.ends_with(&suffix))
        .map(|(_, path)| path)
        .min_by_key(|path| (path.len(), path.as_str()))
        .cloned()
}

fn parse_raw_file(text: &str) -> RawFile {
    let mut raw = RawFile {
        imports_spec: Vec::new(),
        objects: BTreeMap::new(),
        constants: BTreeMap::new(),
        includes: Vec::new(),
    };
    let mut line_offset = 0usize;
    for line in text.split_inclusive('\n') {
        let line_start = line_offset;
        line_offset += line.len();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("from ") {
            if let Some((module, names)) = trimmed
                .strip_prefix("from ")
                .and_then(|rest| rest.split_once(" import "))
            {
                let module = module.trim();
                let names = names.trim().trim_matches(|c| c == '(' || c == ')');
                for item in names.split(',') {
                    let item = item.trim();
                    if item.is_empty() || item == "*" {
                        continue;
                    }
                    let (name, alias) = if let Some((name, alias)) = item.split_once(" as ") {
                        (name.trim(), Some(alias.trim()))
                    } else {
                        (item, None)
                    };
                    if !is_identifier(name) {
                        continue;
                    }
                    let local = alias.unwrap_or(name);
                    if is_identifier(local) {
                        raw.imports_spec.push((
                            local.to_string(),
                            module.to_string(),
                            Some(name.to_string()),
                        ));
                    }
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("import ") {
            for item in rest.split(',') {
                let item = item.trim();
                let (module, alias) = if let Some((module, alias)) = item.split_once(" as ") {
                    (module.trim(), Some(alias.trim()))
                } else {
                    (item, None)
                };
                let local = alias.or_else(|| module.split('.').next()).unwrap_or(module);
                if !module.is_empty() && is_identifier(local) {
                    raw.imports_spec
                        .push((local.to_string(), module.to_string(), None));
                }
            }
            continue;
        }

        // Simple string constants, including annotated class attributes:
        // `API_V1_STR: str = "/api/v1"`.
        if let Some((left, right)) = split_assignment(trimmed) {
            if let Some(name) = left
                .split(':')
                .next()
                .map(str::trim)
                .filter(|name| is_identifier(name))
            {
                if let Some(value) = strict_string_literal(right.trim()) {
                    raw.constants.insert(name.to_string(), value);
                }
            }
            if left.contains('(') || left.contains('[') {
                // Not a simple object assignment; include_router calls are
                // handled by the dedicated full-text scan below.
            } else {
                let name = left.split(':').next().unwrap_or(left).trim();
                if is_identifier(name) {
                    let right = right.trim_start();
                    let call_name = right
                        .split_once('(')
                        .map(|(prefix, _)| prefix.trim())
                        .filter(|prefix| {
                            !prefix.is_empty()
                                && prefix
                                    .chars()
                                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
                        });
                    if let Some(call_name) = call_name {
                        let kind = if call_name == "FastAPI" || call_name.ends_with(".FastAPI") {
                            Some(ObjectKind::FastApi)
                        } else if call_name == "APIRouter" || call_name.ends_with(".APIRouter") {
                            Some(ObjectKind::ApiRouter)
                        } else {
                            None
                        };
                        if let Some(kind) = kind {
                            let call_start = text[line_start..]
                                .find(right)
                                .map(|offset| line_start + offset)
                                .unwrap_or(line_start);
                            let open = call_start + right.find('(').unwrap_or(0);
                            let close = find_matching(text, open, b'(', b')').unwrap_or(open);
                            let inside = text.get(open + 1..close).unwrap_or("");
                            let prefix_expr = find_keyword_argument(inside, "prefix")
                                .filter(|expr| !expr.is_empty());
                            raw.objects
                                .insert(name.to_string(), RawObject { kind, prefix_expr });
                        }
                    }
                }
            }
        }

        // `router = APIRouter(` may span multiple lines, so inspect the full
        // text for include_router calls below rather than only this line.
    }

    let mut search = 0usize;
    while let Some(relative) = text[search..].find(".include_router(") {
        let dot = search + relative;
        let open = dot + ".include_router".len();
        let close = find_matching(text, open, b'(', b')').unwrap_or(open);
        let inside = text.get(open + 1..close).unwrap_or("");
        let args = split_top_level(inside, ',');
        let child_expr = args
            .first()
            .map(|arg| arg.trim().to_string())
            .unwrap_or_default();
        let prefix_expr = find_keyword_argument(inside, "prefix");
        let parent = identifier_before(text, dot);
        if !parent.is_empty() && !child_expr.is_empty() {
            raw.includes.push((parent, child_expr, prefix_expr));
        }
        search = close.saturating_add(1);
        if search >= text.len() {
            break;
        }
    }

    raw
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'=' {
            let previous = index.checked_sub(1).and_then(|i| bytes.get(i)).copied();
            let next = bytes.get(index + 1).copied();
            if previous != Some(b'=')
                && previous != Some(b'!')
                && previous != Some(b'<')
                && previous != Some(b'>')
                && next != Some(b'=')
                && next != Some(b'>')
            {
                return Some((&line[..index], &line[index + 1..]));
            }
        }
        index += 1;
    }
    None
}

fn strict_string_literal(expr: &str) -> Option<String> {
    let trimmed = expr.trim_start();
    let first = trimmed.chars().next()?;
    if !matches!(first, '\'' | '"') {
        return None;
    }
    let (value, consumed) = parse_first_string(trimmed)?;
    if trimmed[consumed..].trim().is_empty() {
        Some(value)
    } else {
        None
    }
}

fn is_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn find_matching(text: &str, open_index: usize, open: u8, close: u8) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(open_index).copied() != Some(open) {
        return None;
    }
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut index = open_index;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active_quote {
                quote = None;
            }
        } else if byte == b'\'' || byte == b'"' || byte == b'`' {
            quote = Some(byte);
        } else if byte == open {
            depth += 1;
        } else if byte == close {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
        index += 1;
    }
    None
}

fn split_top_level(text: &str, separator: char) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active_quote {
                quote = None;
            }
        } else {
            match byte {
                b'\'' | b'"' | b'`' => quote = Some(byte),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                _ if byte == separator as u8 && depth == 0 => {
                    parts.push(&text[start..index]);
                    start = index + 1;
                }
                _ => {}
            }
        }
        index += 1;
    }
    parts.push(&text[start..]);
    parts
}

fn find_keyword_argument(arguments: &str, keyword: &str) -> Option<String> {
    for argument in split_top_level(arguments, ',') {
        if let Some((name, value)) = argument.split_once('=') {
            if name.trim() == keyword {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

fn identifier_before(text: &str, dot_index: usize) -> String {
    let bytes = text.as_bytes();
    let mut end = dot_index;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    text.get(start..end).unwrap_or("").to_string()
}

fn eval_prefix(
    expr: Option<&str>,
    current_file: &str,
    infos: &BTreeMap<String, FileInfo>,
) -> String {
    let Some(expr) = expr else {
        return String::new();
    };
    let expr = expr.trim();
    if expr.is_empty() {
        return String::new();
    }
    if let Some(value) = strict_string_literal(expr) {
        return value;
    }
    if let Some((base, attribute)) = expr.split_once('.') {
        if let Some(info) = infos.get(current_file) {
            if let Some(target_file) = import_target_file(info, base.trim()) {
                if let Some(value) = infos
                    .get(&target_file)
                    .and_then(|target| target.constants.get(attribute.trim()))
                {
                    return value.clone();
                }
            }
        }
    }
    infos
        .get(current_file)
        .and_then(|info| info.constants.get(expr))
        .cloned()
        .unwrap_or_default()
}

fn import_target_file(info: &FileInfo, local: &str) -> Option<String> {
    match info.imports.get(local)? {
        ImportTarget::Module(file) | ImportTarget::Symbol { file, .. } => Some(file.clone()),
    }
}

fn resolve_object_ref(
    current_file: &str,
    expression: &str,
    infos: &BTreeMap<String, FileInfo>,
) -> Option<(String, String)> {
    let expression = expression.trim();
    let info = infos.get(current_file)?;
    if let Some((base, attribute)) = expression.split_once('.') {
        let base = base.trim();
        let attribute = attribute.trim();
        if let Some(ImportTarget::Module(file)) = info.imports.get(base) {
            if infos
                .get(file)
                .is_some_and(|target| target.objects.contains_key(attribute))
            {
                return Some((file.clone(), attribute.to_string()));
            }
        }
        if let Some(ImportTarget::Symbol { file, name }) = info.imports.get(base) {
            if name == attribute
                && infos
                    .get(file)
                    .is_some_and(|target| target.objects.contains_key(attribute))
            {
                return Some((file.clone(), attribute.to_string()));
            }
        }
        return None;
    }
    if info.objects.contains_key(expression) {
        return Some((current_file.to_string(), expression.to_string()));
    }
    if let Some(ImportTarget::Symbol { file, name }) = info.imports.get(expression) {
        if infos
            .get(file)
            .is_some_and(|target| target.objects.contains_key(name))
        {
            return Some((file.clone(), name.clone()));
        }
    }
    None
}

pub(crate) fn join_paths(parts: &[&str]) -> String {
    let mut out = String::new();
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if out.is_empty() {
            out.push_str(part);
            continue;
        }
        let left_slash = out.ends_with('/');
        let right_slash = part.starts_with('/');
        if left_slash && right_slash {
            out.pop();
        } else if !left_slash && !right_slash {
            out.push('/');
        }
        out.push_str(part);
    }
    if out.is_empty() {
        String::new()
    } else if out.starts_with('/') {
        out
    } else {
        format!("/{out}")
    }
}
