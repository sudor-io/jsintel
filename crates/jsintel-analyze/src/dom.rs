//! DOM XSS hints: attacker-influenced sources reaching dangerous sinks.
//!
//! Intra-file and flow-insensitive on purpose: a variable is "tainted" if any
//! assignment gives it a value containing a source or another tainted variable. The
//! output is a list of places for a human to look at, not confirmed vulnerabilities.
//!
//! Function parameters: when a call passes attacker data to a function of this file
//! (`render(location.hash)`), that function's parameter is tainted too, so a sink
//! inside `render` is reported with the note "via render()". This goes through
//! wrappers of wrappers, one level per round.

use std::collections::HashMap;

use jsintel_core::DomFlow;
use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, BinaryExpression, CallExpression, Class, ClassElement,
    Expression, FormalParameters, Function, IdentifierReference, MethodDefinitionKind,
    NewExpression, ObjectProperty, ObjectPropertyKind, Program, StaticMemberExpression,
    VariableDeclarator,
};
use oxc_syntax::scope::ScopeFlags;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;

use crate::LineIndex;
use crate::bindings::{Bindings, object_prop};
use crate::tpl::{Cx, arg_expr, display, unwrap};

/// Member paths whose value an attacker can influence through the URL or window.
const SOURCES: &[&str] = &[
    "location", "location.hash", "location.search", "location.href", "location.pathname",
    "document.URL", "document.documentURI", "document.baseURI", "document.referrer",
];

/// Calls whose result is safe to put in HTML or code.
const SANITIZERS: &[&str] = &[
    "sanitize", "encodeURIComponent", "encodeURI", "escape", "escapeHtml", "escapeHTML",
    "parseInt", "parseFloat", "Number", "Boolean", "btoa",
];

const HTML_PROPS: &[&str] = &["innerHTML", "outerHTML", "srcdoc"];
const URL_PROPS: &[&str] = &["href", "src", "action", "formAction"];
const LOCATION_TARGETS: &[&str] = &["location", "location.href"];
const JQUERY_HTML_METHODS: &[&str] = &["html", "append", "prepend", "after", "before", "replaceWith", "wrap", "wrapAll"];

/// Normalise `window.location.hash` / `document.location.hash` → `location.hash`.
fn normalise(path: &str) -> String {
    let p = path.strip_prefix("window.").unwrap_or(path);
    let p = p.strip_prefix("self.").unwrap_or(p);
    match p.strip_prefix("document.location") {
        Some(rest) => format!("location{rest}"),
        None => p.to_string(),
    }
}

fn source_name(path: &str) -> Option<String> {
    if path == "window.name" || path == "self.name" {
        return Some("window.name".into());
    }
    let p = normalise(path);
    SOURCES.contains(&p.as_str()).then_some(p)
}

/// Finds the first source in an expression subtree.
struct SourceFinder<'v, 'c> {
    cx: &'v Cx<'c>,
    tainted: &'v HashMap<String, String>,
    found: Option<String>,
}

impl SourceFinder<'_, '_> {
    fn find(cx: &Cx, tainted: &HashMap<String, String>, e: &Expression) -> Option<String> {
        let mut f = SourceFinder { cx, tainted, found: None };
        f.visit_expression(e);
        f.found
    }
}

impl<'a> Visit<'a> for SourceFinder<'_, '_> {
    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        if self.found.is_some() || it.property.name == "length" {
            return;
        }
        if let Some(path) = self.cx.member_path(it) {
            if let Some(s) = source_name(&display(&path)) {
                self.found = Some(s);
                return;
            }
            if let Some(s) = self.tainted.get(&path) {
                self.found = Some(s.clone());
                return;
            }
            // location.hostname / .origin / .protocol aren't attacker strings; don't let
            // the bare `location` inside them count as a source.
            let norm = normalise(&display(&path));
            if norm.starts_with("location.") && norm.matches('.').count() == 1 {
                return;
            }
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        if self.found.is_some() {
            return;
        }
        let key = self.cx.ref_key(it);
        if let Some(src) = self.tainted.get(&key) {
            self.found = Some(src.clone());
        } else if !key.contains('#') {
            // Only the real global: a local `const location = useLocation()` is not it.
            if let Some(s) = source_name(&key) {
                self.found = Some(s);
            }
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let name = self.cx.path_of(unwrap(&it.callee)).map(|p| display(&p)).unwrap_or_default();
        if SANITIZERS.contains(&name.rsplit('.').next().unwrap_or("")) {
            return; // sanitised: don't look inside
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        // Comparisons produce booleans, not attacker strings.
        if it.operator.is_equality() || it.operator.is_compare() {
            return;
        }
        walk::walk_binary_expression(self, it);
    }

    // A function or class *value* is not an attacker string; what it returns when called is
    // handled at the call. Not descending keeps the search proportional to the expression
    // itself instead of re-walking every nested function body (minified bundles assign large
    // functions everywhere).
    fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
    fn visit_arrow_function_expression(&mut self, _it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {}
    fn visit_class(&mut self, _it: &Class<'a>) {}
}

/// What an expression reads, in the order [`SourceFinder`] would look at it: sources and keys
/// that may become tainted. Evaluating this list against a taint map gives exactly what
/// `SourceFinder::find` returns, without walking the expression again.
#[derive(Clone)]
enum Item {
    Source(String),
    Key(String),
}

fn first_taint(items: &[Item], tainted: &HashMap<String, String>) -> Option<String> {
    items.iter().find_map(|i| match i {
        Item::Source(s) => Some(s.clone()),
        Item::Key(k) => tainted.get(k).cloned(),
    })
}

struct RefCollector<'v, 'c> {
    cx: &'v Cx<'c>,
    items: Vec<Item>,
}

impl RefCollector<'_, '_> {
    fn of(cx: &Cx, e: &Expression) -> Vec<Item> {
        let mut r = RefCollector { cx, items: Vec::new() };
        r.visit_expression(e);
        r.items
    }
}

impl<'a> Visit<'a> for RefCollector<'_, '_> {
    fn visit_static_member_expression(&mut self, it: &StaticMemberExpression<'a>) {
        if it.property.name == "length" {
            return;
        }
        if let Some(path) = self.cx.member_path(it) {
            if let Some(s) = source_name(&display(&path)) {
                self.items.push(Item::Source(s));
                return;
            }
            let norm = normalise(&display(&path));
            self.items.push(Item::Key(path));
            if norm.starts_with("location.") && norm.matches('.').count() == 1 {
                return;
            }
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_identifier_reference(&mut self, it: &IdentifierReference<'a>) {
        let key = self.cx.ref_key(it);
        let global = (!key.contains('#')).then(|| source_name(&key)).flatten();
        self.items.push(Item::Key(key));
        if let Some(s) = global {
            self.items.push(Item::Source(s));
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let name = self.cx.path_of(unwrap(&it.callee)).map(|p| display(&p)).unwrap_or_default();
        if SANITIZERS.contains(&name.rsplit('.').next().unwrap_or("")) {
            return;
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        if it.operator.is_equality() || it.operator.is_compare() {
            return;
        }
        walk::walk_binary_expression(self, it);
    }

    fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
    fn visit_arrow_function_expression(&mut self, _it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {}
    fn visit_class(&mut self, _it: &Class<'a>) {}
}

/// Function key (as calls name it) → its parameter keys.
#[derive(Default)]
struct FnIndex {
    params: HashMap<String, Vec<Option<String>>>,
    /// Function key → its source range (for the origin-check note of message handlers).
    spans: HashMap<String, (u32, u32)>,
    /// Function start offset → key, for functions named by what they're assigned to.
    pending: HashMap<u32, String>,
}

impl FnIndex {
    fn param_keys(cx: &Cx, p: &FormalParameters) -> Vec<Option<String>> {
        p.items.iter().map(|i| i.pattern.get_binding_identifier().map(|b| cx.binding_key(b))).collect()
    }

    fn name(&mut self, key: String, value: &Expression, depth: u8) {
        match unwrap(value) {
            f @ (Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)) => {
                self.pending.insert(f.span().start, key);
            }
            Expression::ObjectExpression(obj) if depth < 3 => {
                for p in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = p {
                        if let (false, Some(n)) = (p.computed, p.key.static_name()) {
                            self.name(format!("{key}.{n}"), &p.value, depth + 1);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

struct FnIndexer<'v, 'c> {
    cx: &'v Cx<'c>,
    idx: FnIndex,
}

impl<'a> Visit<'a> for FnIndexer<'_, '_> {
    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        let key = it.id.as_ref().map(|id| self.cx.binding_key(id)).or_else(|| self.idx.pending.remove(&it.span.start));
        if let Some(k) = key {
            self.idx.spans.insert(k.clone(), (it.span.start, it.span.end));
            self.idx.params.insert(k, FnIndex::param_keys(self.cx, &it.params));
        }
        walk::walk_function(self, it, flags);
    }

    fn visit_arrow_function_expression(&mut self, it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {
        if let Some(k) = self.idx.pending.remove(&it.span.start) {
            self.idx.spans.insert(k.clone(), (it.span.start, it.span.end));
            self.idx.params.insert(k, FnIndex::param_keys(self.cx, &it.params));
        }
        walk::walk_arrow_function_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (it.id.get_binding_identifier(), &it.init) {
            self.idx.name(self.cx.binding_key(id), init, 0);
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if let Some(k) = self.cx.member_path(m) {
                self.idx.name(k, &it.right, 0);
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        if let Some(class) = self.cx.modules.classes.get(&it.span.start).cloned() {
            for el in &it.body.body {
                match el {
                    ClassElement::MethodDefinition(m) if !m.computed && m.kind == MethodDefinitionKind::Method => {
                        if let Some(n) = m.key.static_name() {
                            self.idx.pending.insert(m.value.span.start, format!("{class}.{n}"));
                        }
                    }
                    ClassElement::PropertyDefinition(p) if !p.computed => {
                        if let (Some(n), Some(v)) = (p.key.static_name(), &p.value) {
                            self.idx.name(format!("{class}.{n}"), v, 0);
                        }
                    }
                    _ => {}
                }
            }
        }
        walk::walk_class(self, it);
    }
}

/// `"location.hash"` + `"via f()"` → `"location.hash (via f())"`; an existing note is
/// extended: `"postMessage data (no origin check; via f())"`.
fn with_note(source: &str, extra: &str) -> String {
    match source.strip_suffix(')') {
        Some(head) if source.contains(" (") => format!("{head}; {extra})"),
        _ => format!("{source} ({extra})"),
    }
}

/// Pass A: which variables (by key) carry attacker data, and from where.
/// A place where taint can flow into `target`.
struct Site {
    target: String,
    what: SiteKind,
}

enum SiteKind {
    /// `target = <expr>`: tainted by the first taint the expression reads.
    Value(Vec<Item>),
    /// An argument passed to parameter `target` of a function of this file (`via f()`).
    Arg(Vec<Item>, String),
    /// A message handler's data parameter: tainted outright.
    Fixed(String),
}

/// One walk of the program that records every taint site (assignments, declarations, call
/// arguments to functions of this file, message handlers).
struct SiteCollector<'v, 'c> {
    cx: &'v Cx<'c>,
    b: &'v Bindings<'c>,
    fns: &'v FnIndex,
    src: &'v str,
    sites: Vec<Site>,
}

impl SiteCollector<'_, '_> {
    fn target_key(&self, t: &AssignmentTarget) -> Option<String> {
        match t {
            AssignmentTarget::AssignmentTargetIdentifier(id) => Some(self.cx.ref_key(id)),
            AssignmentTarget::StaticMemberExpression(m) => self.cx.member_path(m),
            _ => None,
        }
    }

    /// The first parameter of a message handler carries attacker data.
    fn message_handler(&mut self, handler: &Expression) {
        let (param, (start, end)) = match unwrap(handler) {
            Expression::FunctionExpression(f) => (
                f.params.items.first().and_then(|p| p.pattern.get_binding_identifier()).map(|b| self.cx.binding_key(b)),
                (f.span.start, f.span.end),
            ),
            Expression::ArrowFunctionExpression(f) => (
                f.params.items.first().and_then(|p| p.pattern.get_binding_identifier()).map(|b| self.cx.binding_key(b)),
                (f.span.start, f.span.end),
            ),
            // A named handler: `addEventListener("message", onMessage)`.
            e => {
                let Some(key) = self.cx.path_of(e) else { return };
                let key = if self.fns.params.contains_key(&key) { key } else { self.b.canonical(&key) };
                let Some(span) = self.fns.spans.get(&key) else { return };
                (self.fns.params.get(&key).and_then(|p| p.first().cloned().flatten()), *span)
            }
        };
        let Some(param) = param else { return };
        let body = self.src.get(start as usize..end as usize).unwrap_or("");
        let what = if body.contains(".origin") {
            "postMessage data (origin is checked in handler; verify the check)"
        } else {
            "postMessage data (no origin check in handler)"
        };
        self.sites.push(Site { target: param, what: SiteKind::Fixed(what.to_string()) });
    }
}

impl<'a> Visit<'a> for SiteCollector<'_, '_> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (it.id.get_binding_identifier(), &it.init) {
            let items = RefCollector::of(self.cx, init);
            self.sites.push(Site { target: self.cx.binding_key(id), what: SiteKind::Value(items) });
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        if let Some(key) = self.target_key(&it.left) {
            if display(&key).ends_with("onmessage") {
                self.message_handler(&it.right);
            } else {
                let items = RefCollector::of(self.cx, &it.right);
                self.sites.push(Site { target: key, what: SiteKind::Value(items) });
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let key = self.cx.path_of(unwrap(&it.callee)).unwrap_or_default();
        let name = display(&key);
        // Attacker data passed to a function of this file taints its parameter.
        let fn_key = if self.fns.params.contains_key(&key) {
            Some(key)
        } else {
            let c = self.b.canonical(&key);
            self.fns.params.contains_key(&c).then_some(c)
        };
        if let Some(params) = fn_key.as_ref().and_then(|k| self.fns.params.get(k)) {
            let short = name.rsplit('.').next().unwrap_or(&name).to_string();
            for (i, p) in params.iter().enumerate() {
                let (Some(p), Some(a)) = (p, arg_expr(&it.arguments, i)) else { continue };
                let items = RefCollector::of(self.cx, a);
                self.sites.push(Site { target: p.clone(), what: SiteKind::Arg(items, short.clone()) });
            }
        }
        if name.ends_with("addEventListener") {
            if let (Some(Expression::StringLiteral(ev)), Some(h)) =
                (arg_expr(&it.arguments, 0).map(unwrap), arg_expr(&it.arguments, 1))
            {
                if ev.value == "message" {
                    self.message_handler(h);
                }
            }
        }
        walk::walk_call_expression(self, it);
    }
}

/// Pass B: sinks that receive tainted values.
struct SinkVisitor<'v, 'c> {
    cx: &'v Cx<'c>,
    lines: &'v LineIndex,
    tainted: &'v HashMap<String, String>,
    out: Vec<DomFlow>,
}

impl SinkVisitor<'_, '_> {
    fn check(&mut self, sink: &str, value: &Expression) {
        if let Some(source) = SourceFinder::find(self.cx, self.tainted, value) {
            let (source, note) = match source.split_once(" (") {
                Some((s, n)) => (s.to_string(), Some(n.strip_suffix(')').unwrap_or(n).to_string())),
                None => (source, None),
            };
            self.out.push(DomFlow { sink: sink.to_string(), source, note, location: self.lines.locate(value.span().start) });
        }
    }

    /// `$(…).html(x)`, `jQuery(el).append(x)`, `$el.after(x)`.
    fn is_jquery_object(&self, e: &Expression) -> bool {
        match unwrap(e) {
            Expression::CallExpression(c) => {
                // The global `$` / `jQuery` only: minified code often has a local `$`.
                let k = self.cx.path_of(unwrap(&c.callee)).unwrap_or_default();
                k == "$" || k == "jQuery" || self.is_jquery_object(&c.callee)
            }
            Expression::StaticMemberExpression(m) => self.is_jquery_object(&m.object),
            // `$el`, `$modal`: jQuery naming convention (not a bare minified `$`).
            e => self.cx.path_of(e).is_some_and(|p| {
                let d = display(&p);
                d.starts_with('$') && (d.len() > 1 || !p.contains('#'))
            }),
        }
    }
}

impl<'a> Visit<'a> for SinkVisitor<'_, '_> {
    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let target = match &it.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => Some((normalise(&display(&self.cx.ref_key(id))), None)),
            AssignmentTarget::StaticMemberExpression(m) => {
                let path = self.cx.member_path(m).map(|p| normalise(&display(&p))).unwrap_or_default();
                Some((path, Some(m.property.name.as_str())))
            }
            _ => None,
        };
        if let Some((path, prop)) = target {
            if LOCATION_TARGETS.contains(&path.as_str()) {
                self.check("location (redirect / javascript: URL)", &it.right);
            } else if let Some(p) = prop.filter(|p| HTML_PROPS.contains(p)) {
                self.check(p, &it.right);
            } else if let Some(p) = prop.filter(|p| URL_PROPS.contains(p)) {
                self.check(&format!("{p} (javascript: URL)"), &it.right);
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let callee = unwrap(&it.callee);
        let name = normalise(&self.cx.path_of(callee).map(|p| display(&p)).unwrap_or_default());
        // The method name, even when the object isn't a plain path (`$("#x").html`).
        let last = match callee {
            Expression::StaticMemberExpression(m) => m.property.name.as_str(),
            _ => name.rsplit('.').next().unwrap_or(""),
        };
        let arg = |i| arg_expr(&it.arguments, i);
        match name.as_str() {
            "document.write" | "document.writeln" => {
                for a in it.arguments.iter().filter_map(|a| a.as_expression()) {
                    self.check(&name, a);
                }
            }
            "eval" | "Function" | "execScript" => {
                if let Some(a) = arg(0) {
                    self.check(&name, a);
                }
            }
            "setTimeout" | "setInterval" => {
                if let Some(a) = arg(0) {
                    if !matches!(unwrap(a), Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)) {
                        self.check(&format!("{name} (string)"), a);
                    }
                }
            }
            "$" | "jQuery" if self.cx.path_of(callee).is_some_and(|k| !k.contains('#')) => {
                if let Some(a) = arg(0) {
                    self.check("jQuery(html)", a);
                }
            }
            "location.assign" | "location.replace" | "open" => {
                if let Some(a) = arg(0) {
                    self.check(&format!("{name} (redirect / javascript: URL)"), a);
                }
            }
            _ => match last {
                "insertAdjacentHTML" => {
                    if let Some(a) = arg(1) {
                        self.check("insertAdjacentHTML", a);
                    }
                }
                "createContextualFragment" | "parseHTML" => {
                    if let Some(a) = arg(0) {
                        self.check(last, a);
                    }
                }
                m if JQUERY_HTML_METHODS.contains(&m) => {
                    if let Expression::StaticMemberExpression(mem) = callee {
                        if m == "html" || self.is_jquery_object(&mem.object) {
                            if let Some(a) = arg(0) {
                                self.check(&format!("jQuery .{m}()"), a);
                            }
                        }
                    }
                }
                _ => {}
            },
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if self.cx.path_of(unwrap(&it.callee)).is_some_and(|p| display(&p) == "Function") {
            for a in it.arguments.iter().filter_map(|a| a.as_expression()) {
                self.check("new Function", a);
            }
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if !it.computed && it.key.static_name().as_deref() == Some("dangerouslySetInnerHTML") {
            if let Some(html) = object_prop(&it.value, "__html") {
                self.check("dangerouslySetInnerHTML", html);
            }
        }
        walk::walk_object_property(self, it);
    }
}

pub fn find_flows(program: &Program, b: &Bindings, src: &str, lines: &LineIndex) -> Vec<DomFlow> {
    let cx = &b.cx;
    let mut indexer = FnIndexer { cx, idx: FnIndex::default() };
    indexer.visit_program(program);
    let fns = indexer.idx;
    let mut sc = SiteCollector { cx, b, fns: &fns, src, sites: Vec::new() };
    sc.visit_program(program);
    let sites = sc.sites;
    // key → sites that read it, so a round only revisits sites a new taint can change.
    let mut readers: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, site) in sites.iter().enumerate() {
        if let SiteKind::Value(items) | SiteKind::Arg(items, _) = &site.what {
            for it in items {
                if let Item::Key(k) = it {
                    readers.entry(k.as_str()).or_default().push(i);
                }
            }
        }
    }
    // Rounds as before (at most 4): in a round every candidate site, in program order, sees
    // the taint of earlier rounds; the first site to taint a key wins.
    let mut tainted: HashMap<String, String> = HashMap::new();
    let mut candidates: Vec<usize> = (0..sites.len()).collect();
    for _ in 0..4 {
        let mut new: HashMap<String, String> = HashMap::new();
        for &i in &candidates {
            let site = &sites[i];
            if tainted.contains_key(&site.target) || new.contains_key(&site.target) {
                continue;
            }
            let found = match &site.what {
                SiteKind::Value(items) => first_taint(items, &tainted),
                SiteKind::Arg(items, f) => first_taint(items, &tainted).map(|s| with_note(&s, &format!("via {f}()"))),
                SiteKind::Fixed(what) => Some(what.clone()),
            };
            if let Some(s) = found {
                new.insert(site.target.clone(), s);
            }
        }
        if new.is_empty() {
            break;
        }
        let mut next: Vec<usize> = new.keys().filter_map(|k| readers.get(k.as_str())).flatten().copied().collect();
        next.sort_unstable();
        next.dedup();
        tainted.extend(new);
        candidates = next;
    }
    let mut s = SinkVisitor { cx, lines, tainted: &tainted, out: Vec::new() };
    s.visit_program(program);
    s.out
}
