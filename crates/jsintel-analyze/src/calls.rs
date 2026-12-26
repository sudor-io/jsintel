//! Pass 2: HTTP call sites, wrapper functions and the string sweep.
//!
//! Wrapper functions: when an HTTP call inside a function builds its URL, method,
//! options or body from that function's *parameters*, we record a [`Summary`] for the
//! function. Calls to the function then substitute their real arguments. The caller
//! runs this visitor in rounds until no new summaries appear, so wrappers of wrappers
//! resolve too.

use std::collections::{HashMap, HashSet};

use jsintel_core::{Confidence, Endpoint, EndpointKind, LinkSource, PageLink, ScriptRef, ScriptSource};
use oxc_ast::ast::{
    Argument, ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, BinaryExpression,
    BindingPatternKind,
    BinaryOperator, CallExpression, Class, ClassElement, ComputedMemberExpression, Expression, FormalParameters, Function,
    ImportExpression, MethodDefinitionKind, NewExpression, ObjectPropertyKind, StringLiteral,
    TemplateLiteral, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use oxc_syntax::scope::ScopeFlags;

use crate::LineIndex;
use crate::bindings::{Bindings, object_keys, object_prop};
use crate::modules::{foreign, foreign_key};
use crate::filter::{is_absolute, is_script_ref, looks_like_endpoint, query_keys, relative_rest};
use crate::tpl::{Part, Tpl, arg_expr, display, unwrap};

const HTTP_VERBS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];
const FETCH_NAMES: &[&str] = &["fetch", "window.fetch", "self.fetch", "globalThis.fetch"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptsKind {
    /// fetch / Request options: `{method, headers, body}`.
    Fetch,
    /// axios / jQuery config: `{url, method, params, data, headers}`.
    Config,
}

struct Draft {
    method: Option<String>,
    url: Tpl,
    kind: EndpointKind,
    source: String,
    confidence: Confidence,
    query: Vec<String>,
    body: Vec<String>,
    headers: Vec<String>,
    at: u32,
    // Parts that come from an enclosing function's parameter (by parameter key).
    method_param: Option<String>,
    /// The method comes from a destructured parameter: `function f(u, {method = "GET"})`.
    method_prop: Option<String>,
    opts_param: Option<(String, OptsKind)>,
    body_param: Option<String>,
    query_param: Option<String>,
    /// A method was given but could not be resolved (`{method: m()}`): no method is reported
    /// and the endpoint is not high confidence.
    method_unknown: bool,
}

impl Draft {
    fn new(url: Tpl, source: impl Into<String>, confidence: Confidence, at: u32) -> Self {
        Draft {
            method: None,
            url,
            kind: EndpointKind::Http,
            source: source.into(),
            confidence,
            query: vec![],
            body: vec![],
            headers: vec![],
            at,
            method_param: None,
            method_prop: None,
            opts_param: None,
            body_param: None,
            query_param: None,
            method_unknown: false,
        }
    }
}

/// What one HTTP call inside a function looks like in terms of the function's
/// parameters (by index).
#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    params: Vec<Option<String>>,
    url: Tpl,
    method: Option<String>,
    kind: EndpointKind,
    source: String,
    confidence: Confidence,
    query: Vec<String>,
    body: Vec<String>,
    headers: Vec<String>,
    method_from: Option<usize>,
    /// (argument index, property, default): `f(url, {method: "POST"})`.
    method_prop_from: Option<(usize, String, Option<String>)>,
    opts_from: Option<(usize, OptsKind)>,
    body_from: Option<usize>,
    query_from: Option<usize>,
}

impl Summary {
    pub fn describe(&self) -> String {
        format!("{} {} ({})", self.method.as_deref().unwrap_or("?"), self.url.render(), self.source)
    }

    /// A copy that is safe to use in another file (see [`crate::modules::foreign`]).
    pub fn foreign(&self, b: &Bindings) -> Summary {
        let mut s = self.clone();
        s.params = s.params.iter().map(|p| p.as_deref().map(foreign_key)).collect();
        s.url = foreign(&b.expand(&s.url));
        s
    }
}

/// Function key (symbol key or member path) → the HTTP calls it wraps.
pub type Summaries = HashMap<String, Vec<Summary>>;


pub struct Parts {
    pub out: Vec<Endpoint>,
    pub scripts: Vec<ScriptRef>,
    pub instantiated: HashSet<String>,
    pub templates: Vec<(usize, String)>,
    /// All summaries known at the end (for exporting a module's functions).
    pub summaries: Summaries,
    /// String-sweep hits in `out` found inside the value of a declaration (by its key).
    pub swept: Vec<(usize, String)>,
    /// Binding keys whose values a reported call's URL was built from.
    pub consumed: HashSet<String>,
    /// Client-side routes the program navigates to (`router.push("/x")`, `navigate("/x")`,
    /// `location.hash = "/x"`): pages, not server endpoints.
    pub nav_routes: Vec<String>,
}

impl Parts {
    /// Sweep hits that are the value (or part of the value) of a constant a reported call
    /// used: `const base = "/api/reports"` once `fetch(base + "/" + id)` is reported, both
    /// branches of `useBeta ? "/api/beta" : "/v1"` once the chosen one is.
    ///
    /// Absolute addresses stay when no reported URL has any of the declaration's: the call was
    /// reported without knowing which one it uses (`{test: "https://a…", live: "https://b…"}[env]
    /// + "/keys"` is `{param}/keys`).
    pub fn consumed_sweeps(&self) -> impl Iterator<Item = usize> + '_ {
        let mut absolute: HashMap<&str, bool> = HashMap::new();
        for (i, decl) in &self.swept {
            let Some(e) = self.out.get(*i).filter(|e| is_absolute(&e.url)) else { continue };
            let known = absolute.entry(decl.as_str()).or_default();
            if !*known {
                let address = e.url.trim_end_matches('/');
                *known = self.out.iter().any(|o| o.source != "string" && o.url.starts_with(address));
            }
        }
        self.swept
            .iter()
            .filter(move |(i, decl)| {
                self.consumed.iter().any(|k| key_within(k, decl))
                    && !(absolute.get(decl.as_str()) == Some(&false) && self.out.get(*i).is_some_and(|e| is_absolute(&e.url)))
            })
            .map(|(i, _)| *i)
    }
}

/// `API#1.base` is within `API#1`; a key is within itself.
fn key_within(key: &str, decl: &str) -> bool {
    key == decl || (key.len() > decl.len() && key.starts_with(decl) && key.as_bytes()[decl.len()] == b'.')
}

struct FnCtx {
    key: Option<String>,
    params: Vec<Option<String>>,
    /// Literal defaults of the parameters (`method = "PUT"`).
    defaults: Vec<Option<String>>,
    /// AngularJS services injected into parameters: (parameter key, `$http`).
    services: Vec<(String, String)>,
    /// Destructured parameters: (binding key, argument index, property, default).
    props: Vec<(String, usize, String, Option<String>)>,
}

pub struct CallVisitor<'s, 'c> {
    b: &'s Bindings<'c>,
    lines: &'s LineIndex,
    /// Summaries from the previous round (input).
    summaries: &'s Summaries,
    pub out: Vec<Endpoint>,
    pub scripts: Vec<ScriptRef>,
    /// Summaries found in this round (output).
    pub new_summaries: Summaries,
    /// Functions whose summaries were instantiated at a call site in this round.
    pub instantiated: HashSet<String>,
    /// Every callee key seen. Another round only helps if a summarised function is called.
    pub called: HashSet<String>,
    /// Endpoints in `out` that are a wrapper's own template (`{base}{path}`),
    /// with the wrapper's key. Dropped when the wrapper has real call sites.
    pub templates: Vec<(usize, String)>,
    /// > 0 while inside a call or concatenation we already reported: string
    /// literals there are fragments, not endpoints of their own.
    suppress: u32,
    fn_stack: Vec<FnCtx>,
    /// Function-expression start offset → the name it's bound to.
    pending_names: HashMap<u32, String>,
    /// Keys of the declarations whose values are being visited (innermost last).
    decl: Vec<String>,
    swept: Vec<(usize, String)>,
    consumed: HashSet<String>,
    nav_routes: Vec<String>,
    /// What request objects receive after creation (`xhr.send`, superagent chains).
    requests: Option<&'s RequestUses>,
}

/// What a request object receives after it is created: `xhr.send(body)` and
/// `xhr.setRequestHeader(name, …)` by the object's key; superagent-style chains
/// (`request.post(url).set(name, v).query({…}).send({…})`) by the start of the verb call.
#[derive(Default)]
pub struct RequestUses {
    by_owner: HashMap<String, Extra>,
    by_call: HashMap<u32, Extra>,
}

#[derive(Default)]
struct Extra {
    body: Vec<String>,
    /// The binding the body comes from (`xhr.send(JSON.stringify(data))`), for summaries.
    body_key: Option<String>,
    query: Vec<String>,
    headers: Vec<String>,
}

/// One pass over the program collecting [`RequestUses`].
pub fn request_uses(program: &oxc_ast::ast::Program, b: &Bindings) -> RequestUses {
    let mut c = UsesCollector { b, out: RequestUses::default() };
    c.visit_program(program);
    c.out
}

struct UsesCollector<'b, 's> {
    b: &'b Bindings<'s>,
    out: RequestUses,
}

const CHAIN_LINKS: &[&str] = &["set", "query", "send", "field", "type", "accept", "withCredentials", "timeout", "auth", "retry", "attach"];

impl<'a> Visit<'a> for UsesCollector<'_, '_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if let Expression::StaticMemberExpression(m) = unwrap(&it.callee) {
            let prop = m.property.name.as_str();
            if matches!(prop, "send" | "setRequestHeader" | "set" | "query" | "field") {
                // the start of a call chain: `request.post(url).set(…).send(…)`
                let mut base = unwrap(&m.object);
                while let Expression::CallExpression(c) = base {
                    match unwrap(&c.callee) {
                        Expression::StaticMemberExpression(mm) if CHAIN_LINKS.contains(&mm.property.name.as_str()) => base = unwrap(&mm.object),
                        _ => break,
                    }
                }
                let verb_call = match base {
                    Expression::CallExpression(c) => matches!(unwrap(&c.callee),
                        Expression::StaticMemberExpression(mm) if HTTP_VERBS.contains(&mm.property.name.as_str())).then_some(c.span.start),
                    _ => None,
                };
                let x = match verb_call {
                    Some(at) => Some(self.out.by_call.entry(at).or_default()),
                    None if matches!(prop, "send" | "setRequestHeader") => self.b.path(&m.object).map(|k| self.out.by_owner.entry(k).or_default()),
                    None => None,
                };
                if let Some(x) = x {
                    let a0 = arg_expr(&it.arguments, 0);
                    match (prop, a0.map(unwrap)) {
                        ("send", Some(a)) => {
                            x.body.extend(keys_of_b(self.b, a));
                            if x.body_key.is_none() {
                                x.body_key = arg_binding(self.b, a);
                            }
                        }
                        ("field", Some(Expression::StringLiteral(n))) => x.body.push(n.value.to_string()),
                        ("query", Some(a)) => x.query.extend(keys_of_b(self.b, a)),
                        ("set" | "setRequestHeader", Some(Expression::StringLiteral(n))) => x.headers.push(n.value.to_string()),
                        ("set", Some(o @ Expression::ObjectExpression(_))) => x.headers.extend(object_keys(o)),
                        _ => {}
                    }
                }
            }
        }
        walk::walk_call_expression(self, it);
    }
}

/// The binding a value comes from: `data`, `JSON.stringify(data)`.
fn arg_binding(b: &Bindings, e: &Expression) -> Option<String> {
    match unwrap(e) {
        Expression::Identifier(_) => b.path(unwrap(e)),
        Expression::CallExpression(c) => arg_expr(&c.arguments, 0).filter(|a| matches!(unwrap(a), Expression::Identifier(_))).and_then(|a| b.path(unwrap(a))),
        _ => None,
    }
}

fn nullish(e: &Expression) -> bool {
    match unwrap(e) {
        Expression::NullLiteral(_) => true,
        Expression::Identifier(id) => id.name == "undefined",
        Expression::UnaryExpression(u) => u.operator == oxc_ast::ast::UnaryOperator::Void,
        _ => false,
    }
}

/// Keys of an object literal, `JSON.stringify({...})`, `new URLSearchParams({...})`,
/// `new Headers({...})`, `new Blob([JSON.stringify({...})])`, either branch of a condition, or a
/// name bound to one of those (or to a FormData / URLSearchParams / Headers filled with
/// `append` / `set`).
fn keys_of_b(b: &Bindings, e: &Expression) -> Vec<String> {
    match unwrap(e) {
        Expression::ObjectExpression(_) => object_keys(e),
        e @ (Expression::Identifier(_) | Expression::StaticMemberExpression(_)) => {
            b.path(e).and_then(|k| b.object_keys_of(&k).cloned()).unwrap_or_default()
        }
        Expression::ConditionalExpression(c) => {
            let mut k = keys_of_b(b, &c.consequent);
            k.extend(keys_of_b(b, &c.alternate));
            k
        }
        Expression::LogicalExpression(l) => {
            let mut k = keys_of_b(b, &l.left);
            k.extend(keys_of_b(b, &l.right));
            k
        }
        // `params.toString()` of a URLSearchParams
        Expression::CallExpression(c)
            if matches!(unwrap(&c.callee), Expression::StaticMemberExpression(m) if m.property.name == "toString") =>
        {
            match unwrap(&c.callee) {
                Expression::StaticMemberExpression(m) => keys_of_b(b, &m.object),
                _ => vec![],
            }
        }
        Expression::CallExpression(c) => {
            if b.path(unwrap(&c.callee)).map(|p| display(&p)).as_deref() == Some("JSON.stringify") {
                arg_expr(&c.arguments, 0).map(|a| keys_of_b(b, a)).unwrap_or_default()
            } else {
                vec![]
            }
        }
        Expression::NewExpression(n) => match arg_expr(&n.arguments, 0).map(unwrap) {
            // `new Blob([JSON.stringify(payload)], {type})`
            Some(Expression::ArrayExpression(a)) if b.path(unwrap(&n.callee)).map(|p| display(&p)).as_deref() == Some("Blob") => {
                a.elements.first().and_then(|el| el.as_expression()).map(|x| keys_of_b(b, x)).unwrap_or_default()
            }
            Some(a) => keys_of_b(b, a),
            None => vec![],
        },
        _ => vec![],
    }
}

/// Request options of fetch-like clients (got, ky, node-fetch wrappers): an object literal
/// whose keys are all option names and that carries a payload, query or headers.
fn request_options(e: &Expression) -> bool {
    const OPTION_KEYS: &[&str] = &[
        "json", "body", "form", "data", "headers", "searchParams", "params", "query", "timeout", "method", "credentials",
        "retry", "hooks", "responseType", "prefixUrl", "throwHttpErrors", "signal", "mode", "cache", "redirect",
        "followRedirect", "decompress", "https", "agent", "withCredentials", "auth", "cookieJar", "context", "parseJson",
        "stringifyJson", "onDownloadProgress", "onUploadProgress", "keepalive", "referrer", "referrerPolicy", "priority",
    ];
    let keys = object_keys(e);
    let tops: Vec<&str> = keys.iter().map(|k| k.split('.').next().unwrap_or("")).collect();
    !tops.is_empty()
        && tops.iter().all(|k| OPTION_KEYS.contains(k))
        && tops.iter().any(|k| matches!(*k, "json" | "body" | "form" | "searchParams" | "headers"))
}

impl<'s, 'c> CallVisitor<'s, 'c> {
    /// Use what request objects receive after creation (see [`request_uses`]).
    pub fn with_requests(mut self, r: &'s RequestUses) -> Self {
        self.requests = Some(r);
        self
    }

    fn is_param(&self, k: &str) -> bool {
        self.fn_stack.iter().any(|f| f.params.iter().any(|p| p.as_deref() == Some(k)))
    }

    /// Body, query and headers a request object or chain received (see [`RequestUses`]).
    fn apply_extra(&self, d: &mut Draft, x: Option<&Extra>) {
        let Some(x) = x else { return };
        d.body.extend(x.body.iter().cloned());
        d.query.extend(x.query.iter().cloned());
        d.headers.extend(x.headers.iter().cloned());
        if d.body_param.is_none() {
            d.body_param = x.body_key.clone().filter(|k| self.is_param(k));
        }
    }

    pub fn new(b: &'s Bindings<'c>, lines: &'s LineIndex, summaries: &'s Summaries) -> Self {
        CallVisitor {
            b,
            lines,
            summaries,
            out: Vec::new(),
            scripts: Vec::new(),
            new_summaries: Summaries::new(),
            instantiated: HashSet::new(),
            called: HashSet::new(),
            templates: Vec::new(),
            suppress: 0,
            fn_stack: Vec::new(),
            pending_names: HashMap::new(),
            decl: Vec::new(),
            swept: Vec::new(),
            consumed: HashSet::new(),
            nav_routes: Vec::new(),
            requests: None,
        }
    }

    /// Results without the borrows, so the caller can start another round.
    pub fn into_parts(self) -> Parts {
        Parts {
            out: self.out,
            scripts: self.scripts,
            instantiated: self.instantiated,
            templates: self.templates,
            summaries: self.new_summaries,
            swept: self.swept,
            consumed: self.consumed,
            nav_routes: self.nav_routes,
        }
    }

    /// The parameter key if `e` is a parameter of an enclosing function.
    fn param_key(&self, e: &Expression) -> Option<String> {
        if !matches!(unwrap(e), Expression::Identifier(_)) {
            return None;
        }
        let k = self.b.path(unwrap(e))?;
        self.fn_stack.iter().any(|f| f.params.iter().any(|p| p.as_deref() == Some(&k))).then_some(k)
    }

    fn emit(&mut self, d: Draft) {
        // A path-like string inside a function isn't a call: calling the function
        // doesn't send a request, so it gets no summary.
        let swept = d.source == "string" || d.source == "html-attr";
        let template_of = if swept { None } else { self.record_summary(&d) };
        // An endpoint with no literal text at all (`fetch(e)`, `"/" + e`) tells us nothing.
        if !d.url.has_literal() || (!d.url.holes().is_empty() && d.url.render().split(['{', '}']).step_by(2).all(|p| p.chars().all(|c| c == '/'))) {
            return;
        }
        // A value chosen by a condition that is not constant: every possible URL, none of them
        // certain to be requested.
        let alternatives = d.url.alternatives();
        let mut confidence = d.confidence;
        if alternatives.len() > 1 || d.method_unknown {
            confidence = confidence.min(Confidence::Medium);
        }
        // A generic request wrapper's own template, `request(path) { fetch(BASE + path) }`:
        // the path comes whole from the caller, so the template names no endpoint (the call
        // sites do, possibly in other files).
        if template_of.is_some() && self.path_suffix_param(&d.url) {
            confidence = Confidence::Low;
        }
        for t in alternatives {
            if !t.has_literal() {
                continue;
            }
            let url = t.render();
            let mut query = query_keys(&url);
            query.extend(d.query.iter().cloned());
            query.extend(self.b.query_keys_in(&d.url));
            self.out.push(Endpoint {
                method: d.method.clone(),
                url,
                kind: d.kind,
                source: d.source.clone(),
                confidence,
                query_params: dedup(query),
                body_params: dedup(d.body.clone()),
                headers: dedup(d.headers.clone()),
                location: self.lines.locate(d.at),
            });
            if let Some(k) = &template_of {
                self.templates.push((self.out.len() - 1, k.clone()));
            }
            if let (true, Some(decl)) = (swept, self.decl.last()) {
                self.swept.push((self.out.len() - 1, decl.clone()));
            }
        }
    }

    /// If the draft depends on parameters of an enclosing named function, store a
    /// summary for that function. Returns the function's key.
    fn record_summary(&mut self, d: &Draft) -> Option<String> {
        let mut used: Vec<&str> = d.url.holes();
        used.extend(d.method_param.as_deref());
        used.extend(d.method_prop.as_deref());
        used.extend(d.opts_param.as_ref().map(|(k, _)| k.as_str()));
        used.extend(d.body_param.as_deref());
        used.extend(d.query_param.as_deref());
        // Innermost named function that owns one of the used parameters.
        let owner = self.fn_stack.iter().rev().find(|f| {
            f.params.iter().flatten().any(|p| used.contains(&p.as_str()))
                || f.props.iter().any(|p| used.contains(&p.0.as_str()))
        })?;
        let key = owner.key.clone()?;
        let idx = |k: &Option<String>| -> Option<usize> {
            let k = k.as_deref()?;
            owner.params.iter().position(|p| p.as_deref() == Some(k))
        };
        let s = Summary {
            params: owner.params.clone(),
            url: d.url.clone(),
            method: d.method.clone(),
            kind: d.kind,
            source: d.source.clone(),
            confidence: d.confidence,
            query: d.query.clone(),
            body: d.body.clone(),
            headers: d.headers.clone(),
            method_from: idx(&d.method_param),
            method_prop_from: d.method_prop.as_ref().and_then(|k| {
                owner.props.iter().find(|p| &p.0 == k).map(|(_, i, name, def)| (*i, name.clone(), def.clone()))
            }),
            opts_from: d.opts_param.as_ref().and_then(|(k, kind)| idx(&Some(k.clone())).map(|i| (i, *kind))),
            body_from: idx(&d.body_param),
            query_from: idx(&d.query_param),
        };
        let list = self.new_summaries.entry(key.clone()).or_default();
        if !list.contains(&s) && list.len() < 32 {
            list.push(s);
        }
        Some(key)
    }

    fn method_of(&self, e: &Expression) -> Option<String> {
        let m = self.b.resolve(e)?.as_literal()?.to_ascii_uppercase();
        let ok = HTTP_VERBS.iter().any(|v| v.eq_ignore_ascii_case(&m)) || m == "TRACE";
        ok.then_some(m)
    }

    fn set_method(&self, d: &mut Draft, e: &Expression) {
        if let Some(m) = self.method_of(e) {
            d.method = Some(m);
            d.method_unknown = false;
        } else if let Some(k) = self.param_key(e) {
            // `function f(url, method = "PUT")`: the default is the method of calls that omit it
            // (and of the function's own template).
            if let Some(def) = self.param_default(&k) {
                d.method = Some(def);
            }
            d.method_param = Some(k);
        } else if let Some(k) = self.prop_key(e) {
            d.method_prop = Some(k);
        } else {
            // A method expression we cannot resolve: not the provisional GET.
            d.method = None;
            d.method_unknown = true;
        }
    }

    /// `{base}{path}` / `/api{path}`: the template ends with a parameter of an enclosing function
    /// glued to the path without a `/`, `?`, `=` or `&` before it.
    fn path_suffix_param(&self, t: &Tpl) -> bool {
        let Some(Part::Hole(k)) = t.0.last() else { return false };
        let is_param = self.fn_stack.iter().any(|f| f.params.iter().any(|p| p.as_deref() == Some(k.as_str())));
        let before = Tpl(t.0[..t.0.len() - 1].to_vec()).render();
        is_param && !before.contains('?') && !before.ends_with(['/', '=', '&', '#', ':'])
    }

    /// The literal HTTP-verb default of an enclosing function's parameter.
    fn param_default(&self, key: &str) -> Option<String> {
        self.fn_stack.iter().rev().find_map(|f| {
            let i = f.params.iter().position(|p| p.as_deref() == Some(key))?;
            f.defaults.get(i).cloned().flatten()
        })
        .map(|m| m.to_ascii_uppercase())
        .filter(|m| HTTP_VERBS.iter().any(|v| v.eq_ignore_ascii_case(m)))
    }

    /// Body/query keys, or the parameter they come from (`JSON.stringify(data)`).
    fn keys_or_param(&self, e: &Expression) -> (Vec<String>, Option<String>) {
        if let Some(k) = self.param_key(e) {
            return (vec![], Some(k));
        }
        match unwrap(e) {
            // `data ? JSON.stringify(data) : undefined`, `data && JSON.stringify(data)`, `data || {}`
            Expression::ConditionalExpression(c) => {
                for branch in [&c.consequent, &c.alternate] {
                    let r = if nullish(branch) { (vec![], None) } else { self.keys_or_param(branch) };
                    if !r.0.is_empty() || r.1.is_some() {
                        return r;
                    }
                }
                return (vec![], None);
            }
            Expression::LogicalExpression(l) => {
                for side in [&l.right, &l.left] {
                    let r = self.keys_or_param(side);
                    if !r.0.is_empty() || r.1.is_some() {
                        return r;
                    }
                }
                return (vec![], None);
            }
            Expression::CallExpression(c) => {
                if let Some(a) = arg_expr(&c.arguments, 0) {
                    let r = self.keys_or_param(a);
                    if r.1.is_some() {
                        return r;
                    }
                }
            }
            _ => {}
        }
        (self.keys_of(e), None)
    }

    fn keys_of(&self, e: &Expression) -> Vec<String> {
        keys_of_b(self.b, e)
    }

    /// fetch / Request options: `{ method, headers, body }`.
    fn apply_fetch_opts(&self, d: &mut Draft, opts: Option<&Expression>) {
        if d.method.is_none() {
            d.method = Some("GET".into());
        }
        let Some(opts) = opts else { return };
        if let Some(k) = self.param_key(opts) {
            d.opts_param = Some((k, OptsKind::Fetch));
            return;
        }
        if let Some(m) = object_prop(opts, "method") {
            self.set_method(d, m);
        }
        if let Some(h) = object_prop(opts, "headers") {
            d.headers.extend(self.keys_of(h));
        }
        if let Some(body) = object_prop(opts, "body") {
            let (keys, param) = self.keys_or_param(body);
            d.body.extend(keys);
            d.body_param = d.body_param.take().or(param);
        }
    }

    /// axios / jQuery config: `{ url, method|type, baseURL, params, data, headers }`.
    fn apply_config(&self, d: &mut Draft, cfg: &Expression) {
        if let Some(k) = self.param_key(cfg) {
            d.opts_param = Some((k, OptsKind::Config));
            return;
        }
        if let Some(u) = object_prop(cfg, "url").and_then(|u| self.b.resolve(u)) {
            d.url = u;
        }
        if let Some(base) = object_prop(cfg, "baseURL").and_then(|u| self.b.resolve(u)) {
            d.url = join(base, std::mem::take(&mut d.url));
        }
        if let Some(m) = object_prop(cfg, "method").or_else(|| object_prop(cfg, "type")) {
            self.set_method(d, m);
        }
        if let Some(p) = object_prop(cfg, "params") {
            let (keys, param) = self.keys_or_param(p);
            d.query.extend(keys);
            d.query_param = d.query_param.take().or(param);
        }
        if let Some(data) = object_prop(cfg, "data") {
            let (keys, param) = self.keys_or_param(data);
            if d.method.as_deref().is_none_or(|m| m == "GET") && d.source == "jquery" {
                d.query.extend(keys); // jQuery sends GET data as query string
                d.query_param = d.query_param.take().or(param);
            } else {
                d.body.extend(keys);
                d.body_param = d.body_param.take().or(param);
            }
        }
        if let Some(h) = object_prop(cfg, "headers") {
            d.headers.extend(self.keys_of(h));
        }
    }

    /// A call to a function with a summary: substitute the real arguments.
    fn instantiate(&self, s: &Summary, args: &[Argument], at: u32) -> Draft {
        let arg = |i: usize| arg_expr(args, i);
        let url = s.url.map_holes(&mut |k| {
            let i = s.params.iter().position(|p| p.as_deref() == Some(k))?;
            Some(match arg(i) {
                Some(a) => self.b.resolve(a).unwrap_or_else(|| Tpl::hole(self.b.path(a).unwrap_or_else(|| display(k)))),
                None => Tpl::hole(display(k)),
            })
        });
        let source = if s.source.ends_with("+wrapper") { s.source.clone() } else { format!("{}+wrapper", s.source) };
        let mut d = Draft::new(self.b.expand(&url), source, s.confidence, at);
        d.kind = s.kind;
        d.method = s.method.clone();
        d.query = s.query.clone();
        d.body = s.body.clone();
        d.headers = s.headers.clone();
        if let Some(a) = s.method_from.and_then(arg) {
            self.set_method(&mut d, a);
        }
        if let Some((i, prop, default)) = &s.method_prop_from {
            match arg(*i).and_then(|a| object_prop(a, prop)) {
                Some(m) => self.set_method(&mut d, m),
                None => {
                    if let Some(m) = default.as_ref().filter(|m| HTTP_VERBS.iter().any(|v| v.eq_ignore_ascii_case(m))) {
                        d.method = Some(m.to_ascii_uppercase());
                    }
                }
            }
        }
        if let Some((i, kind)) = s.opts_from {
            if let Some(a) = arg(i) {
                match kind {
                    OptsKind::Fetch => self.apply_fetch_opts(&mut d, Some(a)),
                    OptsKind::Config => self.apply_config(&mut d, a),
                }
            }
        }
        if let Some(a) = s.body_from.and_then(arg) {
            let (keys, param) = self.keys_or_param(a);
            d.body.extend(keys);
            d.body_param = param;
        }
        if let Some(a) = s.query_from.and_then(arg) {
            let (keys, param) = self.keys_or_param(a);
            d.query.extend(keys);
            d.query_param = param;
        }
        d
    }

    /// Remember which name a function expression is bound to, so calls can find it.
    fn name_function(&mut self, key: &str, value: &Expression, depth: u8) {
        match unwrap(value) {
            f @ (Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)) => {
                self.pending_names.insert(f.span().start, key.to_string());
            }
            Expression::ObjectExpression(obj) if depth < 3 => {
                for p in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = p {
                        if let (false, Some(name)) = (p.computed, p.key.static_name()) {
                            self.name_function(&format!("{key}.{name}"), &p.value, depth + 1);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn enter_fn(&mut self, key: Option<String>, params: &FormalParameters, at: u32) {
        let params_ref = params;
        let mut props = Vec::new();
        for (i, p) in params.items.iter().enumerate() {
            // `{method: t = "GET", data}` or `{method = "GET"} = {}`
            let pat = match &p.pattern.kind {
                BindingPatternKind::AssignmentPattern(a) => &a.left,
                _ => &p.pattern,
            };
            let BindingPatternKind::ObjectPattern(obj) = &pat.kind else { continue };
            for prop in &obj.properties {
                let Some(name) = (!prop.computed).then(|| prop.key.static_name()).flatten() else { continue };
                let (binding, default) = match &prop.value.kind {
                    BindingPatternKind::BindingIdentifier(b) => (Some(&**b), None),
                    BindingPatternKind::AssignmentPattern(a) => (
                        a.left.get_binding_identifier(),
                        self.b.resolve(&a.right).and_then(|t| t.as_literal()),
                    ),
                    _ => (None, None),
                };
                if let Some(b) = binding {
                    props.push((self.b.cx.binding_key(b), i, name.to_string(), default));
                }
            }
        }
        let params: Vec<Option<String>> = params
            .items
            .iter()
            .map(|p| p.pattern.get_binding_identifier().map(|b| self.b.cx.binding_key(b)))
            .collect();
        let defaults = params_defaults(self.b, params_ref);
        // Dependency injection names the parameters' services whatever the minifier named them.
        let di = self.b.di_at.get(&at).or_else(|| key.as_ref().and_then(|k| self.b.di.get(k).or_else(|| self.b.di.get(&self.b.canonical(k)))));
        let services = di
            .map(|names| {
                names.iter().zip(params.iter()).filter_map(|(n, p)| Some((p.clone()?, n.clone()))).collect()
            })
            .unwrap_or_default();
        self.fn_stack.push(FnCtx { key, params, defaults, services, props });
    }

    /// The AngularJS service injected into the parameter `key` (`$http`), if any.
    fn service_of(&self, key: &str) -> Option<&str> {
        self.fn_stack.iter().rev().find_map(|f| f.services.iter().find(|(p, _)| p == key).map(|(_, s)| s.as_str()))
    }

    /// The key of `e` if it is a destructured parameter of an enclosing function.
    fn prop_key(&self, e: &Expression) -> Option<String> {
        let Expression::Identifier(id) = unwrap(e) else { return None };
        let k = self.b.cx.ref_key(id);
        self.fn_stack.iter().any(|f| f.props.iter().any(|p| p.0 == k)).then_some(k)
    }

    /// The object a method is called on. For `(opts.client ?? D).get(…)` /
    /// `(opts.client || D)`, the default client `D` when it is one.
    fn owner_key(&self, obj: &Expression) -> String {
        if let Expression::LogicalExpression(l) = unwrap(obj) {
            for side in [&l.right, &l.left] {
                if let Some(k) = self.b.path(side).filter(|k| self.b.is_client(k)) {
                    return k;
                }
            }
        }
        self.b.path(obj).unwrap_or_default()
    }

    fn url_arg(&self, args: &[Argument], i: usize) -> Option<Tpl> {
        // `fetch(getUrl())` with an unknown `getUrl`: as before, no URL (the call is not one).
        arg_expr(args, i)
            .and_then(|a| self.b.resolve(a))
            .filter(|t| t.has_literal() || !t.holes().iter().any(|h| h.ends_with("()")))
    }

    /// Returns true when the call was recognised and reported.
    fn handle_call(&mut self, call: &CallExpression) -> bool {
        let at = call.span.start;
        let callee = unwrap(&call.callee);
        // `key` identifies the exact variable (for client lookups); `path` is the
        // human name used to match well-known APIs.
        let key = self.b.path(callee).unwrap_or_default();
        let path = display(&key);
        let args = &call.arguments;
        // `@12.getUser` → the function it aliases (`u#40`), if module 12 is in this file.
        let canon = self.b.canonical(&key);
        if !key.is_empty() {
            self.called.insert(key.clone());
            self.called.insert(canon.clone());
        }

        // fetch(url, opts)
        if FETCH_NAMES.contains(&path.as_str()) {
            let Some(url) = self.url_arg(args, 0) else { return false };
            let mut d = Draft::new(url, "fetch", Confidence::High, at);
            self.apply_fetch_opts(&mut d, arg_expr(args, 1));
            self.emit(d);
            return true;
        }

        // jQuery
        // Only the global `$` / `jQuery`: minifiers also name locals `$` (`$.get(k)` on a Map).
        let global_root = key.split('.').next().is_some_and(|r| !r.contains('#'));
        let jquery = if global_root { path.strip_prefix("$.").or_else(|| path.strip_prefix("jQuery.")) } else { None };
        if let Some(func) = jquery {
            match func {
                "ajax" => {
                    let mut d = Draft::new(Tpl::default(), "jquery", Confidence::High, at);
                    d.method = Some("GET".into());
                    let cfg = match arg_expr(args, 0) {
                        Some(a) if matches!(unwrap(a), Expression::ObjectExpression(_)) => Some(a),
                        Some(a) => {
                            d.url = self.b.resolve(a).unwrap_or_default();
                            arg_expr(args, 1)
                        }
                        None => None,
                    };
                    if let Some(cfg) = cfg {
                        self.apply_config(&mut d, cfg);
                    }
                    self.emit(d);
                    return true;
                }
                "get" | "post" | "getJSON" | "getScript" => {
                    let Some(url) = self.url_arg(args, 0) else { return false };
                    let mut d = Draft::new(url, "jquery", Confidence::High, at);
                    let post = func == "post";
                    d.method = Some(if post { "POST" } else { "GET" }.into());
                    if let Some(data) = arg_expr(args, 1) {
                        let keys = self.keys_of(data);
                        if post { d.body = keys } else { d.query = keys }
                    }
                    self.emit(d);
                    return true;
                }
                _ => {}
            }
        }

        // AngularJS `$http({method, url, params, data})` (also an injected, minified `$http`).
        if path == "$http" || self.service_of(&key) == Some("$http") {
            let Some(cfg) = arg_expr(args, 0).filter(|a| matches!(unwrap(a), Expression::ObjectExpression(_))) else {
                return false;
            };
            let mut d = Draft::new(Tpl::default(), "angular-http", Confidence::High, at);
            d.method = Some("GET".into());
            self.apply_config(&mut d, cfg);
            self.emit(d);
            return true;
        }

        // GraphQL clients: `createHttpLink({uri})`.
        if matches!(path.rsplit('.').next(), Some("createHttpLink" | "createPersistedQueryLink" | "createUploadLink")) {
            if let Some(u) = arg_expr(args, 0).and_then(|o| object_prop(o, "uri")).and_then(|u| self.b.resolve(u)) {
                let mut d = Draft::new(u, "graphql-client", Confidence::High, at);
                d.method = Some("POST".into());
                self.emit(d);
                return true;
            }
        }

        // axios(url, cfg) / axios(cfg) / client(cfg)
        if path == "axios" || (!key.is_empty() && self.b.is_client(&key)) {
            let base = self.b.client_base(&key).unwrap_or_default();
            let mut d = Draft::new(Tpl::default(), "axios", Confidence::High, at);
            d.method = Some("GET".into());
            match arg_expr(args, 0) {
                Some(a) if matches!(unwrap(a), Expression::ObjectExpression(_)) => {
                    self.apply_config(&mut d, a)
                }
                Some(a) => {
                    d.url = self.b.resolve(a).unwrap_or_default();
                    if let Some(cfg) = arg_expr(args, 1) {
                        self.apply_config(&mut d, cfg);
                    }
                }
                None => return false,
            }
            d.url = join(base, d.url);
            self.emit(d);
            return true;
        }

        // A call to a function we have a summary for.
        let ext = &self.b.ext.summaries;
        let sums = self.summaries.get(&key).or_else(|| self.summaries.get(&canon));
        let sums = sums.or_else(|| ext.get(&key)).or_else(|| ext.get(&canon));
        if let (false, Some(sums)) = (key.is_empty(), sums) {
            for s in sums {
                let d = self.instantiate(s, args, at);
                self.emit(d);
            }
            self.instantiated.insert(key);
            self.instantiated.insert(canon);
            return true;
        }

        // <obj>.get/post/…(url, …) and <obj>.request(cfg)
        if let Expression::StaticMemberExpression(m) = callee {
            let prop = m.property.name.as_str();
            let owner = self.owner_key(&m.object);
            let owner_name = display(&owner);
            let known = owner_name == "axios"
                || owner_name.ends_with(".axios")
                || self.b.is_client(&owner);
            // Angular's injected HttpClient (`this.http.get(…)`; the property name
            // survives minification) and AngularJS's `$http`.
            let angular = !known
                && ((matches!(owner_name.rsplit('.').next(), Some("http" | "httpClient" | "$http"))
                    && (owner_name.contains('.') || owner_name == "$http"))
                    || self.service_of(&owner) == Some("$http"));

            if prop == "request" && known {
                let Some(cfg) = arg_expr(args, 0) else { return false };
                let mut d = Draft::new(Tpl::default(), "axios", Confidence::High, at);
                d.method = Some("GET".into());
                self.apply_config(&mut d, cfg);
                d.url = join(self.b.client_base(&owner).unwrap_or_default(), d.url);
                self.emit(d);
                return true;
            }

            // Generated API clients: `(e.client ?? D).delete({url: "/api/v1/books/{bookId}/file",
            // …})`; also `<obj>.request({url, method})` on any object.
            let cfg0 = arg_expr(args, 0).filter(|a| matches!(unwrap(a), Expression::ObjectExpression(_)));
            if let Some(cfg) = cfg0.filter(|_| HTTP_VERBS.contains(&prop) || prop == "request") {
                let url = object_prop(cfg, "url").and_then(|u| self.b.resolve(u));
                if let Some(u) = url.filter(|u| u.has_literal() && (known || looks_like_endpoint(&u.render()))) {
                    let mut d = Draft::new(u, "client-config", if known { Confidence::High } else { Confidence::Medium }, at);
                    self.apply_config(&mut d, cfg);
                    if prop != "request" {
                        d.method = Some(prop.to_ascii_uppercase());
                    } else if d.method.is_none() {
                        d.method = Some("GET".into());
                    }
                    d.url = match self.b.client_base(&owner) {
                        Some(base) => join(base, d.url),
                        // Generated SDKs resolve `url` against a base configured elsewhere
                        // (often at run time): keep the path under an unknown base.
                        None if !known && d.url.render().starts_with('/') => {
                            Tpl::hole("baseUrl").concat(d.url)
                        }
                        None => d.url,
                    };
                    self.emit(d);
                    return true;
                }
            }

            // `X.ajax({url, method|type, data})` / `X.ajax(url, {…})`: jQuery's request API on any
            // receiver (`t().ajax` through webpack interop, Zepto, Backbone.ajax).
            if prop == "ajax" && !known {
                let (cfg, url) = match arg_expr(args, 0) {
                    Some(a) if matches!(unwrap(a), Expression::ObjectExpression(_)) => (Some(a), None),
                    Some(a) => (arg_expr(args, 1), self.b.resolve(a)),
                    None => (None, None),
                };
                let has_url = url.as_ref().is_some_and(Tpl::has_literal)
                    || cfg.and_then(|c| object_prop(c, "url")).and_then(|u| self.b.resolve(u)).is_some_and(|u| u.has_literal());
                if has_url {
                    let mut d = Draft::new(url.unwrap_or_default(), "jquery", Confidence::Medium, at);
                    d.method = Some("GET".into());
                    if let Some(cfg) = cfg {
                        self.apply_config(&mut d, cfg);
                    }
                    self.emit(d);
                    return true;
                }
            }

            // Server routes as objects: Fastify `app.route({method, url})`, Hapi
            // `server.route({method, path})` (method may be a list).
            if prop == "route" {
                if let Some(cfg) = cfg0 {
                    let url = object_prop(cfg, "url").or_else(|| object_prop(cfg, "path")).and_then(|u| self.b.resolve(u));
                    let methods: Vec<String> = match object_prop(cfg, "method").map(unwrap) {
                        Some(Expression::ArrayExpression(arr)) => {
                            arr.elements.iter().filter_map(|e| e.as_expression().and_then(|m| self.method_of(m))).collect()
                        }
                        Some(m) => self.method_of(m).into_iter().collect(),
                        None => vec![],
                    };
                    if let Some(u) = url.filter(|u| u.has_literal() && u.render().starts_with('/')) {
                        if methods.is_empty() {
                            self.emit(Draft::new(u.clone(), "server-route", Confidence::Medium, at));
                        }
                        for m in methods {
                            let mut d = Draft::new(u.clone(), "server-route", Confidence::Medium, at);
                            d.method = Some(m);
                            self.emit(d);
                        }
                        return true;
                    }
                }
            }

            if HTTP_VERBS.contains(&prop) {
                let Some(url) = self.url_arg(args, 0) else { return false };
                let (source, conf) = if known {
                    ("axios", Confidence::High)
                } else if angular {
                    ("angular-http", Confidence::High)
                } else if looks_like_endpoint(&url.render()) {
                    ("wrapper", Confidence::Medium)
                } else {
                    return false; // Map.get(key), cache.get(id), …
                };
                let url = join(self.b.client_base(&owner).unwrap_or_default(), url);
                let mut d = Draft::new(url, source, conf, at);
                d.method = Some(prop.to_ascii_uppercase());
                let has_body = matches!(prop, "post" | "put" | "patch");
                // got/ky-style clients take options second (`{json, searchParams, headers}`);
                // axios and Angular take the payload second
                let options_second = !known && !angular && arg_expr(args, 1).is_some_and(request_options);
                if has_body && !options_second {
                    if let Some(data) = arg_expr(args, 1) {
                        let (keys, param) = self.keys_or_param(data);
                        d.body = keys;
                        d.body_param = param;
                    }
                }
                if let Some(cfg) = arg_expr(args, if has_body && !options_second { 2 } else { 1 }) {
                    if let Some(k) = self.param_key(cfg) {
                        d.opts_param = Some((k, OptsKind::Config));
                    } else {
                        for q in ["params", "searchParams", "query"] {
                            if let Some(p) = object_prop(cfg, q) {
                                let (keys, param) = self.keys_or_param(p);
                                d.query.extend(keys);
                                d.query_param = d.query_param.take().or(param);
                            }
                        }
                        if let Some(h) = object_prop(cfg, "headers") {
                            d.headers.extend(self.keys_of(h));
                        }
                        if options_second {
                            for b in ["json", "body", "form", "data"] {
                                if let Some(p) = object_prop(cfg, b) {
                                    let (keys, param) = self.keys_or_param(p);
                                    d.body.extend(keys);
                                    d.body_param = d.body_param.take().or(param);
                                }
                            }
                        }
                    }
                }
                // superagent-style chains on this call: `.set(…)`, `.query({…})`, `.send({…})`
                self.apply_extra(&mut d, self.requests.and_then(|r| r.by_call.get(&at)));
                self.emit(d);
                return true;
            }

            // xhr.open("POST", url)
            if prop == "open" && args.len() >= 2 && owner_name != "window" {
                let m0 = arg_expr(args, 0);
                let method = m0.and_then(|a| self.method_of(a));
                let method_param = m0.and_then(|a| self.param_key(a));
                if method.is_some() || method_param.is_some() {
                    let Some(url) = self.url_arg(args, 1) else { return false };
                    // with the method only a parameter, the URL's own text must have URL syntax (or
                    // the URL come whole from the caller): Node's `fs.open(file, flags)` is not a
                    // request, `xhr.open(method, src + "?key=" + k)` is
                    let url_syntax = |t: &Tpl| {
                        let r = t.render();
                        r.split(['{', '}']).step_by(2).any(|lit| lit.contains(['/', '?', '&', '=', ':', '.']))
                    };
                    if method.is_none() && url.has_literal() && !url.alternatives().iter().any(url_syntax) {
                        return false;
                    }
                    let mut d = Draft::new(url, "xhr", Confidence::High, at);
                    if let Some(m) = m0 {
                        self.set_method(&mut d, m); // literal, constant or parameter (with its default)
                    }
                    // what the same request object is sent: `xhr.send(…)`, `setRequestHeader`
                    self.apply_extra(&mut d, self.requests.and_then(|r| r.by_owner.get(&owner)));
                    self.emit(d);
                    return true;
                }
            }

            if prop == "sendBeacon" {
                let Some(url) = self.url_arg(args, 0) else { return false };
                let mut d = Draft::new(url, "beacon", Confidence::High, at);
                d.method = Some("POST".into());
                d.kind = EndpointKind::Beacon;
                if let Some(data) = arg_expr(args, 1) {
                    let (keys, param) = self.keys_or_param(data);
                    d.body = keys;
                    d.body_param = param;
                }
                self.emit(d);
                return true;
            }
        }

        // URL-building helpers: `ApiClient.getUrl("Environment/Drives")`, `buildUrl("users/"
        // + id)`, `apiUrl("/me")`. The function name says the argument is a URL, so a relative
        // path without any hole counts too. No method: the helper only builds the URL.
        let fname = match callee {
            Expression::StaticMemberExpression(m) => m.property.name.as_str(),
            Expression::Identifier(id) => id.name.as_str(),
            _ => "",
        };
        let lname = fname.to_ascii_lowercase();
        let builder = ["url", "uri", "endpoint"].iter().any(|w| lname.contains(w))
            && !["encode", "decode", "objecturl", "revoke", "parse", "valid"].iter().any(|w| lname.contains(w))
            && !lname.starts_with("is");
        // (A helper whose return value we can read is resolved where it is used instead.)
        if builder && !self.b.returns_url(&key) {
            if let Some(t) = self.url_arg(args, 0) {
                let r = t.render();
                if t.has_literal() && (looks_like_endpoint(&r) || relative_rest(&r, false)) {
                    self.emit(Draft::new(t, "url-builder", Confidence::Medium, at));
                    return true;
                }
            }
        }
        false
    }

    fn handle_new(&mut self, n: &NewExpression) -> bool {
        let path = self.b.path(unwrap(&n.callee)).map(|p| display(&p)).unwrap_or_default();
        let name = path.rsplit('.').next().unwrap_or("");
        // GraphQL clients: Apollo `new ApolloClient({uri})`, `new HttpLink({uri})`;
        // graphql-request `new GraphQLClient(url)`. Queries are POSTed by default.
        if matches!(name, "ApolloClient" | "HttpLink" | "BatchHttpLink" | "GraphQLClient") {
            let a0 = arg_expr(&n.arguments, 0);
            let u = match a0.map(unwrap) {
                Some(o @ Expression::ObjectExpression(_)) => object_prop(o, "uri").and_then(|u| self.b.resolve(u)),
                Some(e) if name == "GraphQLClient" => self.b.resolve(e),
                _ => None,
            };
            let Some(u) = u.filter(|u| u.has_literal()) else { return false };
            let mut d = Draft::new(u, "graphql-client", Confidence::High, n.span.start);
            d.method = Some("POST".into());
            self.emit(d);
            return true;
        }
        let (kind, source) = match name {
            "WebSocket" => (EndpointKind::Websocket, "websocket"),
            "EventSource" => (EndpointKind::Eventsource, "eventsource"),
            "Request" => (EndpointKind::Http, "fetch"),
            _ => return false,
        };
        // The Fetch API's `Request(url, init)` never takes a method first; `Request("GET", url)`
        // is another library's (superagent's) request object: method, then URL.
        let verb_first = name == "Request" && arg_expr(&n.arguments, 0).and_then(|a| self.method_of(a)).is_some();
        let Some(url) = self.url_arg(&n.arguments, usize::from(verb_first)) else { return false };
        let mut d = Draft::new(url, source, Confidence::High, n.span.start);
        d.kind = kind;
        if verb_first {
            if let Some(m) = arg_expr(&n.arguments, 0) {
                self.set_method(&mut d, m);
            }
        } else if name == "Request" {
            self.apply_fetch_opts(&mut d, arg_expr(&n.arguments, 1));
        } else if name == "EventSource" {
            d.method = Some("GET".into());
        }
        self.emit(d);
        true
    }

    /// SPA navigation: `router.push("/x")`, `this.$router.replace({path})`, `history.push`,
    /// `router.navigate(["/x"])`, `router.navigateByUrl("/x")`, `navigate("/x")`. Records the
    /// destination as a client route; true when the call is one.
    fn navigation(&mut self, call: &CallExpression) -> bool {
        let callee = unwrap(&call.callee);
        let (owner, method) = match callee {
            Expression::StaticMemberExpression(m) => (self.b.path(&m.object).map(|p| display(&p)).unwrap_or_default(), m.property.name.as_str()),
            Expression::Identifier(id) => (String::new(), id.name.as_str()),
            _ => return false,
        };
        let owner_last = owner.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let router_owner = ["router", "$router", "history", "navigation", "navigator", "$location", "location"].contains(&owner_last.as_str())
            && owner_last != "location"
            || owner_last.ends_with("router");
        let nav = match method {
            "push" | "replace" if router_owner => true,
            "navigate" | "navigateByUrl" | "transitionTo" | "replaceWith" if router_owner || owner.is_empty() => true,
            "path" if owner_last == "$location" => true, // AngularJS $location.path("/x")
            _ => false,
        };
        if !nav {
            return false;
        }
        let Some(a) = arg_expr(&call.arguments, 0) else { return false };
        let dest = match unwrap(a) {
            Expression::ObjectExpression(_) => object_prop(a, "pathname").or_else(|| object_prop(a, "path")).and_then(|v| self.b.resolve(v)),
            Expression::ArrayExpression(arr) => arr.elements.first().and_then(|e| e.as_expression()).and_then(|e| self.b.resolve(e)),
            e => self.b.resolve(e),
        };
        if let Some(r) = dest.filter(|t| t.has_literal()).map(|t| t.render()) {
            let r = r.split(['?', '#']).next().unwrap_or("").to_string();
            if r.starts_with('/') && !r.contains("://") {
                self.nav_routes.push(r);
            }
        }
        true
    }

    /// NestJS: `@Controller("users")` on the class, `@Get(":id")` / `@Post()` on its methods
    /// (server routes, like Express's `app.get`).
    fn nest_controller(&mut self, class: &Class) {
        let decorator_name = |d: &oxc_ast::ast::Decorator| -> Option<String> {
            match unwrap(&d.expression) {
                Expression::CallExpression(c) => self.b.path(unwrap(&c.callee)).map(|p| display(&p)),
                Expression::Identifier(id) => Some(id.name.to_string()),
                _ => None,
            }
        };
        let path_arg = |d: &oxc_ast::ast::Decorator| -> Option<String> {
            let Expression::CallExpression(c) = unwrap(&d.expression) else { return Some(String::new()) };
            match arg_expr(&c.arguments, 0) {
                None => Some(String::new()),
                Some(a) => {
                    let a = object_prop(a, "path").unwrap_or(a);
                    self.b.resolve(a).and_then(|t| t.as_literal())
                }
            }
        };
        let Some(prefix) = class
            .decorators
            .iter()
            .find(|d| decorator_name(d).is_some_and(|n| n == "Controller"))
            .and_then(|d| path_arg(d))
        else {
            return;
        };
        for el in &class.body.body {
            let ClassElement::MethodDefinition(m) = el else { continue };
            for d in &m.decorators {
                let Some(name) = decorator_name(d) else { continue };
                let method = match name.as_str() {
                    "Get" | "Post" | "Put" | "Delete" | "Patch" | "Options" | "Head" => Some(name.to_ascii_uppercase()),
                    "All" => None,
                    _ => continue,
                };
                let Some(path) = path_arg(d) else { continue };
                let mut url = String::from("/");
                for seg in [prefix.as_str(), path.as_str()] {
                    let seg = seg.trim_matches('/');
                    if !seg.is_empty() {
                        if !url.ends_with('/') {
                            url.push('/');
                        }
                        url.push_str(seg);
                    }
                }
                let mut dr = Draft::new(Tpl::lit(url), "nestjs", Confidence::High, d.span.start);
                dr.method = method;
                self.emit(dr);
            }
        }
    }

    fn sweep(&mut self, t: Tpl, at: u32) {
        if let Some(lit) = t.as_literal() {
            if is_script_ref(&lit) {
                self.scripts.push(ScriptRef { url: lit, source: ScriptSource::StringRef });
                return;
            }
        }
        // HTML built in JavaScript: `'<form action="/api/upload" method="post">'`,
        // `` `<a href="/projects/${id}">` ``. The URLs are in the attributes.
        let text = t.render();
        if text.contains('<') && text.contains('=') {
            let found = html_attr_urls(&text);
            if !found.is_empty() {
                for (url, method) in found {
                    let mut d = Draft::new(Tpl::lit(url), "html-attr", Confidence::Low, at);
                    if method.is_some() {
                        d.confidence = Confidence::Medium;
                    }
                    d.method = method;
                    self.emit(d);
                }
                return;
            }
        }
        if t.has_literal() && looks_like_endpoint(&t.render()) {
            self.emit(Draft::new(t, "string", Confidence::Low, at));
        }
    }
}

impl<'a> Visit<'a> for CallVisitor<'_, '_> {
    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        let key = it
            .id
            .as_ref()
            .map(|id| self.b.cx.binding_key(id))
            .or_else(|| self.pending_names.remove(&it.span.start));
        self.enter_fn(key, &it.params, it.span.start);
        // A function body is not part of the URL expression around it: strings in a callback
        // passed to a recognised call (`fetch(u).then(() => …)`, `$.get(u, function () { … })`)
        // are swept like any others.
        let outer = std::mem::take(&mut self.suppress);
        walk::walk_function(self, it, flags);
        self.suppress = outer;
        self.fn_stack.pop();
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let key = self.pending_names.remove(&it.span.start);
        self.enter_fn(key.clone(), &it.params, it.span.start);
        // `() => "/api/v2"`: the body is the function's value.
        let tag = key.filter(|_| it.expression);
        if let Some(k) = &tag {
            self.decl.push(k.clone());
        }
        let outer = std::mem::take(&mut self.suppress);
        walk::walk_arrow_function_expression(self, it);
        self.suppress = outer;
        if tag.is_some() {
            self.decl.pop();
        }
        self.fn_stack.pop();
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        let mut pushed = false;
        if let (Some(id), Some(init)) = (it.id.get_binding_identifier(), &it.init) {
            let key = self.b.cx.binding_key(id);
            self.name_function(&key, init, 0);
            self.decl.push(key);
            pushed = true;
        }
        walk::walk_variable_declarator(self, it);
        if pushed {
            self.decl.pop();
        }
    }

    fn visit_return_statement(&mut self, it: &oxc_ast::ast::ReturnStatement<'a>) {
        // `function base() { return "/api/v2" }`: the literal is the function's value.
        let key = self.fn_stack.last().and_then(|f| f.key.clone());
        if let Some(k) = &key {
            self.decl.push(k.clone());
        }
        walk::walk_return_statement(self, it);
        if key.is_some() {
            self.decl.pop();
        }
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        self.nest_controller(it);
        // Methods are keyed `Api#2.getUser`; `this.getUser(…)` and `api.getUser(…)`
        // (with `api = new Api()`) both resolve to that key.
        if let Some(class) = self.b.cx.modules.classes.get(&it.span.start).cloned() {
            for el in &it.body.body {
                match el {
                    ClassElement::MethodDefinition(m)
                        if !m.computed && m.kind == MethodDefinitionKind::Method =>
                    {
                        if let Some(name) = m.key.static_name() {
                            self.pending_names.insert(m.value.span.start, format!("{class}.{name}"));
                        }
                    }
                    ClassElement::PropertyDefinition(p) if !p.computed => {
                        if let (Some(name), Some(v)) = (p.key.static_name(), &p.value) {
                            self.name_function(&format!("{class}.{name}"), v, 0);
                        }
                    }
                    _ => {}
                }
            }
        }
        walk::walk_class(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        // `location.hash = "/x"` (hash routing): a client route.
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if m.property.name == "hash"
                && self.b.path(&m.object).map(|p| display(&p)).is_some_and(|p| p == "location" || p.ends_with(".location"))
            {
                if let Some(r) = self.b.resolve(&it.right).and_then(|t| t.as_literal()) {
                    let r = r.trim_start_matches('#').to_string();
                    if r.starts_with('/') {
                        self.nav_routes.push(r);
                    }
                }
                self.suppress += 1;
                walk::walk_assignment_expression(self, it);
                self.suppress -= 1;
                return;
            }
        }
        let mut key = None;
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if let Some(k) = self.b.cx.member_path(m) {
                self.name_function(&k, &it.right, 0);
                key = Some(k);
            }
        } else if let AssignmentTarget::AssignmentTargetIdentifier(id) = &it.left {
            key = Some(self.b.cx.ref_key(id));
        }
        if let Some(k) = &key {
            self.decl.push(k.clone());
        }
        walk::walk_assignment_expression(self, it);
        if key.is_some() {
            self.decl.pop();
        }
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if self.navigation(it) {
            // the destination is a client route: not swept as an endpoint
            self.suppress += 1;
            walk::walk_call_expression(self, it);
            self.suppress -= 1;
            return;
        }
        let before = self.out.len();
        self.b.track(true);
        let hit = self.handle_call(it);
        let used = self.b.track(false);
        if self.out.len() > before {
            self.consumed.extend(used);
        }
        self.suppress += hit as u32;
        walk::walk_call_expression(self, it);
        self.suppress -= hit as u32;
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let before = self.out.len();
        self.b.track(true);
        let hit = self.handle_new(it);
        let used = self.b.track(false);
        if self.out.len() > before {
            self.consumed.extend(used);
        }
        self.suppress += hit as u32;
        walk::walk_new_expression(self, it);
        self.suppress -= hit as u32;
    }

    fn visit_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        // Report a string concatenation once as a whole, not its fragments.
        let mut hit = false;
        if it.operator == BinaryOperator::Addition && self.suppress == 0 {
            if let Some(t) = self.b.cx.concat_of(it, 0) {
                hit = true;
                self.sweep(self.b.expand(&t), it.span.start);
            }
        }
        self.suppress += hit as u32;
        walk::walk_binary_expression(self, it);
        self.suppress -= hit as u32;
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        if self.suppress == 0 {
            let t = self.b.cx.template_of(it, 0);
            self.sweep(self.b.expand(&t), it.span.start);
        }
        self.suppress += 1;
        walk::walk_template_literal(self, it);
        self.suppress -= 1;
    }

    fn visit_computed_member_expression(&mut self, it: &ComputedMemberExpression<'a>) {
        // `{test: "https://a…", live: "https://b…"}[env] + "/keys"`: the expression around it knows
        // the value only as unknown, so the choices are swept on their own.
        if self.suppress > 0 && matches!(unwrap(&it.object), Expression::ObjectExpression(_)) {
            let outer = std::mem::take(&mut self.suppress);
            self.visit_expression(&it.object);
            self.suppress = outer;
            self.visit_expression(&it.expression);
            return;
        }
        walk::walk_computed_member_expression(self, it);
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        // import("./Admin-3f2a.js"): only fully constant targets can be fetched.
        if let Some(url) = self.b.resolve(&it.source).and_then(|t| t.as_literal()) {
            self.scripts.push(ScriptRef { url, source: ScriptSource::DynamicImport });
        }
        self.suppress += 1;
        walk::walk_import_expression(self, it);
        self.suppress -= 1;
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if self.suppress > 0 && is_script_ref(&it.value) {
            // e.g. the dependency list in __vitePreload(() => import(…), ["assets/a.js"])
            self.scripts.push(ScriptRef { url: it.value.to_string(), source: ScriptSource::StringRef });
        } else if self.suppress == 0 {
            self.sweep(Tpl::lit(it.value.as_str()), it.span.start);
        }
    }
}

static HTML_TAG: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"<([A-Za-z][A-Za-z0-9-]*)\b([^<>]*)>").unwrap());
static HTML_ATTR: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r#"(?i)(?:^|\s)([a-z][a-z0-9:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap()
});

/// URLs in the attributes of HTML written inside a JavaScript string, with the method the
/// markup implies: a form's `method` for `action`, the verb of `hx-post` and friends.
fn html_attr_urls(text: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for tag in HTML_TAG.captures_iter(text) {
        let name = tag[1].to_ascii_lowercase();
        let attrs: Vec<(String, String)> = HTML_ATTR
            .captures_iter(&tag[2])
            .map(|c| (c[1].to_ascii_lowercase(), c.get(2).or_else(|| c.get(3)).map_or("", |m| m.as_str()).trim().to_string()))
            .collect();
        let form_method = attrs.iter().find(|(k, _)| k == "method").map(|(_, v)| v.to_ascii_uppercase());
        for (k, v) in &attrs {
            if v.is_empty() || v.starts_with('#') || v.starts_with("javascript:") || v.starts_with("data:") || v.starts_with("mailto:") {
                continue;
            }
            let method = match k.as_str() {
                "action" | "formaction" if name == "form" || k == "formaction" => {
                    Some(form_method.clone().filter(|m| matches!(m.as_str(), "GET" | "POST")).unwrap_or_else(|| "GET".into()))
                }
                "hx-get" | "data-hx-get" => Some("GET".into()),
                "hx-post" | "data-hx-post" => Some("POST".into()),
                "hx-put" | "data-hx-put" => Some("PUT".into()),
                "hx-patch" | "data-hx-patch" => Some("PATCH".into()),
                "hx-delete" | "data-hx-delete" => Some("DELETE".into()),
                "href" | "src" | "action" | "formaction" | "poster" | "data-url" | "data-href" | "data-src" | "data-action" | "data-endpoint" => None,
                _ => continue,
            };
            // Without a method the attribute value passes the same shape and static-asset
            // filters as any other string (`<img src="/img/a.png">` is not an endpoint).
            if method.is_some() || (!is_script_ref(v) && (looks_like_endpoint(v) || relative_rest(v, false))) {
                out.push((v.clone(), method));
            }
        }
    }
    out
}

/// Attributes with optional quotes, for whole HTML documents (`<a href=/x>` is valid HTML).
static DOC_ATTR: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r#"(?i)(?:^|\s)([a-z][a-z0-9:_.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"#).unwrap()
});
/// Parts of a document whose text is not markup: script and style bodies, comments.
static NOT_MARKUP: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"(?is)<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>|<!--.*?-->").unwrap()
});
/// `<meta http-equiv="refresh" content="0; url=/next">`
static REFRESH_URL: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r#"(?i)^\s*\d*\s*[;,]?\s*url\s*=\s*['"]?([^'"\s]+)"#).unwrap());

/// Standard HTML character references and an encoded slash, as a browser reads an attribute.
pub(crate) fn decode_attr(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut rest = v;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let end = tail.find(';').filter(|&e| e <= 10);
        let decoded = end.and_then(|e| {
            let ent = &tail[1..e];
            let ch = match ent {
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "sol" => Some('/'),
                "colon" => Some(':'),
                "quest" => Some('?'),
                "equals" => Some('='),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            }?;
            Some((ch, e + 1))
        });
        match decoded {
            Some((ch, len)) => {
                out.push(ch);
                rest = &tail[len..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out.replace("%2f", "/").replace("%2F", "/").trim().to_string()
}

/// A static file by its extension (query and fragment removed): images, fonts, styles, scripts,
/// media, documents and archives are fetched, not called.
pub(crate) fn static_asset(lower_url: &str) -> bool {
    let path = lower_url.split(['?', '#']).next().unwrap_or("");
    let last = path.rsplit('/').next().unwrap_or("");
    let Some((_, ext)) = last.rsplit_once('.') else { return false };
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "gif" | "svg" | "webp" | "avif" | "ico" | "bmp" | "tif" | "tiff" | "css" | "js" | "mjs" | "map"
            | "woff" | "woff2" | "ttf" | "otf" | "eot" | "mp4" | "webm" | "mov" | "m4v" | "mp3" | "ogg" | "wav" | "m4a" | "pdf"
            | "zip" | "gz" | "tgz" | "rar" | "7z" | "dmg" | "exe" | "msi" | "apk" | "doc" | "docx" | "xls" | "xlsx" | "ppt"
            | "pptx" | "csv" | "txt" | "xml" | "rss" | "atom" | "vtt" | "srt"
    )
}

/// An absolute URL whose path says it is an API, not a page: `/api/`, `/graphql`, `/rest/`,
/// `/ajax/`, `/rpc`, `/oauth`, a version segment (`/v2/`), a `.json` resource.
fn api_like(lower_url: &str) -> bool {
    let after_scheme = lower_url.split_once("//").map_or(lower_url, |(_, r)| r);
    let path = after_scheme.split_once('/').map_or("", |(_, p)| p);
    let path = path.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').collect();
    segs.iter().any(|s| {
        matches!(*s, "api" | "apis" | "graphql" | "rest" | "ajax" | "rpc" | "oauth" | "oauth2" | "wp-json" | "services")
            || (s.len() >= 2 && s.len() <= 3 && s.starts_with('v') && s[1..].bytes().all(|b| b.is_ascii_digit()))
    }) || path.ends_with(".json")
}

/// The document with script and style bodies and comments blanked, at the same offsets.
pub(crate) fn markup_only(html: &str) -> String {
    let mut masked: Vec<u8> = html.as_bytes().to_vec();
    for m in NOT_MARKUP.find_iter(html) {
        for b in &mut masked[m.start()..m.end()] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    }
    String::from_utf8_lossy(&masked).into_owned()
}

/// Page links of an HTML document: `<a>` and `<area>` targets, frames, the canonical, alternate,
/// next and previous pages its head names, `data-*` attributes named for a link, and the hosts it
/// connects to early (`preconnect`, `dns-prefetch`). The absolute and relative links that
/// [`html_document_endpoints`] leaves out because they lead to pages are all here; what is already
/// an endpoint, static files, other schemes (`mailto:`, `javascript:`) and unfilled templates are
/// not.
pub fn html_document_links(html: &str, masked: &str, lines: &LineIndex) -> Vec<PageLink> {
    let mut out = Vec::new();
    for tag in HTML_TAG.captures_iter(masked) {
        let name = tag[1].to_ascii_lowercase();
        let slot = match name.as_str() {
            "a" | "area" | "link" => "href",
            "iframe" | "frame" => "src",
            _ => "",
        };
        let attrs = tag.get(2).unwrap();
        let mut target = None;
        let mut named = Vec::new();
        let mut rel = String::new();
        for c in DOC_ATTR.captures_iter(attrs.as_str()) {
            let Some(v) = c.get(2).or_else(|| c.get(3)).or_else(|| c.get(4)) else { continue };
            let key = c[1].to_ascii_lowercase();
            if key == slot && target.is_none() {
                target = Some((attrs.start() + v.start(), attrs.start() + v.end()));
            } else if key == "rel" {
                rel = v.as_str().to_ascii_lowercase();
            } else if key.starts_with("data-") && ["href", "url", "link"].iter().any(|w| key.contains(w)) {
                named.push((attrs.start() + v.start(), attrs.start() + v.end()));
            }
        }
        let mut source = LinkSource::Markup;
        if name == "link" {
            if rel.split_whitespace().any(|r| matches!(r, "preconnect" | "dns-prefetch")) {
                source = LinkSource::ResourceHint;
            } else if !rel.split_whitespace().any(|r| matches!(r, "canonical" | "alternate" | "next" | "prev" | "amphtml")) {
                target = None;
            }
        }
        // only an address says that a `data-*` value is a link
        named.retain(|&(s, e)| {
            let v = html[s..e].trim_start();
            (is_absolute(v) || v.starts_with("//")) && crate::filter::host_of(v).is_some() && !v.contains(',')
        });
        for (start, end) in target.into_iter().chain(named) {
            let url = decode_attr(&html[start..end]);
            let url = url.split('#').next().unwrap_or("").trim();
            let lower = url.to_ascii_lowercase();
            // a scheme is what precedes the first `:` before any `/`, `?`
            let scheme = lower.split(['/', '?']).next().and_then(|h| h.split_once(':')).map(|(s, _)| s);
            if url.is_empty()
                || !scheme.is_none_or(|s| matches!(s, "http" | "https"))
                || ["{{", "${", "<%", "[["].iter().any(|t| url.contains(t))
                || url.contains(char::is_whitespace)
                || static_asset(&lower)
                || is_script_ref(url)
            {
                continue;
            }
            out.push(PageLink { url: url.to_string(), source, location: lines.locate(start as u32) });
        }
    }
    out
}

/// Endpoints named by the markup of an HTML document (`source: "html-attribute"`): links, form
/// actions, `hx-*` requests, `data-*url*` attributes, `srcset`, a meta refresh. Script and style
/// bodies and comments are not markup. The same filters as for any string apply: static assets,
/// `mailto:`, `javascript:` and fragments are not endpoints. Without a method, only root-relative
/// paths (medium) and absolute URLs whose path says API (low) are kept; a form or `hx-*` verb gives
/// the method. Offsets are the document's own, for `lines`.
pub fn html_document_endpoints(html: &str, lines: &LineIndex) -> Vec<Endpoint> {
    let masked = markup_only(html);
    let mut out: Vec<Endpoint> = Vec::new();
    for tag in HTML_TAG.captures_iter(&masked) {
        let name = tag[1].to_ascii_lowercase();
        let attrs_m = tag.get(2).unwrap();
        // (name, decoded value, offset of the value)
        let attrs: Vec<(String, String, usize)> = DOC_ATTR
            .captures_iter(attrs_m.as_str())
            .filter_map(|c| {
                let v = c.get(2).or_else(|| c.get(3)).or_else(|| c.get(4))?;
                Some((c[1].to_ascii_lowercase(), decode_attr(&html[attrs_m.start() + v.start()..attrs_m.start() + v.end()]), attrs_m.start() + v.start()))
            })
            .collect();
        let get = |k: &str| attrs.iter().find(|(n, _, _)| n == k).map(|(_, v, _)| v.as_str());
        let form_method = get("method").map(str::to_ascii_uppercase);
        let refresh = name == "meta" && get("http-equiv").is_some_and(|h| h.eq_ignore_ascii_case("refresh"));
        for (k, v, at) in &attrs {
            let mut values: Vec<String> = Vec::new();
            let method: Option<String> = match k.as_str() {
                "action" | "formaction" if name == "form" || k == "formaction" => {
                    Some(form_method.clone().filter(|m| matches!(m.as_str(), "GET" | "POST")).unwrap_or_else(|| "GET".into()))
                }
                "hx-get" | "data-hx-get" => Some("GET".into()),
                "hx-post" | "data-hx-post" => Some("POST".into()),
                "hx-put" | "data-hx-put" => Some("PUT".into()),
                "hx-patch" | "data-hx-patch" => Some("PATCH".into()),
                "hx-delete" | "data-hx-delete" => Some("DELETE".into()),
                "href" | "src" | "action" | "formaction" | "poster" | "cite" | "background" => None,
                "srcset" | "data-srcset" => {
                    values = v.split(',').filter_map(|c| c.split_whitespace().next()).map(str::to_string).collect();
                    None
                }
                "content" if refresh => {
                    values = REFRESH_URL.captures(v).map(|c| c[1].to_string()).into_iter().collect();
                    None
                }
                d if d.starts_with("data-") && ["url", "href", "src", "endpoint", "action", "api", "link"].iter().any(|w| d.contains(w)) => None,
                _ => continue,
            };
            if values.is_empty() {
                values.push(v.clone());
            }
            for v in values {
                // the fragment names a place in the page, not another endpoint
                let v = v.split('#').next().unwrap_or("").to_string();
                let lower = v.to_ascii_lowercase();
                if v.is_empty() || ["javascript:", "data:", "mailto:", "tel:", "about:", "blob:", "sms:"].iter().any(|p| lower.starts_with(p)) {
                    continue;
                }
                let absolute = lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//");
                if method.is_none() {
                    // Measured on the real-world corpus (non-sealed, h3 labels): attribute links that
                    // are real endpoints are root-relative paths of the page's own site; relative
                    // strings were noise, and absolute links mostly lead to other sites' pages or
                    // assets. An absolute URL is kept only when its path says API.
                    if absolute && !api_like(&lower) {
                        continue;
                    }
                    if !absolute && !v.starts_with('/') {
                        continue;
                    }
                    if static_asset(&lower) || is_script_ref(&v) || !(looks_like_endpoint(&v) || relative_rest(&v, false)) {
                        continue;
                    }
                }
                let confidence = if method.is_some() || !absolute { Confidence::Medium } else { Confidence::Low };
                out.push(Endpoint {
                    method: method.clone(),
                    query_params: dedup(query_keys(&v)),
                    url: v,
                    kind: EndpointKind::Http,
                    source: "html-attribute".into(),
                    confidence,
                    body_params: vec![],
                    headers: vec![],
                    location: lines.locate(*at as u32),
                });
            }
        }
    }
    out
}

/// axios-style URL join: absolute paths win, otherwise exactly one slash between.
pub fn join(base: Tpl, path: Tpl) -> Tpl {
    let path_str = path.render();
    if base.0.is_empty() || is_absolute(&path_str) || path_str.starts_with("//") {
        return path;
    }
    if path.0.is_empty() {
        return base;
    }
    let mut base = base;
    let mut path = path;
    if let Some(Part::Lit(s)) = base.0.last_mut() {
        while s.ends_with('/') {
            s.pop();
        }
    }
    if let Some(Part::Lit(s)) = path.0.first_mut() {
        let trimmed = s.trim_start_matches('/').to_string();
        *s = trimmed;
    }
    base.push(Tpl::lit("/"));
    base.push(path);
    base
}

/// Literal defaults of a function's parameters (`(url, method = "PUT")` → `[None, Some("PUT")]`).
fn params_defaults(b: &Bindings, params: &FormalParameters) -> Vec<Option<String>> {
    params
        .items
        .iter()
        .map(|p| match &p.pattern.kind {
            BindingPatternKind::AssignmentPattern(a) => b.resolve(&a.right).and_then(|t| t.as_literal()),
            _ => None,
        })
        .collect()
}

fn dedup(mut v: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    v.retain(|x| seen.insert(x.clone()));
    v
}
