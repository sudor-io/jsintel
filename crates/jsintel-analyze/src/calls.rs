//! Pass 2: HTTP call sites, wrapper functions and the string sweep.
//!
//! Wrapper functions: when an HTTP call inside a function builds its URL, method,
//! options or body from that function's *parameters*, we record a [`Summary`] for the
//! function. Calls to the function then substitute their real arguments. The caller
//! runs this visitor in rounds until no new summaries appear, so wrappers of wrappers
//! resolve too.

use std::collections::{HashMap, HashSet};

use jsintel_core::{Confidence, Endpoint, EndpointKind, ScriptRef, ScriptSource};
use oxc_ast::ast::{
    Argument, ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, BinaryExpression,
    BindingPatternKind,
    BinaryOperator, CallExpression, Class, ClassElement, Expression, FormalParameters, Function,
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
}

struct FnCtx {
    key: Option<String>,
    params: Vec<Option<String>>,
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
}

impl<'s, 'c> CallVisitor<'s, 'c> {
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
        let template_of = if d.source == "string" { None } else { self.record_summary(&d) };
        // An endpoint with no literal text at all (`fetch(e)`) tells us nothing.
        if !d.url.has_literal() {
            return;
        }
        let url = d.url.render();
        let mut query = query_keys(&url);
        query.extend(d.query);
        self.out.push(Endpoint {
            method: d.method,
            url,
            kind: d.kind,
            source: d.source,
            confidence: d.confidence,
            query_params: dedup(query),
            body_params: dedup(d.body),
            headers: dedup(d.headers),
            location: self.lines.locate(d.at),
        });
        if let Some(k) = template_of {
            self.templates.push((self.out.len() - 1, k));
        }
    }

    /// If the draft depends on parameters of an enclosing named function, store a
    /// summary for that function. Returns the function's key.
    fn record_summary(&mut self, d: &Draft) -> Option<String> {
        let mut used: Vec<&str> = d
            .url
            .0
            .iter()
            .filter_map(|p| match p {
                Part::Hole(k) => Some(k.as_str()),
                Part::Lit(_) => None,
            })
            .collect();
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
        } else if let Some(k) = self.param_key(e) {
            d.method_param = Some(k);
        } else if let Some(k) = self.prop_key(e) {
            d.method_prop = Some(k);
        }
    }

    /// Body/query keys, or the parameter they come from (`JSON.stringify(data)`).
    fn keys_or_param(&self, e: &Expression) -> (Vec<String>, Option<String>) {
        if let Some(k) = self.param_key(e) {
            return (vec![], Some(k));
        }
        if let Expression::CallExpression(c) = unwrap(e) {
            if let Some(a) = arg_expr(&c.arguments, 0) {
                if let Some(k) = self.param_key(a) {
                    return (vec![], Some(k));
                }
            }
        }
        (self.keys_of(e), None)
    }

    /// Keys of an object literal, `JSON.stringify({...})`, `new URLSearchParams({...})`,
    /// `new Headers({...})`, or an identifier bound to an object literal (not tracked yet).
    fn keys_of(&self, e: &Expression) -> Vec<String> {
        match unwrap(e) {
            Expression::ObjectExpression(_) => object_keys(e),
            Expression::CallExpression(c) => {
                if self.b.path(unwrap(&c.callee)).map(|p| display(&p)).as_deref()
                    == Some("JSON.stringify")
                {
                    arg_expr(&c.arguments, 0).map(|a| self.keys_of(a)).unwrap_or_default()
                } else {
                    vec![]
                }
            }
            Expression::NewExpression(n) => {
                arg_expr(&n.arguments, 0).map(|a| self.keys_of(a)).unwrap_or_default()
            }
            _ => vec![],
        }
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
        let mut url = Tpl::default();
        for p in &s.url.0 {
            match p {
                Part::Lit(l) => url.push(Tpl::lit(l.clone())),
                Part::Hole(k) => match s.params.iter().position(|p| p.as_deref() == Some(k)) {
                    Some(i) => url.push(match arg(i) {
                        Some(a) => self.b.resolve(a).unwrap_or_else(|| {
                            Tpl::hole(self.b.path(a).unwrap_or_else(|| display(k)))
                        }),
                        None => Tpl::hole(display(k)),
                    }),
                    None => url.push(Tpl::hole(k.clone())),
                },
            }
        }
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

    fn enter_fn(&mut self, key: Option<String>, params: &FormalParameters) {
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
        let params = params
            .items
            .iter()
            .map(|p| p.pattern.get_binding_identifier().map(|b| self.b.cx.binding_key(b)))
            .collect();
        self.fn_stack.push(FnCtx { key, params, props });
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
        arg_expr(args, i).and_then(|a| self.b.resolve(a))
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
                && matches!(owner_name.rsplit('.').next(), Some("http" | "httpClient" | "$http"))
                && (owner_name.contains('.') || owner_name == "$http");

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
                if has_body {
                    if let Some(data) = arg_expr(args, 1) {
                        let (keys, param) = self.keys_or_param(data);
                        d.body = keys;
                        d.body_param = param;
                    }
                }
                if let Some(cfg) = arg_expr(args, if has_body { 2 } else { 1 }) {
                    if let Some(k) = self.param_key(cfg) {
                        d.opts_param = Some((k, OptsKind::Config));
                    } else {
                        if let Some(p) = object_prop(cfg, "params") {
                            let (keys, param) = self.keys_or_param(p);
                            d.query.extend(keys);
                            d.query_param = param;
                        }
                        if let Some(h) = object_prop(cfg, "headers") {
                            d.headers.extend(self.keys_of(h));
                        }
                    }
                }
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
                    let mut d = Draft::new(url, "xhr", Confidence::High, at);
                    d.method = method;
                    d.method_param = method_param;
                    self.emit(d);
                    return true;
                }
            }

            if prop == "sendBeacon" {
                let Some(url) = self.url_arg(args, 0) else { return false };
                let mut d = Draft::new(url, "beacon", Confidence::High, at);
                d.method = Some("POST".into());
                d.kind = EndpointKind::Beacon;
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
        if builder {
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
        let (kind, source) = match name {
            "WebSocket" => (EndpointKind::Websocket, "websocket"),
            "EventSource" => (EndpointKind::Eventsource, "eventsource"),
            "Request" => (EndpointKind::Http, "fetch"),
            _ => return false,
        };
        let Some(url) = self.url_arg(&n.arguments, 0) else { return false };
        let mut d = Draft::new(url, source, Confidence::High, n.span.start);
        d.kind = kind;
        if name == "Request" {
            self.apply_fetch_opts(&mut d, arg_expr(&n.arguments, 1));
        } else if name == "EventSource" {
            d.method = Some("GET".into());
        }
        self.emit(d);
        true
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
        self.enter_fn(key, &it.params);
        walk::walk_function(self, it, flags);
        self.fn_stack.pop();
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let key = self.pending_names.remove(&it.span.start);
        self.enter_fn(key, &it.params);
        walk::walk_arrow_function_expression(self, it);
        self.fn_stack.pop();
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (it.id.get_binding_identifier(), &it.init) {
            let key = self.b.cx.binding_key(id);
            self.name_function(&key, init, 0);
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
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
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if let Some(k) = self.b.cx.member_path(m) {
                self.name_function(&k, &it.right, 0);
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let hit = self.handle_call(it);
        self.suppress += hit as u32;
        walk::walk_call_expression(self, it);
        self.suppress -= hit as u32;
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let hit = self.handle_new(it);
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
            if method.is_some() || looks_like_endpoint(v) || relative_rest(v, false) || v.starts_with('/') {
                out.push((v.clone(), method));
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

fn dedup(mut v: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    v.retain(|x| seen.insert(x.clone()));
    v
}
