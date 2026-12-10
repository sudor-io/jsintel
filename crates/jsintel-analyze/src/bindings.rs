//! Pass 1: binding table, keyed by oxc symbol so every scope is kept apart.
//!
//! A key is trusted only while every write we see gives it the same value: a second
//! `var` with another value, a re-assignment or a compound assignment (`+=`) makes it
//! ambiguous, and it stays a hole in the output.

use std::cell::RefCell;
use std::collections::HashMap;

use oxc_ast::ast::{
    ArrowFunctionExpression, AssignmentExpression, Class, ClassElement, MethodDefinitionKind, AssignmentOperator, AssignmentTarget, CallExpression, Declaration,
    ExportDefaultDeclaration, ExportDefaultDeclarationKind, ExportNamedDeclaration, Expression, FormalParameters,
    Function, ImportDeclaration, ImportDeclarationSpecifier, ModuleExportName, ObjectPropertyKind, Program,
    ReturnStatement, Statement, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_index::Idx;
use oxc_syntax::scope::ScopeFlags;

use crate::filter::is_absolute;
use crate::modules::ModuleTable;
use crate::tpl::{Cond, Const, Cx, Part, Tpl, Value, arg_expr, const_of, display, unwrap, url_resolve};

const MAX_EXPAND_DEPTH: usize = 8;

/// What a function returns, when that is a template: `function base() { return "/api/v2" }`,
/// `const url = (p) => API + p`. Several different `return`s become alternatives.
#[derive(Debug, Clone, PartialEq)]
pub struct FnReturn {
    /// Parameter keys by position (`None` for destructured parameters).
    params: Vec<Option<String>>,
    /// Literal-or-template defaults of the parameters (`p = "/x"`).
    defaults: Vec<Option<Tpl>>,
    ret: Tpl,
}

pub struct Bindings<'s> {
    pub cx: Cx<'s>,
    /// Values for identifiers and dotted paths. `None` = ambiguous.
    values: HashMap<String, Option<Tpl>>,
    /// Primitive constants (`const useBeta = true`, `!0`, `null`), for deciding conditions.
    /// `None` = written more than once with different values.
    consts: HashMap<String, Option<Const>>,
    /// Functions that return a template. `None` = ambiguous (re-declared differently).
    fns: HashMap<String, Option<FnReturn>>,
    /// HTTP client instances (axios.create, `x.defaults.baseURL = …`) → base URL.
    clients: HashMap<String, Option<Tpl>>,
    /// Exports of webpack modules defined in other files.
    pub ext: &'s ModuleTable,
    /// While `Some`: every binding key substituted by `expand` is recorded (see
    /// [`Bindings::track`]): the constants a resolved endpoint consumed.
    used: RefCell<Option<Vec<String>>>,
    /// AngularJS dependency-injection names by function key: `["$http", Service]`,
    /// `Service.$inject = ["$http"]` (minified code renames the parameters, not these).
    pub di: HashMap<String, Vec<String>>,
    /// The same for inline annotations, by function start offset: `["$http", function (t) {…}]`.
    pub di_at: HashMap<u32, Vec<String>>,
    /// Keys of objects bound to a name: `const body = {a, b}` → `body#3: [a, b]`; also what
    /// `form.append("k", …)` / `params.set("k", …)` add to a FormData / URLSearchParams / Headers.
    objects: HashMap<String, Vec<String>>,
    /// Names bound to a `new URLSearchParams(…)`: in a URL they are its query string.
    search_params: std::collections::HashSet<String>,
    /// Distinctive axios API members seen on a name (`P.AxiosError`, `const {CancelToken} = P`,
    /// `P.getAdapter = …`): property names survive minification, variable names do not.
    axios_members: HashMap<String, std::collections::BTreeSet<&'static str>>,
}

/// Members only axios's default export has (any two identify it).
const AXIOS_MEMBERS: &[&str] = &[
    "AxiosError", "AxiosHeaders", "CancelToken", "CanceledError", "isAxiosError", "isCancel", "getAdapter", "formToJSON",
    "mergeConfig", "toFormData", "HttpStatusCode", "Axios",
];

impl<'s> Bindings<'s> {
    pub fn collect(program: &Program, cx: Cx<'s>, ext: &'s ModuleTable) -> Self {
        let b = Bindings {
            cx,
            values: HashMap::new(),
            consts: HashMap::new(),
            fns: HashMap::new(),
            clients: HashMap::new(),
            ext,
            used: RefCell::new(None),
            di: HashMap::new(),
            di_at: HashMap::new(),
            objects: HashMap::new(),
            search_params: std::collections::HashSet::new(),
            axios_members: HashMap::new(),
        };
        let mut c = Collector { b, news: Vec::new(), returns: Vec::new(), pending: HashMap::new() };
        c.visit_program(program);
        // `const api = new Api()`: `api.x` means `Api.x`, if Api is a class of this file.
        let classes: std::collections::HashSet<&String> = c.b.cx.modules.classes.values().collect();
        for (key, class) in std::mem::take(&mut c.news) {
            let v = classes.contains(&class).then(|| Tpl::hole(class));
            Bindings::set(&mut c.b.values, key, v);
        }
        // A name with two or more axios-only members is axios itself (bundled, minified): a client
        // with no base URL, unless a base is known for it already.
        let axios: Vec<String> = c.b.axios_members.iter().filter(|(_, m)| m.len() >= 2).map(|(k, _)| k.clone()).collect();
        for k in axios {
            c.b.clients.entry(k).or_insert(Some(Tpl::default()));
        }
        c.b
    }

    pub fn path(&self, e: &Expression) -> Option<String> {
        self.cx.path_of(e)
    }

    fn alias_of(&self, k: &str) -> Option<&String> {
        match self.values.get(k) {
            Some(Some(Tpl(parts))) => match parts.as_slice() {
                [Part::Hole(next)] if next != k => Some(next),
                _ => None,
            },
            _ => None,
        }
    }

    /// Follow plain aliases, also for a prefix: `@1.client` → `i#7` after
    /// `t.client = i`; `api#3.getUser` → `Api#2.getUser` after `api = new Api()`.
    pub fn canonical(&self, key: &str) -> String {
        let mut k = key.to_string();
        'outer: for _ in 0..MAX_EXPAND_DEPTH {
            if let Some(next) = self.alias_of(&k) {
                k = next.clone();
                continue;
            }
            let mut end = k.len();
            while let Some(i) = k[..end].rfind('.') {
                if let Some(next) = self.alias_of(&k[..i]) {
                    k = format!("{next}{}", &k[i..]);
                    continue 'outer;
                }
                end = i;
            }
            break;
        }
        k
    }

    /// A client defined in this file (not through another module).
    pub fn is_local_client(&self, key: &str) -> bool {
        self.clients.contains_key(key)
    }

    pub fn is_client(&self, key: &str) -> bool {
        let c = self.canonical(key);
        self.clients.contains_key(&c) || self.ext.clients.contains_key(key) || self.ext.clients.contains_key(&c)
    }

    /// Base URL of a known client, already expanded. Using it consumes the client's binding (its
    /// `baseURL` literal is not reported again as a low-confidence string).
    pub fn client_base(&self, key: &str) -> Option<Tpl> {
        let c = self.canonical(key);
        if let Some(v) = self.clients.get(&c) {
            self.note_used(&c);
            return v.as_ref().map(|t| self.expand(t));
        }
        self.ext.clients.get(key).or_else(|| self.ext.clients.get(&c)).cloned()
    }

    /// Keys of everything bound, with their raw value.
    pub fn entries(&self) -> impl Iterator<Item = (&String, Option<&Tpl>)> {
        self.values.iter().map(|(k, v)| (k, v.as_ref()))
    }

    pub fn client_keys(&self) -> impl Iterator<Item = &String> {
        self.clients.keys()
    }

    /// Replace holes with bound values, recursively, with a depth and cycle guard.
    pub fn expand(&self, t: &Tpl) -> Tpl {
        let mut stack = Vec::new();
        self.expand_inner(t, &mut stack)
    }

    fn expand_inner(&self, t: &Tpl, stack: &mut Vec<String>) -> Tpl {
        let mut out = Tpl::default();
        for p in &t.0 {
            match p {
                Part::Lit(s) => out.push(Tpl::lit(s.clone())),
                Part::Hole(key) => match self.values.get(key).or_else(|| {
                    // `api.base` where `api = new Api()` and the constructor set `this.base`.
                    let c = self.canonical(key);
                    if c != *key { self.values.get(&c) } else { None }
                }) {
                    Some(Some(v)) if stack.len() < MAX_EXPAND_DEPTH && !stack.contains(key) => {
                        self.note_used(key);
                        stack.push(key.clone());
                        out.push(self.expand_inner(v, stack));
                        stack.pop();
                    }
                    // Exported by a module in another file (already expanded there).
                    None if key.starts_with('@') => match self.ext.values.get(key) {
                        Some(v) => out.push(v.clone()),
                        None => out.push(Tpl::hole(key.clone())),
                    },
                    _ => out.push(Tpl::hole(key.clone())),
                },
                Part::Choice(c) => match self.decide(&c.cond, stack) {
                    Some(true) => out.push(self.expand_inner(&c.then, stack)),
                    Some(false) => out.push(self.expand_inner(&c.other, stack)),
                    None => {
                        let (a, b) = (self.expand_inner(&c.then, stack), self.expand_inner(&c.other, stack));
                        out.push(if a == b { a } else { alt(vec![a, b]) });
                    }
                },
                Part::Alt(v) => out.push(alt(v.iter().map(|t| self.expand_inner(t, stack)).collect())),
                Part::Url(u) => {
                    let (path, base) = (self.expand_inner(&u.0, stack), self.expand_inner(&u.1, stack));
                    out.push(url_resolve(&path, &base));
                }
                Part::Call(c) => {
                    let canon = self.canonical(&c.callee);
                    let f = self.fns.get(&c.callee).or_else(|| self.fns.get(&canon));
                    match f {
                        Some(Some(f)) if stack.len() < MAX_EXPAND_DEPTH && !stack.contains(&c.callee) => {
                            self.note_used(&c.callee);
                            let mut subst = |h: &str| {
                                let i = f.params.iter().position(|p| p.as_deref() == Some(h))?;
                                c.args.get(i).cloned().or_else(|| f.defaults.get(i).cloned().flatten())
                            };
                            let body = f.ret.map_holes(&mut subst);
                            stack.push(c.callee.clone());
                            out.push(self.expand_inner(&body, stack));
                            stack.pop();
                        }
                        _ => out.push(Tpl::hole(format!("{}()", display(&c.callee)))),
                    }
                }
            }
        }
        out
    }

    /// Keys of the object bound to `key` (object literal, or FormData/URLSearchParams/Headers
    /// filled with `append`/`set`).
    pub fn object_keys_of(&self, key: &str) -> Option<&Vec<String>> {
        self.objects.get(key).or_else(|| self.objects.get(&self.canonical(key)))
    }

    /// Query keys a URL template gets from `URLSearchParams` it embeds (`"?" + params`).
    pub fn query_keys_in(&self, t: &Tpl) -> Vec<String> {
        t.holes()
            .into_iter()
            .filter(|h| self.search_params.contains(*h) || self.search_params.contains(&self.canonical(h)))
            .filter_map(|h| self.object_keys_of(h).cloned())
            .flatten()
            .collect()
    }

    /// True when `key` names a function whose return value is a template we know.
    pub fn returns_url(&self, key: &str) -> bool {
        matches!(self.fns.get(key).or_else(|| self.fns.get(&self.canonical(key))), Some(Some(_)))
    }

    fn note_used(&self, key: &str) {
        if let Some(v) = self.used.borrow_mut().as_mut() {
            v.push(key.to_string());
        }
    }

    /// Start (`true`) or stop recording the binding keys that expansions substitute; stopping
    /// returns them.
    pub fn track(&self, on: bool) -> Vec<String> {
        let mut u = self.used.borrow_mut();
        let old = u.take().unwrap_or_default();
        if on {
            *u = Some(Vec::new());
        }
        old
    }

    /// Decide a condition from constants (`Some(true/false)`), or `None` when it depends on
    /// something only known at run time.
    fn decide(&self, c: &Cond, stack: &mut Vec<String>) -> Option<bool> {
        match c {
            Cond::Truthy(v) => match self.eval(v, stack)? {
                Known::Const(c) => Some(c.truthy()),
                Known::NonEmptyString => Some(true),
            },
            Cond::Nullish(v) => match self.eval(v, stack)? {
                Known::Const(c) => Some(matches!(c, Const::Null | Const::Undefined)),
                Known::NonEmptyString => Some(false),
            },
            Cond::Eq { a, b, strict } => match (self.eval(a, stack)?, self.eval(b, stack)?) {
                (Known::Const(x), Known::Const(y)) => x.equals(&y, *strict),
                (Known::NonEmptyString, Known::Const(Const::Str(s))) | (Known::Const(Const::Str(s)), Known::NonEmptyString)
                    if s.is_empty() =>
                {
                    Some(false)
                }
                _ => None,
            },
            Cond::Not(c) => self.decide(c, stack).map(|b| !b),
            Cond::And(x, y) => match (self.decide(x, stack), self.decide(y, stack)) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            },
            Cond::Or(x, y) => match (self.decide(x, stack), self.decide(y, stack)) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            },
        }
    }

    fn eval(&self, v: &Value, stack: &mut Vec<String>) -> Option<Known> {
        match v {
            Value::Const(c) => Some(Known::Const(c.clone())),
            Value::Unknown => None,
            Value::TypeOf(v) => match self.eval(v, stack)? {
                Known::Const(c) => Some(Known::Const(Const::Str(c.type_name().into()))),
                Known::NonEmptyString => Some(Known::Const(Const::Str("string".into()))),
            },
            Value::Key(k) => {
                let canon = self.canonical(k);
                match self.consts.get(k).or_else(|| self.consts.get(&canon)) {
                    Some(Some(c)) => {
                        self.note_used(k);
                        return Some(Known::Const(c.clone()));
                    }
                    Some(None) => return None,
                    None => {}
                }
                if stack.len() >= MAX_EXPAND_DEPTH || stack.contains(k) {
                    return None;
                }
                let t = self.values.get(k).or_else(|| self.values.get(&canon))?.as_ref()?;
                self.note_used(k);
                stack.push(k.clone());
                let e = self.expand_inner(t, stack);
                stack.pop();
                known_string(&e)
            }
            Value::Str(t) => {
                let e = self.expand_inner(t, stack);
                known_string(&e)
            }
        }
    }

    /// Resolve an expression fully: build the template, then expand holes.
    pub fn resolve(&self, e: &Expression) -> Option<Tpl> {
        self.cx.tpl_of(e, 0).map(|t| self.expand(&t))
    }

    fn set<T: PartialEq>(map: &mut HashMap<String, Option<T>>, key: String, v: Option<T>) {
        match map.get_mut(&key) {
            None => {
                map.insert(key, v);
            }
            Some(old) => {
                if *old != v {
                    *old = None;
                }
            }
        }
    }
}

/// What evaluation knows about a value.
enum Known {
    Const(Const),
    /// A string with some non-empty literal text (truthy) whose exact value is not known.
    NonEmptyString,
}

fn known_string(t: &Tpl) -> Option<Known> {
    if t.has_alternatives() {
        return None;
    }
    match t.as_literal() {
        Some(s) => Some(Known::Const(Const::Str(s))),
        None if t.has_literal() => Some(Known::NonEmptyString),
        None => None,
    }
}

/// Alternatives, flattened (an alternative of alternatives is one list) and deduplicated.
fn alt(v: Vec<Tpl>) -> Tpl {
    let mut out: Vec<Tpl> = Vec::new();
    for t in v {
        match t.0.as_slice() {
            [Part::Alt(inner)] => {
                for x in inner {
                    if !out.contains(x) {
                        out.push(x.clone());
                    }
                }
            }
            _ => {
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
    }
    if out.len() == 1 { out.pop().unwrap() } else { Tpl(vec![Part::Alt(out)]) }
}

/// Option names that set an HTTP client's base URL.
const BASE_KEYS: [&str; 4] = ["baseURL", "baseUrl", "prefixUrl", "basePath"];

struct Collector<'s> {
    b: Bindings<'s>,
    /// `key = new X(…)`, resolved once all classes are known.
    news: Vec<(String, String)>,
    /// Functions being visited: (key, parameters, defaults, the templates their `return`s give
    /// or `None` once a `return` gives no template).
    returns: Vec<(Option<String>, Vec<Option<String>>, Vec<Option<Tpl>>, Option<Vec<Tpl>>)>,
    /// Function-expression start offset → the key it is bound to.
    pending: HashMap<u32, String>,
}

impl Collector<'_> {
    fn bind_object(&mut self, prefix: &str, e: &Expression, depth: u8) {
        let Expression::ObjectExpression(obj) = unwrap(e) else { return };
        if depth > 3 {
            return;
        }
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else { continue };
            if p.computed {
                continue;
            }
            let Some(key) = p.key.static_name() else { continue };
            let path = format!("{prefix}.{key}");
            if matches!(unwrap(&p.value), Expression::ObjectExpression(_)) {
                self.bind_object(&path, &p.value, depth + 1);
            } else if let f @ (Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)) = unwrap(&p.value) {
                self.pending.insert(f_span(f), path);
            } else {
                let v = self.b.cx.tpl_of(&p.value, 0);
                Bindings::set(&mut self.b.values, path, v);
            }
        }
    }

    /// `axios.create({ baseURL })` and friends → client base URL. Also client factories of
    /// generated SDKs, `D = wrap(createClient({ baseUrl: "/api/v2" }))`: any call (or a call
    /// wrapping a call) whose options object names a base URL makes the variable a client.
    fn client_from_init(&mut self, key: &str, init: &Expression) {
        let Expression::CallExpression(call) = unwrap(init) else { return };
        let mut base = None;
        let mut axios_key = false;
        let mut cur = call;
        for _ in 0..3 {
            match arg_expr(&cur.arguments, 0).map(unwrap) {
                Some(o @ Expression::ObjectExpression(_)) => {
                    let hit = BASE_KEYS.iter().find_map(|k| object_prop(o, k).map(|v| (*k, v)));
                    axios_key = hit.is_some_and(|(k, _)| k == "baseURL");
                    base = hit.and_then(|(_, v)| self.b.cx.tpl_of(v, 0));
                    break;
                }
                Some(Expression::CallExpression(inner)) => cur = inner,
                _ => break,
            }
        }
        // `axios.create(…)`, but also bundler interop forms like `a().create(…)` or
        // `(0, r.default).create(…)`, where the object isn't a plain path.
        let (create, axios) = match unwrap(&call.callee) {
            Expression::StaticMemberExpression(m) if m.property.name == "create" => {
                (true, self.b.cx.path_of(&m.object).map(|p| display(&p)).unwrap_or_default().to_ascii_lowercase().contains("axios"))
            }
            _ => (false, false),
        };
        if axios || (base.is_some() && (create || axios_key)) {
            Bindings::set(&mut self.b.clients, key.to_string(), Some(base.unwrap_or_default()));
        } else if let Some(b) = base.filter(|b| b.has_literal()) {
            // A generated SDK's absolute default (`https://demo.example.org`, the spec's
            // `servers` entry) is normally replaced at run time (`client.setConfig({baseUrl})`);
            // a relative one (`/api/v2`) holds on any origin.
            let r = b.render();
            let b = if is_absolute(&r) || r.starts_with("//") { Tpl::hole("baseUrl") } else { b };
            Bindings::set(&mut self.b.clients, key.to_string(), Some(b));
        }
    }

    /// webpack 5 ESM exports: `n.d(t, {getUser: () => u, base: function() { return b }})`
    /// and webpack 4's `n.d(t, "a", function() { return u })`.
    fn esm_exports(&mut self, call: &CallExpression) {
        let Expression::StaticMemberExpression(m) = unwrap(&call.callee) else { return };
        if m.property.name != "d" {
            return;
        }
        let Expression::Identifier(req) = unwrap(&m.object) else { return };
        if !self.b.cx.modules.require.contains(&self.b.cx.ref_key(req)) {
            return;
        }
        let Some(module) = arg_expr(&call.arguments, 0).and_then(|t| self.b.cx.path_of(t)) else { return };
        if !module.starts_with('@') {
            return;
        }
        let mut pairs: Vec<(String, &Expression)> = Vec::new();
        match (arg_expr(&call.arguments, 1).map(unwrap), arg_expr(&call.arguments, 2)) {
            (Some(Expression::ObjectExpression(obj)), _) => {
                for p in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = p {
                        if let (false, Some(name), Some(v)) = (p.computed, p.key.static_name(), getter_value(&p.value)) {
                            pairs.push((name.to_string(), v));
                        }
                    }
                }
            }
            (Some(Expression::StringLiteral(name)), Some(getter)) => {
                if let Some(v) = getter_value(getter) {
                    pairs.push((name.value.to_string(), v));
                }
            }
            _ => {}
        }
        for (name, v) in pairs {
            self.bind(format!("{module}.{name}"), v);
        }
    }

    fn bind(&mut self, key: String, value: &Expression) {
        match unwrap(value) {
            Expression::ObjectExpression(_) => {
                self.b.objects.entry(key.clone()).or_default().extend(object_keys(value));
            }
            // `new URLSearchParams({a, b})`, `new Headers({...})`, `new FormData()` (filled later)
            Expression::NewExpression(n) => {
                let name = self.b.cx.path_of(unwrap(&n.callee)).map(|p| display(&p)).unwrap_or_default();
                if matches!(name.as_str(), "FormData" | "URLSearchParams" | "Headers") {
                    let keys = arg_expr(&n.arguments, 0).map(object_keys).unwrap_or_default();
                    self.b.objects.entry(key.clone()).or_default().extend(keys);
                    if name == "URLSearchParams" {
                        self.b.search_params.insert(key.clone());
                    }
                }
            }
            _ => {}
        }
        if let Expression::NewExpression(n) = unwrap(value) {
            if let Some(class) = self.b.cx.path_of(unwrap(&n.callee)) {
                if matches!(class.as_str(), "URL" | "window.URL" | "globalThis.URL" | "self.URL") {
                    // `const u = new URL(p, base)`: `u`, `u.href` and `u.toString()` are the URL.
                    let v = self.b.cx.tpl_of(value, 0);
                    Bindings::set(&mut self.b.values, format!("{key}.href"), Some(Tpl::hole(key.clone())));
                    Bindings::set(&mut self.b.values, key, v);
                    return;
                }
                self.news.push((key, class));
                return;
            }
        }
        if let f @ (Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)) = unwrap(value) {
            // the function's own key, for calls through this name
            self.pending.insert(f_span(f), key.clone());
        }
        self.bind_object(&key, value, 0);
        self.client_from_init(&key, value);
        Bindings::set(&mut self.b.consts, key.clone(), const_of(value));
        let v = self.b.cx.tpl_of(value, 0);
        Bindings::set(&mut self.b.values, key, v);
    }

    /// A `return` of the innermost function: its template, or `None` for the whole function
    /// when the value is not string-like.
    fn returned(&mut self, e: Option<&Expression>) {
        let t = e.and_then(|e| self.b.cx.tpl_of(e, 0));
        if let Some((_, _, _, rets)) = self.returns.last_mut() {
            match (t, rets.as_mut()) {
                (Some(t), Some(v)) => v.push(t),
                _ => *rets = None,
            }
        }
    }

    fn note_member(&mut self, key: &str, name: &str) {
        if let Some(m) = AXIOS_MEMBERS.iter().find(|m| **m == name) {
            self.b.axios_members.entry(key.to_string()).or_default().insert(m);
        }
    }

    fn enter_fn(&mut self, key: Option<String>, params: &FormalParameters) {
        let mut keys = Vec::new();
        let mut defaults = Vec::new();
        for p in &params.items {
            keys.push(p.pattern.get_binding_identifier().map(|b| self.b.cx.binding_key(b)));
            defaults.push(match &p.pattern.kind {
                oxc_ast::ast::BindingPatternKind::AssignmentPattern(a) => self.b.cx.tpl_of(&a.right, 0),
                _ => None,
            });
        }
        self.returns.push((key, keys, defaults, Some(Vec::new())));
    }

    fn leave_fn(&mut self) {
        let Some((Some(key), params, defaults, Some(mut rets))) = self.returns.pop() else { return };
        rets.dedup();
        let ret = match rets.len() {
            0 => return,
            1 => rets.pop().unwrap(),
            2..=4 => Tpl(vec![Part::Alt(rets)]),
            _ => return,
        };
        if !ret.has_literal() && ret.holes().iter().all(|h| params.iter().any(|p| p.as_deref() == Some(*h))) {
            return; // `(x) => x`: an identity function names no URL
        }
        Bindings::set(&mut self.b.fns, key, Some(FnReturn { params, defaults, ret }));
    }
}

fn f_span(e: &Expression) -> u32 {
    use oxc_span::GetSpan;
    e.span().start
}

/// What a getter returns: `() => u`, `function() { return u }`.
fn getter_value<'b, 'a>(e: &'b Expression<'a>) -> Option<&'b Expression<'a>> {
    let (body, is_expr) = match unwrap(e) {
        Expression::ArrowFunctionExpression(f) if f.params.items.is_empty() => (&f.body, f.expression),
        Expression::FunctionExpression(f) if f.params.items.is_empty() => (f.body.as_ref()?, false),
        _ => return None,
    };
    match body.statements.as_slice() {
        [Statement::ExpressionStatement(s)] if is_expr => Some(&s.expression),
        [Statement::ReturnStatement(r)] => r.argument.as_ref(),
        _ => None,
    }
}

impl<'a> Visit<'a> for Collector<'_> {
    /// `import {b as c} from "./chunk-X.js"`: `c` is export `b` of module `esm:chunk-X_js`,
    /// resolved through that file's exports (second pass).
    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        if let (Some(id), Some(specs)) = (crate::modules::esm_id(&it.source.value), &it.specifiers) {
            for spec in specs {
                let (local, target) = match spec {
                    ImportDeclarationSpecifier::ImportSpecifier(s) => (&s.local, format!("@{id}.{}", s.imported.name())),
                    ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => (&s.local, format!("@{id}.default")),
                    ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => (&s.local, format!("@{id}")),
                };
                let key = self.b.cx.binding_key(local);
                Bindings::set(&mut self.b.values, key, Some(Tpl::hole(target)));
            }
        }
        walk::walk_import_declaration(self, it);
    }

    /// `export {a as b}`, `export {a as b} from "./x.js"`, `export const f = …`,
    /// `export function f() {}`: `@<this module>.b` is an alias of what it names.
    fn visit_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        if let Some(me) = self.b.cx.modules.esm_self.clone() {
            let from = it.source.as_ref().and_then(|s| crate::modules::esm_id(&s.value));
            for sp in &it.specifiers {
                let target = match (&from, &sp.local) {
                    (Some(f), l) => Some(format!("@{f}.{}", l.name())),
                    (None, ModuleExportName::IdentifierReference(r)) => Some(self.b.cx.ref_key(r)),
                    _ => None,
                };
                if let Some(t) = target {
                    Bindings::set(&mut self.b.values, format!("@{me}.{}", sp.exported.name()), Some(Tpl::hole(t)));
                }
            }
            let mut declared = Vec::new();
            match &it.declaration {
                Some(Declaration::VariableDeclaration(v)) => {
                    for d in &v.declarations {
                        if let Some(id) = d.id.get_binding_identifier() {
                            declared.push((id.name.to_string(), self.b.cx.binding_key(id)));
                        }
                    }
                }
                Some(Declaration::FunctionDeclaration(f)) => {
                    if let Some(id) = &f.id {
                        declared.push((id.name.to_string(), self.b.cx.binding_key(id)));
                    }
                }
                Some(Declaration::ClassDeclaration(c)) => {
                    if let Some(id) = &c.id {
                        declared.push((id.name.to_string(), self.b.cx.binding_key(id)));
                    }
                }
                _ => {}
            }
            for (name, key) in declared {
                Bindings::set(&mut self.b.values, format!("@{me}.{name}"), Some(Tpl::hole(key)));
            }
        }
        walk::walk_export_named_declaration(self, it);
    }

    /// `export default api` / `export default axios.create({baseURL})` / `export default
    /// function request(…) {}`.
    fn visit_export_default_declaration(&mut self, it: &ExportDefaultDeclaration<'a>) {
        if let Some(me) = self.b.cx.modules.esm_self.clone() {
            let key = format!("@{me}.default");
            match &it.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    if let Some(id) = &f.id {
                        let k = self.b.cx.binding_key(id);
                        Bindings::set(&mut self.b.values, key, Some(Tpl::hole(k)));
                    }
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    if let Some(id) = &c.id {
                        let k = self.b.cx.binding_key(id);
                        Bindings::set(&mut self.b.values, key, Some(Tpl::hole(k)));
                    }
                }
                other => {
                    if let Some(e) = other.as_expression() {
                        self.bind(key, e);
                    }
                }
            }
        }
        walk::walk_export_default_declaration(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        self.esm_exports(it);
        // `form.append("parent", p)`, `params.set("q", q)`, `headers.append("X-Id", id)`
        if let Expression::StaticMemberExpression(m) = unwrap(&it.callee) {
            if matches!(m.property.name.as_str(), "append" | "set") {
                if let (Some(k), Some(Expression::StringLiteral(name))) =
                    (self.b.cx.path_of(&m.object), arg_expr(&it.arguments, 0).map(unwrap))
                {
                    if self.b.objects.contains_key(&k) {
                        let v = self.b.objects.entry(k).or_default();
                        if !v.contains(&name.value.to_string()) {
                            v.push(name.value.to_string());
                        }
                    }
                }
            }
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (it.id.get_binding_identifier(), &it.init) {
            let key = self.b.cx.binding_key(id);
            self.bind(key, init);
        }
        // `const {Axios, AxiosError, CancelToken} = P`
        if let (oxc_ast::ast::BindingPatternKind::ObjectPattern(obj), Some(init)) = (&it.id.kind, &it.init) {
            if let Some(k) = self.b.cx.path_of(unwrap(init)) {
                for prop in &obj.properties {
                    if let Some(name) = prop.key.static_name() {
                        self.note_member(&k, &name);
                    }
                }
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_static_member_expression(&mut self, it: &oxc_ast::ast::StaticMemberExpression<'a>) {
        if AXIOS_MEMBERS.contains(&it.property.name.as_str()) {
            if let Some(k) = self.b.cx.path_of(&it.object) {
                self.note_member(&k, &it.property.name);
            }
        }
        walk::walk_static_member_expression(self, it);
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        let key = it.id.as_ref().map(|id| self.b.cx.binding_key(id)).or_else(|| self.pending.remove(&it.span.start));
        self.enter_fn(key, &it.params);
        walk::walk_function(self, it, flags);
        self.leave_fn();
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let key = self.pending.remove(&it.span.start);
        self.enter_fn(key, &it.params);
        if it.expression {
            // `(p) => API + p`: the body is the returned expression.
            if let Some(Statement::ExpressionStatement(e)) = it.body.statements.first() {
                self.returned(Some(&e.expression));
            }
        }
        walk::walk_arrow_function_expression(self, it);
        self.leave_fn();
    }

    fn visit_array_expression(&mut self, it: &oxc_ast::ast::ArrayExpression<'a>) {
        // AngularJS inline annotation: `["$http", "$q", function (a, b) {…}]` or `[…, Service]`.
        if let Some((last, names)) = it.elements.split_last() {
            let names: Option<Vec<String>> = names
                .iter()
                .map(|e| match e.as_expression().map(unwrap) {
                    Some(Expression::StringLiteral(s)) => Some(s.value.to_string()),
                    _ => None,
                })
                .collect();
            if let (Some(names), Some(last)) = (names.filter(|n| n.iter().any(|x| x.starts_with('$'))), last.as_expression()) {
                match unwrap(last) {
                    f @ (Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)) => {
                        self.b.di_at.insert(f_span(f), names);
                    }
                    e => {
                        if let Some(k) = self.b.cx.path_of(e) {
                            self.b.di.insert(k, names);
                        }
                    }
                }
            }
        }
        walk::walk_array_expression(self, it);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        // Methods are keyed `Api#2.url`, as in the call pass (`this.url(…)`, `api.url(…)`).
        if let Some(class) = self.b.cx.modules.classes.get(&it.span.start).cloned() {
            for el in &it.body.body {
                if let ClassElement::MethodDefinition(m) = el {
                    if !m.computed && m.kind == MethodDefinitionKind::Method {
                        if let Some(name) = m.key.static_name() {
                            self.pending.insert(m.value.span.start, format!("{class}.{name}"));
                        }
                    }
                }
            }
        }
        walk::walk_class(self, it);
    }

    fn visit_return_statement(&mut self, it: &ReturnStatement<'a>) {
        self.returned(it.argument.as_ref());
        walk::walk_return_statement(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let key = match &it.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let sym = id.reference_id.get().and_then(|r| self.b.cx.scoping.get_reference(r).symbol_id());
                Some(match sym {
                    Some(s) => format!("{}#{}", id.name, s.index()),
                    None => id.name.to_string(),
                })
            }
            AssignmentTarget::StaticMemberExpression(m) => self.b.cx.member_path(m),
            _ => None,
        };
        // `P.getAdapter = …`, `P.AxiosError = …`
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if AXIOS_MEMBERS.contains(&m.property.name.as_str()) {
                if let Some(k) = self.b.cx.path_of(&m.object) {
                    self.note_member(&k, &m.property.name);
                }
            }
        }
        // `Service.$inject = ["$http"]`
        if let (AssignmentTarget::StaticMemberExpression(m), Expression::ArrayExpression(arr)) = (&it.left, unwrap(&it.right)) {
            if m.property.name == "$inject" {
                let names: Vec<String> = arr
                    .elements
                    .iter()
                    .filter_map(|e| match e.as_expression().map(unwrap) {
                        Some(Expression::StringLiteral(s)) => Some(s.value.to_string()),
                        _ => None,
                    })
                    .collect();
                if let Some(k) = self.b.cx.path_of(&m.object) {
                    self.b.di.insert(k, names);
                }
            }
        }
        if let Some(key) = key {
            if it.operator == AssignmentOperator::Assign {
                if let Some(owner) = key.strip_suffix(".defaults.baseURL") {
                    let v = self.b.cx.tpl_of(&it.right, 0);
                    Bindings::set(&mut self.b.clients, owner.to_string(), v);
                }
                self.bind(key, &it.right);
            } else {
                // `x += "/more"`: we don't track flow, so the name becomes ambiguous.
                Bindings::set(&mut self.b.values, key, None);
            }
        }
        walk::walk_assignment_expression(self, it);
    }
}

/// Value of a static key in an object literal.
pub fn object_prop<'b, 'a>(e: &'b Expression<'a>, key: &str) -> Option<&'b Expression<'a>> {
    let Expression::ObjectExpression(obj) = unwrap(e) else { return None };
    obj.properties.iter().find_map(|p| match p {
        ObjectPropertyKind::ObjectProperty(p)
            if !p.computed && p.key.static_name().as_deref() == Some(key) =>
        {
            Some(&p.value)
        }
        _ => None,
    })
}

/// Static keys of an object literal (`{a, b: 1}` → `["a", "b"]`); nested object literals give
/// dotted leaf paths, as a JSON body carries them (`{p: {c: 1}}` → `["p.c"]`, four levels at most).
pub fn object_keys(e: &Expression) -> Vec<String> {
    let mut out = Vec::new();
    leaf_keys(e, "", 0, &mut out);
    out
}

fn leaf_keys(e: &Expression, prefix: &str, depth: u8, out: &mut Vec<String>) {
    let Expression::ObjectExpression(obj) = unwrap(e) else { return };
    for p in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = p else { continue };
        if p.computed {
            continue;
        }
        let Some(k) = p.key.static_name() else { continue };
        let path = if prefix.is_empty() { k.to_string() } else { format!("{prefix}.{k}") };
        let nested = match unwrap(&p.value) {
            Expression::ObjectExpression(inner) => {
                depth < 3 && inner.properties.iter().any(|q| matches!(q, ObjectPropertyKind::ObjectProperty(q) if !q.computed && q.key.static_name().is_some()))
            }
            _ => false,
        };
        if nested {
            leaf_keys(&p.value, &path, depth + 1, out);
        } else {
            out.push(path);
        }
    }
}
