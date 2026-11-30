//! Pass 1: binding table, keyed by oxc symbol so every scope is kept apart.
//!
//! A key is trusted only while every write we see gives it the same value: a second
//! `var` with another value, a re-assignment or a compound assignment (`+=`) makes it
//! ambiguous, and it stays a hole in the output.

use std::collections::HashMap;

use oxc_ast::ast::{
    AssignmentExpression, AssignmentOperator, AssignmentTarget, CallExpression, Declaration,
    ExportDefaultDeclaration, ExportDefaultDeclarationKind, ExportNamedDeclaration, Expression,
    ImportDeclaration, ImportDeclarationSpecifier, ModuleExportName, ObjectPropertyKind, Program, Statement,
    VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_index::Idx;

use crate::filter::is_absolute;
use crate::modules::ModuleTable;
use crate::tpl::{Cx, Part, Tpl, arg_expr, display, unwrap};

const MAX_EXPAND_DEPTH: usize = 8;

pub struct Bindings<'s> {
    pub cx: Cx<'s>,
    /// Values for identifiers and dotted paths. `None` = ambiguous.
    values: HashMap<String, Option<Tpl>>,
    /// HTTP client instances (axios.create, `x.defaults.baseURL = …`) → base URL.
    clients: HashMap<String, Option<Tpl>>,
    /// Exports of webpack modules defined in other files.
    pub ext: &'s ModuleTable,
}

impl<'s> Bindings<'s> {
    pub fn collect(program: &Program, cx: Cx<'s>, ext: &'s ModuleTable) -> Self {
        let b = Bindings { cx, values: HashMap::new(), clients: HashMap::new(), ext };
        let mut c = Collector { b, news: Vec::new() };
        c.visit_program(program);
        // `const api = new Api()`: `api.x` means `Api.x`, if Api is a class of this file.
        let classes: std::collections::HashSet<&String> = c.b.cx.modules.classes.values().collect();
        for (key, class) in std::mem::take(&mut c.news) {
            let v = classes.contains(&class).then(|| Tpl::hole(class));
            Bindings::set(&mut c.b.values, key, v);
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

    /// Base URL of a known client, already expanded.
    pub fn client_base(&self, key: &str) -> Option<Tpl> {
        let c = self.canonical(key);
        if let Some(v) = self.clients.get(&c) {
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
            }
        }
        out
    }

    /// Resolve an expression fully: build the template, then expand holes.
    pub fn resolve(&self, e: &Expression) -> Option<Tpl> {
        self.cx.tpl_of(e, 0).map(|t| self.expand(&t))
    }

    fn set(map: &mut HashMap<String, Option<Tpl>>, key: String, v: Option<Tpl>) {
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

/// Option names that set an HTTP client's base URL.
const BASE_KEYS: [&str; 4] = ["baseURL", "baseUrl", "prefixUrl", "basePath"];

struct Collector<'s> {
    b: Bindings<'s>,
    /// `key = new X(…)`, resolved once all classes are known.
    news: Vec<(String, String)>,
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
        if let Expression::NewExpression(n) = unwrap(value) {
            if let Some(class) = self.b.cx.path_of(unwrap(&n.callee)) {
                self.news.push((key, class));
                return;
            }
        }
        self.bind_object(&key, value, 0);
        self.client_from_init(&key, value);
        let v = self.b.cx.tpl_of(value, 0);
        Bindings::set(&mut self.b.values, key, v);
    }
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
        walk::walk_call_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(id), Some(init)) = (it.id.get_binding_identifier(), &it.init) {
            let key = self.b.cx.binding_key(id);
            self.bind(key, init);
        }
        walk::walk_variable_declarator(self, it);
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

/// Static keys of an object literal (`{a, b: 1}` → `["a", "b"]`).
pub fn object_keys(e: &Expression) -> Vec<String> {
    let Expression::ObjectExpression(obj) = unwrap(e) else { return Vec::new() };
    obj.properties
        .iter()
        .filter_map(|p| match p {
            ObjectPropertyKind::ObjectProperty(p) if !p.computed => {
                p.key.static_name().map(|k| k.to_string())
            }
            _ => None,
        })
        .collect()
}
