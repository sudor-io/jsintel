//! Webpack module structure, so code in one module can be linked to another.
//!
//! A webpack chunk is an object of module factories:
//! `{60: function(e, t, n) { … }}` (webpack 4: `module, exports, require`;
//! webpack 5 is the same with arrows). Inside a factory:
//!
//! - `n(12)` is "module 12", `var r = n(12)` makes `r` an alias for it;
//! - `t.getUser = …`, `e.exports = …` and `n.d(t, {getUser: () => u})` are exports.
//!
//! Every such reference gets the key `@12` (`@12.getUser`, …). Keys are global for one
//! build, so exports found in one file can be used to resolve calls in another (see
//! [`ModuleTable`]).
//!
//! The same pre-pass records classes: `this` inside a class method gets the class key
//! (`Api#4`), so `this.request(…)` and `this.base` link to the class's own members.

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    Argument, ArrayExpressionElement, BindingIdentifier, CallExpression, Class, ExportDefaultDeclaration,
    ExportNamedDeclaration, Expression, FormalParameters, Function, ImportDeclaration, MethodDefinition,
    ObjectExpression, ObjectPropertyKind, PropertyKey, ThisExpression, VariableDeclarator,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::Scoping;
use oxc_syntax::scope::ScopeFlags;

use crate::calls::Summary;
use crate::tpl::{Part, Tpl, unwrap};

#[derive(Default)]
pub struct ModuleMap {
    /// Keys (`n#7`) of factory `require` parameters.
    pub require: HashSet<String>,
    /// Factory `exports` parameter key → module id.
    pub exports: HashMap<String, String>,
    /// Factory `module` parameter key → module id.
    pub module: HashMap<String, String>,
    /// `var r = n(12)` → `r#9` → "12".
    pub aliases: HashMap<String, String>,
    /// Module ids defined in this file.
    pub defined: HashSet<String>,
    /// Module ids required in this file.
    pub required: HashSet<String>,
    /// Class start offset → class key (`Api#4`).
    pub classes: HashMap<u32, String>,
    /// `this` start offset → key of the class whose method it is in.
    pub this_class: HashMap<u32, String>,
    /// The file has ES-module `export`s; set with its own module id (`esm:chunk-X_js`).
    pub has_esm_exports: bool,
    pub esm_self: Option<String>,
}

/// Module id of an ES-module file, from an import specifier or the file's own name:
/// `./chunk-X.js`, `/assets/chunk-X.js?v=1`, `https://h/assets/chunk-X.js` → `esm:chunk-X_js`.
/// Bare package imports (`vue`, `@scope/pkg`) are not files of this build: `None`.
pub fn esm_id(spec: &str) -> Option<String> {
    let s = spec.trim();
    let file_like = s.starts_with("./") || s.starts_with("../") || s.starts_with('/') || s.contains("://");
    file_like.then(|| esm_file_id(s)).flatten()
}

/// Module id of a file by its name (any path or URL).
pub fn esm_file_id(file: &str) -> Option<String> {
    let path = file.split(['?', '#']).next().unwrap_or(file);
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    (!base.is_empty()).then(|| format!("esm:{}", base.replace('.', "_")))
}

impl ModuleMap {
    pub fn scan(program: &oxc_ast::ast::Program, scoping: &Scoping) -> Self {
        let mut s = Scan {
            scoping,
            m: ModuleMap::default(),
            class_stack: Vec::new(),
            method_next: false,
            class_names: HashMap::new(),
        };
        s.visit_program(program);
        s.m
    }

    /// Modules this file uses but doesn't define.
    pub fn needs(&self) -> Vec<String> {
        let mut v: Vec<String> = self.required.difference(&self.defined).cloned().collect();
        v.sort();
        v
    }

    /// `n(12)` with `n` a require parameter → "12".
    pub fn required_id(&self, call: &CallExpression, scoping: &Scoping) -> Option<String> {
        let Expression::Identifier(id) = unwrap(&call.callee) else { return None };
        if call.arguments.len() != 1 || !self.require.contains(&ref_key(id, scoping)) {
            return None;
        }
        literal_id(call.arguments[0].as_expression()?)
    }
}

fn ref_key(id: &oxc_ast::ast::IdentifierReference, scoping: &Scoping) -> String {
    use oxc_index::Idx;
    let sym = id.reference_id.get().and_then(|r| scoping.get_reference(r).symbol_id());
    match sym {
        Some(s) => format!("{}#{}", id.name, s.index()),
        None => id.name.to_string(),
    }
}

fn binding_key(b: &BindingIdentifier) -> String {
    use oxc_index::Idx;
    match b.symbol_id.get() {
        Some(s) => format!("{}#{}", b.name, s.index()),
        None => b.name.to_string(),
    }
}

fn literal_id(e: &Expression) -> Option<String> {
    match unwrap(e) {
        Expression::NumericLiteral(n) if n.value.fract() == 0.0 && n.value >= 0.0 => {
            Some(format!("{}", n.value as u64))
        }
        Expression::StringLiteral(s) if !s.value.is_empty() && s.value.len() < 256 => {
            Some(s.value.to_string())
        }
        _ => None,
    }
}

fn factory_params<'b, 'a>(e: &'b Expression<'a>) -> Option<&'b FormalParameters<'a>> {
    let p = match unwrap(e) {
        Expression::FunctionExpression(f) => &f.params,
        Expression::ArrowFunctionExpression(f) => &f.params,
        _ => return None,
    };
    (p.items.len() <= 3 && p.rest.is_none()).then_some(p)
}

struct Scan<'s> {
    scoping: &'s Scoping,
    m: ModuleMap,
    /// Enclosing classes; `None` for a plain function, which has its own `this`.
    class_stack: Vec<Option<String>>,
    /// The next function is a class method (keeps the class's `this`).
    method_next: bool,
    /// `const Api = class { … }`: class start offset → name.
    class_names: HashMap<u32, String>,
}

impl Scan<'_> {
    fn register(&mut self, id: String, params: &FormalParameters) {
        let key = |i: usize| params.items.get(i).and_then(|p| p.pattern.get_binding_identifier()).map(binding_key);
        if let Some(k) = key(0) {
            self.m.module.insert(k, id.clone());
        }
        if let Some(k) = key(1) {
            self.m.exports.insert(k, id.clone());
        }
        if let Some(k) = key(2) {
            self.m.require.insert(k);
        }
        self.m.defined.insert(id);
    }

    /// `{60: function(e,t,n){…}, 61: (e,t,n)=>{…}}`: every value a factory, keys that
    /// look like module ids (numbers, or paths in development builds).
    fn module_object(&mut self, obj: &ObjectExpression) {
        if obj.properties.is_empty() {
            return;
        }
        let mut found = Vec::new();
        let mut id_like = false;
        for p in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = p else { return };
            if p.computed {
                return;
            }
            let id = match &p.key {
                PropertyKey::NumericLiteral(n) => {
                    id_like = true;
                    format!("{}", n.value as u64)
                }
                k => {
                    let name = k.static_name().map(|s| s.to_string()).unwrap_or_default();
                    id_like |= name.contains('/') || name.bytes().all(|b| b.is_ascii_digit());
                    name
                }
            };
            let Some(params) = factory_params(&p.value) else { return };
            found.push((id, params));
        }
        if id_like {
            for (id, params) in found {
                self.register(id, params);
            }
        }
    }
}

impl<'a> Visit<'a> for Scan<'_> {
    fn visit_import_declaration(&mut self, it: &ImportDeclaration<'a>) {
        if let Some(id) = esm_id(&it.source.value) {
            self.m.required.insert(id);
        }
        walk::walk_import_declaration(self, it);
    }

    fn visit_export_named_declaration(&mut self, it: &ExportNamedDeclaration<'a>) {
        self.m.has_esm_exports = true;
        if let Some(id) = it.source.as_ref().and_then(|s| esm_id(&s.value)) {
            self.m.required.insert(id);
        }
        walk::walk_export_named_declaration(self, it);
    }

    fn visit_export_default_declaration(&mut self, it: &ExportDefaultDeclaration<'a>) {
        self.m.has_esm_exports = true;
        walk::walk_export_default_declaration(self, it);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        let key = it.id.as_ref().map(binding_key).or_else(|| self.class_names.remove(&it.span.start));
        if let Some(k) = &key {
            self.m.classes.insert(it.span.start, k.clone());
        }
        self.class_stack.push(key);
        walk::walk_class(self, it);
        self.class_stack.pop();
    }

    fn visit_method_definition(&mut self, it: &MethodDefinition<'a>) {
        self.method_next = true;
        walk::walk_method_definition(self, it);
        self.method_next = false;
    }

    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        // Arrow functions keep the outer `this`; other functions (except methods) don't.
        let method = std::mem::take(&mut self.method_next);
        if !method {
            self.class_stack.push(None);
        }
        walk::walk_function(self, it, flags);
        if !method {
            self.class_stack.pop();
        }
    }

    fn visit_this_expression(&mut self, it: &ThisExpression) {
        if let Some(Some(c)) = self.class_stack.last() {
            self.m.this_class.insert(it.span.start, c.clone());
        }
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        self.module_object(it);
        walk::walk_object_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        // webpack 4 array chunks: `push([[3], [function(e,t,n){…}, …]])` – ids are indices.
        if let Expression::StaticMemberExpression(m) = unwrap(&it.callee) {
            if m.property.name == "push" {
                if let Some(Argument::ArrayExpression(outer)) = it.arguments.first() {
                    if let Some(ArrayExpressionElement::ArrayExpression(mods)) = outer.elements.get(1) {
                        for (i, el) in mods.elements.iter().enumerate() {
                            if let Some(params) = el.as_expression().and_then(factory_params) {
                                self.register(i.to_string(), params);
                            }
                        }
                    }
                }
            }
        }
        if let Some(id) = self.m.required_id(it, self.scoping) {
            self.m.required.insert(id);
        }
        walk::walk_call_expression(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &oxc_ast::ast::AssignmentExpression<'a>) {
        // `t = …` inside a factory: `t` is no longer the exports object.
        if let oxc_ast::ast::AssignmentTarget::AssignmentTargetIdentifier(id) = &it.left {
            let k = ref_key(id, self.scoping);
            self.m.exports.remove(&k);
            self.m.module.remove(&k);
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (Some(b), Some(Expression::ClassExpression(c))) =
            (it.id.get_binding_identifier(), it.init.as_ref().map(unwrap))
        {
            if c.id.is_none() {
                self.class_names.insert(c.span.start, binding_key(b));
            }
        }
        // `var t = "…"` re-declaring a factory parameter (minifiers reuse names).
        if let (Some(b), Some(_)) = (it.id.get_binding_identifier(), &it.init) {
            use oxc_index::Idx;
            if let Some(s) = b.symbol_id.get() {
                let k = format!("{}#{}", b.name, s.index());
                self.m.exports.remove(&k);
                self.m.module.remove(&k);
            }
        }
        if let (Some(b), Some(Expression::CallExpression(c))) =
            (it.id.get_binding_identifier(), it.init.as_ref().map(unwrap))
        {
            // The factory params were registered when the module object was visited.
            if let Some(id) = self.m.required_id(c, self.scoping) {
                use oxc_index::Idx;
                let key = match b.symbol_id.get() {
                    Some(s) => format!("{}#{}", b.name, s.index()),
                    None => b.name.to_string(),
                };
                self.m.aliases.insert(key, id);
            }
        }
        walk::walk_variable_declarator(self, it);
    }
}

/// Exports of webpack modules, shared between the files of one build.
///
/// Values are already expanded in the file that defines them; any remaining holes are
/// renamed so they can never match a variable of the file that uses them.
#[derive(Debug, Clone, Default)]
pub struct ModuleTable {
    pub(crate) values: HashMap<String, Tpl>,
    pub(crate) clients: HashMap<String, Tpl>,
    pub(crate) summaries: HashMap<String, Vec<Summary>>,
}

impl ModuleTable {
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.clients.is_empty() && self.summaries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.values.len() + self.clients.len() + self.summaries.len()
    }

    /// Add another file's exports. The first definition of a key wins.
    pub fn extend(&mut self, other: ModuleTable) {
        for (k, v) in other.values {
            self.values.entry(k).or_insert(v);
        }
        for (k, v) in other.clients {
            self.clients.entry(k).or_insert(v);
        }
        for (k, v) in other.summaries {
            self.summaries.entry(k).or_insert(v);
        }
    }

    /// Every exported key with what kind of export it is (for diagnostics).
    pub fn describe(&self) -> Vec<String> {
        let mut out: Vec<String> = self.values.iter().map(|(k, v)| format!("value  {k} = {}", v.render())).collect();
        out.extend(self.clients.iter().map(|(k, v)| format!("client {k} = {}", v.render())));
        out.extend(self.summaries.iter().map(|(k, v)| {
            let urls: Vec<String> = v.iter().map(|s| s.describe()).collect();
            format!("fn     {k} -> {}", urls.join(" | "))
        }));
        out.sort();
        out
    }

    /// Does this table export anything from one of these modules?
    pub fn provides(&self, ids: &[String]) -> bool {
        let hit = |k: &String| ids.iter().any(|id| module_of(k) == Some(id.as_str()));
        self.values.keys().any(hit) || self.clients.keys().any(hit) || self.summaries.keys().any(hit)
    }
}

/// `@12.getUser` → "12".
pub fn module_of(key: &str) -> Option<&str> {
    let rest = key.strip_prefix('@')?;
    Some(rest.split('.').next().unwrap_or(rest))
}

/// Make a template from one file safe to use in another: `e#5` → `e#~5`. `display()`
/// still shows `e`, but no symbol key of the other file can match it.
pub fn foreign(t: &Tpl) -> Tpl {
    Tpl(t
        .0
        .iter()
        .map(|p| match p {
            Part::Hole(k) if k.contains('#') && !k.contains("#~") => Part::Hole(k.replace('#', "#~")),
            p => p.clone(),
        })
        .collect())
}

pub fn foreign_key(k: &str) -> String {
    if k.contains('#') && !k.contains("#~") { k.replace('#', "#~") } else { k.to_string() }
}
