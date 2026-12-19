//! Bundle structure: what else can this bundle load, and which client routes exist.
//!
//! - webpack: the runtime has a one-argument "chunk filename" function, e.g.
//!   `r.u = e => "static/js/" + ({179:"admin"}[e] || e) + "." + {179:"3f2a",305:"9b1c"}[e] + ".chunk.js"`.
//!   We evaluate it for every chunk id found in its lookup tables, which lists *every*
//!   lazy chunk, including pages the UI never links to.
//! - webpack public path: `r.p = "/static/"`.
//! - Next.js `_buildManifest.js`: page routes and their chunk files.
//! - Router configs: `{ path: "/admin", children: [{ path: "users" }] }` → `/admin/users`.

use std::collections::{BTreeSet, HashSet};

use jsintel_core::{ScriptRef, ScriptSource};
use oxc_ast::ast::{
    ArrowFunctionExpression, AssignmentExpression, AssignmentTarget, Expression, FormalParameters,
    Function, FunctionBody, LogicalOperator, ObjectExpression, ObjectProperty, ObjectPropertyKind,
    Statement, StringLiteral,
};
use oxc_ast_visit::{Visit, walk};
use oxc_syntax::scope::ScopeFlags;

use crate::tpl::unwrap;

/// Never enumerate more than this many chunks from one function.
const MAX_CHUNKS: usize = 20_000;

#[derive(Default)]
pub struct Structure {
    pub scripts: BTreeSet<ScriptRef>,
    pub routes: BTreeSet<String>,
    pub public_path: Option<String>,
}

pub struct StructureVisitor {
    pub out: Structure,
    /// Route objects already handled as children of a parent route.
    done_routes: HashSet<u32>,
    /// The file is a Next.js build/SSG manifest.
    next_manifest: bool,
    /// Paths of the enclosing JSX `<Route>` elements (nested routes are relative to them).
    jsx_routes: Vec<String>,
    /// Nesting depth of router-table values (`const routes = […]`, `routes: […]`,
    /// `createBrowserRouter([…])`, `RouterModule.forRoot([…])`): a router signal of its own.
    route_table: u32,
}

/// `routes`, `appRoutes`, `ROUTES`, `appRoutesAlt`, `routerConfig`, `routing`: names of a router
/// table (renaming a variable does not change what it holds, so any part of the name counts).
fn route_table_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.contains("routes") || l.contains("routing") || l == "router" || l.contains("routerconfig") || l.contains("routeconfig")
}

impl StructureVisitor {
    pub fn new(src: &str) -> Self {
        StructureVisitor {
            out: Structure::default(),
            done_routes: HashSet::new(),
            next_manifest: src.contains("__BUILD_MANIFEST") || src.contains("__SSG_MANIFEST"),
            jsx_routes: Vec::new(),
            route_table: 0,
        }
    }

    fn try_chunk_fn(&mut self, params: &FormalParameters, body: &FunctionBody, arrow_expr: bool) {
        if params.items.len() != 1 || params.rest.is_some() {
            return;
        }
        let Some(param) = params.items[0].pattern.get_identifier_name() else { return };
        let ret = match body.statements.as_slice() {
            [Statement::ReturnStatement(r)] => r.argument.as_ref(),
            [Statement::ExpressionStatement(s)] if arrow_expr => Some(&s.expression),
            _ => None,
        };
        let Some(ret) = ret else { return };

        let mut keys = BTreeSet::new();
        collect_keys(ret, &param, &mut keys, 0);
        if keys.is_empty() {
            return;
        }
        let mut found = Vec::new();
        for key in keys.iter().take(MAX_CHUNKS) {
            if let Some(name) = eval(ret, &param, key, 0) {
                let path = name.split(['?', '#']).next().unwrap_or("");
                if path.ends_with(".js") || path.ends_with(".mjs") {
                    found.push(name);
                }
            }
        }
        // Require most keys to produce a script, so random lookup helpers don't match.
        if found.len() * 2 >= keys.len().min(MAX_CHUNKS) {
            for url in found {
                self.out.scripts.insert(ScriptRef { url, source: ScriptSource::WebpackChunk });
            }
        }
    }
}

/// Keys of every object literal indexed by `param` (`{1:"a"}[e]`).
fn collect_keys(e: &Expression, param: &str, keys: &mut BTreeSet<String>, depth: u8) {
    if depth > 32 {
        return;
    }
    let d = depth + 1;
    match unwrap(e) {
        Expression::ComputedMemberExpression(m) => {
            if let (Expression::ObjectExpression(obj), Expression::Identifier(id)) =
                (unwrap(&m.object), unwrap(&m.expression))
            {
                if id.name == param {
                    keys.extend(object_entries(obj).into_iter().map(|(k, _)| k));
                }
            }
        }
        Expression::BinaryExpression(b) => {
            collect_keys(&b.left, param, keys, d);
            collect_keys(&b.right, param, keys, d);
        }
        Expression::LogicalExpression(l) => {
            collect_keys(&l.left, param, keys, d);
            collect_keys(&l.right, param, keys, d);
        }
        Expression::TemplateLiteral(t) => {
            for x in &t.expressions {
                collect_keys(x, param, keys, d);
            }
        }
        _ => {}
    }
}

fn object_entries<'b, 'a>(obj: &'b ObjectExpression<'a>) -> Vec<(String, &'b Expression<'a>)> {
    obj.properties
        .iter()
        .filter_map(|p| match p {
            ObjectPropertyKind::ObjectProperty(p) if !p.computed => {
                Some((p.key.static_name()?.to_string(), &p.value))
            }
            _ => None,
        })
        .collect()
}

/// Evaluate the chunk-filename expression for one chunk id.
fn eval(e: &Expression, param: &str, key: &str, depth: u8) -> Option<String> {
    if depth > 32 {
        return None;
    }
    let d = depth + 1;
    match unwrap(e) {
        Expression::StringLiteral(s) => Some(s.value.to_string()),
        Expression::NumericLiteral(n) => Some(if n.value.fract() == 0.0 {
            format!("{}", n.value as i64)
        } else {
            n.value.to_string()
        }),
        Expression::Identifier(id) if id.name == param => Some(key.to_string()),
        Expression::BinaryExpression(b)
            if b.operator == oxc_syntax::operator::BinaryOperator::Addition =>
        {
            Some(eval(&b.left, param, key, d)? + &eval(&b.right, param, key, d)?)
        }
        Expression::LogicalExpression(l) if l.operator == LogicalOperator::Or => {
            eval(&l.left, param, key, d).or_else(|| eval(&l.right, param, key, d))
        }
        Expression::ComputedMemberExpression(m) => {
            let (Expression::ObjectExpression(obj), Expression::Identifier(id)) =
                (unwrap(&m.object), unwrap(&m.expression))
            else {
                return None;
            };
            if id.name != param {
                return None;
            }
            object_entries(obj)
                .into_iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| eval(v, param, key, d))
        }
        Expression::TemplateLiteral(t) => {
            let mut out = String::new();
            for (i, q) in t.quasis.iter().enumerate() {
                out.push_str(q.value.cooked.as_ref().unwrap_or(&q.value.raw));
                if let Some(x) = t.expressions.get(i) {
                    out.push_str(&eval(x, param, key, d)?);
                }
            }
            Some(out)
        }
        // `r.p + "static/js/…"`: the public path is resolved separately by the crawler.
        Expression::StaticMemberExpression(m) if m.property.name == "p" => Some(String::new()),
        _ => None,
    }
}

/// Keys that mark an object with a `path` as a route definition (React Router, Vue
/// Router, Angular), so relative paths like `path: "settings"` can be trusted.
const ROUTE_KEYS: &[&str] = &[
    "component", "element", "children", "loadChildren", "loadComponent", "redirectTo",
    "Component", "lazy", "canActivate", "meta", "pathMatch", "index", "errorElement",
    "redirect", "beforeEnter", "alias", "loader", "caseSensitive", "components",
];

fn route_join(prefix: &str, path: &str) -> String {
    let path = path.trim();
    let joined = if path.starts_with('/') {
        path.to_string()
    } else if path.is_empty() {
        prefix.to_string()
    } else {
        format!("{}/{}", prefix.trim_end_matches('/'), path)
    };
    if joined.is_empty() { "/".into() } else { joined }
}

impl StructureVisitor {
    /// Record a route object and, recursively, its children with the joined path.
    fn route_object(&mut self, obj: &ObjectExpression, prefix: &str, depth: u8) {
        if depth > 16 || !self.done_routes.insert(obj.span.start) {
            return;
        }
        let entries = object_entries(obj);
        let path = entries.iter().find(|(k, _)| k == "path").and_then(|(_, v)| const_string(v));
        let is_route_obj = entries.iter().any(|(k, _)| ROUTE_KEYS.contains(&k.as_str()));
        let full = match &path {
            Some(p) if p.starts_with('/') || is_route_obj || depth > 0 => route_join(prefix, p),
            _ => prefix.to_string(),
        };
        // Wildcard routes (`/goto/*`) are real; a bare catch-all (`/*`, `**`) says nothing.
        let rest = full.trim_start_matches('/');
        let catch_all = !rest.is_empty() && rest.chars().all(|c| c == '*');
        // A top-level `{path: "/x"}` with no router key is only a string: a request option, a menu
        // or a file record as often as a route. It stays a (low-confidence) string endpoint.
        let routed = is_route_obj || depth > 0 || self.route_table > 0;
        if routed && path.is_some() && !catch_all && !full.contains([' ', '"', '\'']) && is_route(&full) {
            self.out.routes.insert(full.clone());
        }
        if let Some((_, children)) = entries.iter().find(|(k, _)| k == "children") {
            if let Expression::ArrayExpression(arr) = unwrap(children) {
                for el in &arr.elements {
                    if let Some(Expression::ObjectExpression(child)) = el.as_expression().map(unwrap) {
                        self.route_object(child, &full, depth + 1);
                    }
                }
            }
        }
    }
}

/// `"x"`, or `` `x` `` without substitutions (esbuild/Rolldown emit backticks for plain strings).
fn const_string(e: &Expression) -> Option<String> {
    match unwrap(e) {
        Expression::StringLiteral(s) => Some(s.value.to_string()),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            t.quasis.first().map(|q| q.value.cooked.as_ref().unwrap_or(&q.value.raw).to_string())
        }
        _ => None,
    }
}

fn is_route(s: &str) -> bool {
    s.starts_with('/')
        && s.len() < 512
        && !s.starts_with("//")
        && !s.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\'))
}

/// `Route`, `Router.Route`, `PrivateRoute` (not `Routes` or `Router`): the name of a JSX
/// element that declares a route through its `path` attribute.
fn jsx_route_name(name: &oxc_ast::ast::JSXElementName) -> bool {
    use oxc_ast::ast::JSXElementName as N;
    let last = match name {
        N::Identifier(id) => id.name.to_string(),
        N::IdentifierReference(id) => id.name.to_string(),
        N::MemberExpression(m) => m.property.name.to_string(),
        _ => return false,
    };
    last.ends_with("Route")
}

/// The string values of a JSX attribute: `path="/a"`, `path={"/a"}`, `path={["/a", "/b"]}`.
fn jsx_attr_strings(el: &oxc_ast::ast::JSXOpeningElement, attr: &str) -> Option<Vec<String>> {
    use oxc_ast::ast::{JSXAttributeItem, JSXAttributeName, JSXAttributeValue};
    for item in &el.attributes {
        let JSXAttributeItem::Attribute(a) = item else { continue };
        let JSXAttributeName::Identifier(n) = &a.name else { continue };
        if n.name != attr {
            continue;
        }
        return match &a.value {
            Some(JSXAttributeValue::StringLiteral(s)) => Some(vec![s.value.to_string()]),
            Some(JSXAttributeValue::ExpressionContainer(c)) => {
                let e = c.expression.as_expression()?;
                match unwrap(e) {
                    Expression::ArrayExpression(arr) => {
                        Some(arr.elements.iter().filter_map(|x| x.as_expression().and_then(const_string)).collect())
                    }
                    e => const_string(e).map(|s| vec![s]),
                }
            }
            _ => None,
        };
    }
    None
}

impl<'a> Visit<'a> for StructureVisitor {
    /// React Router in JSX: `<Route path="/users/:id" …>` (v5 and v6), nested routes joined to
    /// their parent's path (v6 relative paths), index routes (no `path`) inherit it.
    fn visit_jsx_element(&mut self, it: &oxc_ast::ast::JSXElement<'a>) {
        if !jsx_route_name(&it.opening_element.name) || self.jsx_routes.len() > 32 {
            walk::walk_jsx_element(self, it);
            return;
        }
        let prefix = self.jsx_routes.last().cloned().unwrap_or_default();
        let paths = jsx_attr_strings(&it.opening_element, "path").unwrap_or_default();
        let mut own = prefix.clone();
        for p in &paths {
            let full = route_join(&prefix, p);
            let rest = full.trim_start_matches('/');
            let catch_all = !rest.is_empty() && rest.chars().all(|c| c == '*');
            if !catch_all && is_route(&full) {
                self.out.routes.insert(full.clone());
            }
            own = full;
        }
        self.jsx_routes.push(own);
        walk::walk_jsx_element(self, it);
        self.jsx_routes.pop();
    }

    // A router table's lazy loaders and guards are not part of the table.
    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        if let Some(body) = &it.body {
            self.try_chunk_fn(&it.params, body, false);
        }
        let outer = std::mem::take(&mut self.route_table);
        walk::walk_function(self, it, flags);
        self.route_table = outer;
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        self.try_chunk_fn(&it.params, &it.body, it.expression);
        let outer = std::mem::take(&mut self.route_table);
        walk::walk_arrow_function_expression(self, it);
        self.route_table = outer;
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        // webpack public path: `r.p = "/static/"` (always ends with "/" or is empty).
        if let AssignmentTarget::StaticMemberExpression(m) = &it.left {
            if m.property.name == "p" {
                if let Expression::StringLiteral(s) = unwrap(&it.right) {
                    let v = s.value.as_str();
                    if (v.is_empty() || v.ends_with('/')) && !v.contains(char::is_whitespace) {
                        self.out.public_path = Some(v.to_string());
                    }
                }
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        let has_path = object_entries(it).iter().any(|(k, _)| k == "path");
        if has_path && !self.done_routes.contains(&it.span.start) {
            self.route_object(it, "", 0);
        }
        walk::walk_object_expression(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        let mut table = false;
        if !it.computed {
            if let Some(key) = it.key.static_name() {
                // Next.js build manifest: { "/admin/[id]": [chunks…], sortedPages: [...] }
                if self.next_manifest && is_route(&key) && !key.starts_with("/_") {
                    self.out.routes.insert(key.to_string());
                }
                table = route_table_name(&key) && matches!(unwrap(&it.value), Expression::ArrayExpression(_));
            }
        }
        self.route_table += table as u32;
        walk::walk_object_property(self, it);
        self.route_table -= table as u32;
    }

    // `[{path: "/admin/users"}, {path: "/admin/audit"}]`: a list of path objects is a table.
    fn visit_array_expression(&mut self, it: &oxc_ast::ast::ArrayExpression<'a>) {
        let mut n = 0;
        let table = it.elements.len() >= 2
            && it.elements.iter().all(|el| {
                let Some(Expression::ObjectExpression(o)) = el.as_expression().map(unwrap) else { return false };
                let rooted = object_entries(o).iter().any(|(k, v)| k == "path" && const_string(v).is_some_and(|p| p.starts_with('/')));
                n += rooted as usize;
                rooted
            })
            && n >= 2;
        self.route_table += table as u32;
        walk::walk_array_expression(self, it);
        self.route_table -= table as u32;
    }

    fn visit_variable_declarator(&mut self, it: &oxc_ast::ast::VariableDeclarator<'a>) {
        let table = it.id.get_identifier_name().is_some_and(|n| route_table_name(&n))
            && it.init.as_ref().is_some_and(|e| matches!(unwrap(e), Expression::ArrayExpression(_)));
        self.route_table += table as u32;
        walk::walk_variable_declarator(self, it);
        self.route_table -= table as u32;
    }

    fn visit_call_expression(&mut self, it: &oxc_ast::ast::CallExpression<'a>) {
        let callee = match unwrap(&it.callee) {
            Expression::Identifier(id) => Some(id.name.as_str()),
            Expression::StaticMemberExpression(m) => Some(m.property.name.as_str()),
            _ => None,
        };
        let table = callee.is_some_and(|c| {
            matches!(c, "createBrowserRouter" | "createHashRouter" | "createMemoryRouter" | "useRoutes" | "forRoot" | "forChild" | "provideRouter")
        });
        self.route_table += table as u32;
        walk::walk_call_expression(self, it);
        self.route_table -= table as u32;
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        if self.next_manifest {
            let v = it.value.as_str();
            if v.starts_with("static/") && v.ends_with(".js") {
                self.out.scripts.insert(ScriptRef {
                    url: v.to_string(),
                    source: ScriptSource::NextManifest,
                });
            } else if is_route(v) && !v.starts_with("/_") {
                self.out.routes.insert(v.to_string()); // sortedPages entries
            }
        }
    }
}
