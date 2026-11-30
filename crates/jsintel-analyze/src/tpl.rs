//! URL templates: strings built from literal parts and named holes.
//!
//! A hole carries a *key* for the identifier or member path it came from. Identifiers
//! that oxc's semantic pass resolved to a declaration get a symbol suffix
//! (`base#12`, `API#3.users`), so two different variables called `e` in two
//! webpack modules never get confused. Globals stay bare (`window.API_URL`).
//! Holes are resolved lazily against the binding table, so forward references work.

use oxc_ast::ast::{Argument, BinaryExpression, BinaryOperator, Expression, TemplateLiteral};
use oxc_index::Idx;
use oxc_semantic::Scoping;

use crate::modules::ModuleMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Lit(String),
    Hole(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tpl(pub Vec<Part>);

impl Tpl {
    pub fn lit(s: impl Into<String>) -> Self {
        Tpl(vec![Part::Lit(s.into())])
    }

    pub fn hole(key: impl Into<String>) -> Self {
        Tpl(vec![Part::Hole(key.into())])
    }

    pub fn push(&mut self, other: Tpl) {
        for p in other.0 {
            match (self.0.last_mut(), p) {
                (Some(Part::Lit(a)), Part::Lit(b)) => a.push_str(&b),
                (_, p) => self.0.push(p),
            }
        }
    }

    pub fn concat(mut self, other: Tpl) -> Tpl {
        self.push(other);
        self
    }

    /// The whole value when it contains no holes.
    pub fn as_literal(&self) -> Option<String> {
        let mut out = String::new();
        for p in &self.0 {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Hole(_) => return None,
            }
        }
        Some(out)
    }

    pub fn has_literal(&self) -> bool {
        self.0.iter().any(|p| matches!(p, Part::Lit(s) if !s.is_empty()))
    }

    /// Render with holes as `{name}` (symbol suffixes removed).
    pub fn render(&self) -> String {
        let mut out = String::new();
        for p in &self.0 {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Hole(k) => {
                    out.push('{');
                    out.push_str(&display(k));
                    out.push('}');
                }
            }
        }
        out
    }
}

/// `API#3.users` → `API.users`.
pub fn display(key: &str) -> String {
    if !key.contains('#') {
        return key.to_string();
    }
    key.split('.')
        .map(|seg| seg.split('#').next().unwrap_or(seg))
        .collect::<Vec<_>>()
        .join(".")
}

/// Strip parentheses and the bundler idiom `(0, x.y)` down to the meaningful expression.
pub fn unwrap<'b, 'a>(e: &'b Expression<'a>) -> &'b Expression<'a> {
    let e = e.without_parentheses();
    if let Expression::SequenceExpression(seq) = e {
        if let Some(last) = seq.expressions.last() {
            return unwrap(last);
        }
    }
    e
}

pub fn arg_expr<'b, 'a>(args: &'b [Argument<'a>], i: usize) -> Option<&'b Expression<'a>> {
    args.get(i).and_then(|a| a.as_expression())
}

/// Builds keys and templates. Holds the scope information from oxc's semantic pass.
pub struct Cx<'s> {
    pub scoping: &'s Scoping,
    /// webpack module structure: `n(12)`, `t.x = …` become `@12`, `@<id>.x`.
    pub modules: &'s ModuleMap,
}

impl Cx<'_> {
    /// Key for identifiers and static member chains: `a#4`, `this.http`, `cfg#9.api.base`.
    pub fn path_of(&self, e: &Expression) -> Option<String> {
        match e.without_parentheses() {
            Expression::Identifier(id) => {
                let key = self.ref_key(id);
                let m = self.modules;
                Some(match m.exports.get(&key).or_else(|| m.aliases.get(&key)) {
                    Some(module) => format!("@{module}"),
                    None => key,
                })
            }
            // `this` in a class method is the class (instances alias to it).
            Expression::ThisExpression(t) => {
                Some(self.modules.this_class.get(&t.span.start).cloned().unwrap_or_else(|| "this".into()))
            }
            Expression::StaticMemberExpression(m) => self.member_path(m),
            // `n(12)`: webpack require.
            Expression::CallExpression(c) => {
                self.modules.required_id(c, self.scoping).map(|id| format!("@{id}"))
            }
            Expression::ComputedMemberExpression(m) => match m.expression.without_parentheses() {
                Expression::StringLiteral(s) => {
                    Some(format!("{}.{}", self.path_of(&m.object)?, s.value))
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// Key for an identifier use (symbol-suffixed when it resolves to a declaration).
    pub fn ref_key(&self, id: &oxc_ast::ast::IdentifierReference) -> String {
        let sym = id.reference_id.get().and_then(|r| self.scoping.get_reference(r).symbol_id());
        match sym {
            Some(s) => format!("{}#{}", id.name, s.index()),
            None => id.name.to_string(),
        }
    }

    /// Key for `a.b.c` given the member node itself.
    pub fn member_path(&self, m: &oxc_ast::ast::StaticMemberExpression) -> Option<String> {
        // `module.exports` of a webpack factory is the module itself.
        if m.property.name == "exports" {
            if let Expression::Identifier(id) = m.object.without_parentheses() {
                if let Some(module) = self.modules.module.get(&self.ref_key(id)) {
                    return Some(format!("@{module}"));
                }
            }
        }
        Some(format!("{}.{}", self.path_of(&m.object)?, m.property.name))
    }

    /// Key for a declared name.
    pub fn binding_key(&self, id: &oxc_ast::ast::BindingIdentifier) -> String {
        match id.symbol_id.get() {
            Some(s) => format!("{}#{}", id.name, s.index()),
            None => id.name.to_string(),
        }
    }

    fn hole_for(&self, e: &Expression) -> Tpl {
        Tpl::hole(self.path_of(e).unwrap_or_else(|| "param".into()))
    }

    pub fn template_of(&self, t: &TemplateLiteral, depth: u8) -> Tpl {
        let mut out = Tpl::default();
        for (i, q) in t.quasis.iter().enumerate() {
            let s = q.value.cooked.as_ref().unwrap_or(&q.value.raw);
            out.push(Tpl::lit(s.as_str()));
            if let Some(x) = t.expressions.get(i) {
                out.push(self.tpl_of(x, depth + 1).unwrap_or_else(|| self.hole_for(x)));
            }
        }
        out
    }

    /// `a + b` where at least one side is string-like. Numeric additions (`1 + 2`)
    /// also land here; they simply never look like endpoints.
    pub fn concat_of(&self, b: &BinaryExpression, depth: u8) -> Option<Tpl> {
        let l = self.tpl_of(&b.left, depth + 1);
        let r = self.tpl_of(&b.right, depth + 1);
        if l.is_none() && r.is_none() {
            return None;
        }
        Some(
            l.unwrap_or_else(|| self.hole_for(&b.left))
                .concat(r.unwrap_or_else(|| self.hole_for(&b.right))),
        )
    }

    /// Turn an expression into a URL template. Returns `None` when the expression
    /// cannot contribute anything string-like.
    pub fn tpl_of(&self, e: &Expression, depth: u8) -> Option<Tpl> {
        if depth > 32 {
            return None;
        }
        let d = depth + 1;
        match unwrap(e) {
            Expression::StringLiteral(s) => Some(Tpl::lit(s.value.as_str())),
            Expression::NumericLiteral(n) => {
                let v = n.value;
                Some(Tpl::lit(if v.fract() == 0.0 && v.abs() < 1e15 {
                    format!("{}", v as i64)
                } else {
                    v.to_string()
                }))
            }
            Expression::TemplateLiteral(t) => Some(self.template_of(t, d)),
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                self.concat_of(b, d)
            }
            e @ (Expression::Identifier(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)) => self.path_of(e).map(Tpl::hole),
            Expression::CallExpression(c) => {
                let callee = unwrap(&c.callee);
                // "a".concat(b, c)
                if let Expression::StaticMemberExpression(m) = callee {
                    if m.property.name == "concat" {
                        let mut out = self.tpl_of(&m.object, d)?;
                        for a in c.arguments.iter().filter_map(|a| a.as_expression()) {
                            out.push(self.tpl_of(a, d).unwrap_or_else(|| self.hole_for(a)));
                        }
                        return Some(out);
                    }
                }
                // encodeURIComponent(x), String(x) → hole named after x
                let name = display(&self.path_of(callee)?);
                if matches!(name.as_str(), "encodeURIComponent" | "encodeURI" | "String") {
                    return arg_expr(&c.arguments, 0).map(|a| match self.tpl_of(a, d) {
                        Some(t) if t.as_literal().is_some() => t,
                        _ => self.hole_for(a),
                    });
                }
                None
            }
            _ => None,
        }
    }
}
