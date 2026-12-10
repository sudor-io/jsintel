//! URL templates: strings built from literal parts and named holes.
//!
//! A hole carries a *key* for the identifier or member path it came from. Identifiers
//! that oxc's semantic pass resolved to a declaration get a symbol suffix
//! (`base#12`, `API#3.users`), so two different variables called `e` in two
//! webpack modules never get confused. Globals stay bare (`window.API_URL`).
//! Holes are resolved lazily against the binding table, so forward references work.
//!
//! Values that need *evaluation* rather than concatenation are kept symbolically and decided
//! when the template is expanded, once every binding is known: a condition (`c ? a : b`,
//! `a || b`, `a ?? b`, `a && b`) picks its branch when the condition is constant, otherwise
//! both branches stay as [`Part::Alt`]ernatives; a call to a function that returns a URL
//! (`serviceRoot() + "/x"`) is replaced by the function's return value with the call's
//! arguments; `new URL(path, base)` is resolved like the WHATWG URL parser does.

use oxc_ast::ast::{
    Argument, ArrayExpressionElement, BinaryExpression, BinaryOperator, Expression, LogicalOperator, TemplateLiteral,
    UnaryOperator,
};
use oxc_index::Idx;
use oxc_semantic::Scoping;

use crate::modules::ModuleMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Lit(String),
    Hole(String),
    /// A value chosen by a condition; decided during expansion.
    Choice(Box<Choice>),
    /// One of several values (a condition that could not be decided).
    Alt(Vec<Tpl>),
    /// `f(args)`: the return value of `f`, if `f` returns a template.
    Call(Box<CallPart>),
    /// `new URL(path, base)`.
    Url(Box<(Tpl, Tpl)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub cond: Cond,
    pub then: Tpl,
    pub other: Tpl,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallPart {
    /// Key of the called function (`serviceRoot#4`, `api#2.url`).
    pub callee: String,
    pub args: Vec<Tpl>,
}

/// A condition over constant values (three-valued: true, false or unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    Truthy(Value),
    /// `null` or `undefined`.
    Nullish(Value),
    Eq { a: Value, b: Value, strict: bool },
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
}

/// An operand of a condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Const(Const),
    /// A binding key: its constant (or string) value is looked up during expansion.
    Key(String),
    /// A string built from parts.
    Str(Tpl),
    TypeOf(Box<Value>),
    Unknown,
}

/// A JavaScript primitive written as a literal (numbers as `f64` bits, so `Eq` holds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Const {
    Bool(bool),
    Num(u64),
    Str(String),
    Null,
    Undefined,
}

impl Const {
    pub fn truthy(&self) -> bool {
        match self {
            Const::Bool(b) => *b,
            Const::Num(bits) => {
                let f = f64::from_bits(*bits);
                f != 0.0 && !f.is_nan()
            }
            Const::Str(s) => !s.is_empty(),
            Const::Null | Const::Undefined => false,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Const::Bool(_) => "boolean",
            Const::Num(_) => "number",
            Const::Str(_) => "string",
            Const::Null => "object",
            Const::Undefined => "undefined",
        }
    }

    /// `a === b` (`strict`) or `a == b` for primitives; `None` when JavaScript's coercions
    /// would need more than these rules.
    pub fn equals(&self, other: &Const, strict: bool) -> Option<bool> {
        use Const::*;
        let num = |c: &Const| match c {
            Num(b) => Some(f64::from_bits(*b)),
            Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Str(s) if s.trim().is_empty() => Some(0.0),
            Str(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        };
        Some(match (self, other) {
            (Num(a), Num(b)) => f64::from_bits(*a) == f64::from_bits(*b),
            (Str(a), Str(b)) => a == b,
            (Bool(a), Bool(b)) => a == b,
            (Null | Undefined, Null | Undefined) => strict.then(|| std::mem::discriminant(self) == std::mem::discriminant(other)).unwrap_or(true),
            (Null | Undefined, _) | (_, Null | Undefined) => false,
            _ if strict => false,
            (a, b) => num(a)? == num(b)?,
        })
    }
}

/// Most alternatives a template keeps (a cartesian product of several undecided conditions
/// is cut here; the rest stays a hole).
pub const MAX_ALTERNATIVES: usize = 4;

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

    /// The whole value when it is one literal string (no holes, no alternatives).
    pub fn as_literal(&self) -> Option<String> {
        let mut out = String::new();
        for p in &self.0 {
            match p {
                Part::Lit(s) => out.push_str(s),
                _ => return None,
            }
        }
        Some(out)
    }

    pub fn has_literal(&self) -> bool {
        self.0.iter().any(|p| match p {
            Part::Lit(s) => !s.is_empty(),
            Part::Hole(_) | Part::Call(_) => false,
            Part::Alt(v) => v.iter().any(Tpl::has_literal),
            Part::Choice(c) => c.then.has_literal() || c.other.has_literal(),
            Part::Url(u) => u.0.has_literal() || u.1.has_literal(),
        })
    }

    /// True when some value is undecided (alternatives or an unexpanded condition).
    pub fn has_alternatives(&self) -> bool {
        self.0.iter().any(|p| matches!(p, Part::Alt(_) | Part::Choice(_)))
    }

    /// Render with holes as `{name}` (symbol suffixes removed). Alternatives render as their
    /// first value; [`Tpl::alternatives`] lists them all.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.render_into(&mut out);
        out
    }

    fn render_into(&self, out: &mut String) {
        for p in &self.0 {
            match p {
                Part::Lit(s) => out.push_str(s),
                Part::Hole(k) => {
                    out.push('{');
                    out.push_str(&display(k));
                    out.push('}');
                }
                Part::Alt(v) => {
                    if let Some(first) = v.first() {
                        first.render_into(out);
                    }
                }
                Part::Choice(c) => c.then.render_into(out),
                Part::Call(c) => {
                    out.push('{');
                    out.push_str(&display(&c.callee));
                    out.push_str("()}");
                }
                Part::Url(u) => url_resolve(&u.0, &u.1).render_into(out),
            }
        }
    }

    /// Every hole key, also inside alternatives, conditions, call arguments and URL parts.
    pub fn holes(&self) -> Vec<&str> {
        let mut out = Vec::new();
        self.holes_into(&mut out);
        out
    }

    fn holes_into<'t>(&'t self, out: &mut Vec<&'t str>) {
        for p in &self.0 {
            match p {
                Part::Lit(_) => {}
                Part::Hole(k) => out.push(k),
                Part::Alt(v) => v.iter().for_each(|t| t.holes_into(out)),
                Part::Choice(c) => {
                    c.then.holes_into(out);
                    c.other.holes_into(out);
                }
                Part::Call(c) => c.args.iter().for_each(|t| t.holes_into(out)),
                Part::Url(u) => {
                    u.0.holes_into(out);
                    u.1.holes_into(out);
                }
            }
        }
    }

    /// Replace holes for which `f` gives a template (recursively).
    pub fn map_holes(&self, f: &mut dyn FnMut(&str) -> Option<Tpl>) -> Tpl {
        let mut out = Tpl::default();
        for p in &self.0 {
            match p {
                Part::Hole(k) => match f(k) {
                    Some(t) => out.push(t),
                    None => out.0.push(p.clone()),
                },
                Part::Lit(_) => out.push(Tpl(vec![p.clone()])),
                Part::Alt(v) => out.0.push(Part::Alt(v.iter().map(|t| t.map_holes(f)).collect())),
                Part::Choice(c) => out.0.push(Part::Choice(Box::new(Choice {
                    cond: c.cond.clone(),
                    then: c.then.map_holes(f),
                    other: c.other.map_holes(f),
                }))),
                Part::Call(c) => out.0.push(Part::Call(Box::new(CallPart {
                    callee: c.callee.clone(),
                    args: c.args.iter().map(|t| t.map_holes(f)).collect(),
                }))),
                Part::Url(u) => out.0.push(Part::Url(Box::new((u.0.map_holes(f), u.1.map_holes(f))))),
            }
        }
        out
    }

    /// The concrete templates this one stands for: one per combination of alternatives, at
    /// most `MAX_ALTERNATIVES` (further alternatives become a hole).
    pub fn alternatives(&self) -> Vec<Tpl> {
        let mut outs = vec![Tpl::default()];
        for p in &self.0 {
            let choices: Option<Vec<Tpl>> = match p {
                Part::Alt(v) => Some(v.iter().flat_map(Tpl::alternatives).collect()),
                Part::Choice(c) => Some(c.then.alternatives().into_iter().chain(c.other.alternatives()).collect()),
                _ => None,
            };
            match choices {
                Some(mut v) => {
                    v.dedup();
                    if outs.len() * v.len() <= MAX_ALTERNATIVES {
                        outs = outs.iter().flat_map(|o| v.iter().map(move |a| o.clone().concat(a.clone()))).collect();
                    } else {
                        outs.iter_mut().for_each(|o| o.push(Tpl::hole("alternatives")));
                    }
                }
                None => outs.iter_mut().for_each(|o| o.push(Tpl(vec![p.clone()]))),
            }
        }
        let mut seen = Vec::new();
        outs.retain(|t| {
            let r = t.render();
            let new = !seen.contains(&r);
            seen.push(r);
            new
        });
        outs
    }
}

/// Resolve `new URL(path, base)` on templates, as the WHATWG URL parser would when the leading
/// text decides it: an absolute `path` wins; `//host/…` takes the base's scheme; `/path` keeps
/// the base's origin (or stands alone when the origin is not known); a relative path joins the
/// base's directory.
pub fn url_resolve(path: &Tpl, base: &Tpl) -> Tpl {
    if base.0.is_empty() {
        return path.clone();
    }
    let head = match path.0.first() {
        Some(Part::Lit(s)) => s.as_str(),
        _ => "",
    };
    let base_head = match base.0.first() {
        Some(Part::Lit(s)) => s.as_str(),
        _ => "",
    };
    let scheme_end = |s: &str| -> Option<usize> {
        let i = s.find(':')?;
        let ok = i > 0 && s[..i].chars().enumerate().all(|(k, c)| c.is_ascii_alphabetic() || (k > 0 && (c.is_ascii_digit() || "+-.".contains(c))));
        ok.then_some(i + 1)
    };
    if scheme_end(head).is_some() {
        return path.clone();
    }
    // Origin of the base, when its literal head has one: `https://h.test/a/b` → `https://h.test`.
    let origin = scheme_end(base_head).filter(|&e| base_head[e..].starts_with("//")).map(|e| {
        let rest = &base_head[e + 2..];
        let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        (&base_head[..e], base_head[..e + 2 + cut].to_string(), cut == rest.len() && base.0.len() == 1)
    });
    if head.starts_with("//") {
        return match origin {
            Some((scheme, _, _)) => Tpl::lit(scheme).concat(path.clone()),
            None => path.clone(),
        };
    }
    if head.starts_with('/') {
        return match origin {
            Some((_, o, _)) => Tpl::lit(o).concat(path.clone()),
            None => path.clone(),
        };
    }
    // Relative: the base's directory (up to its last `/`) + path.
    match (base.0.last(), origin) {
        (Some(Part::Lit(s)), _) if s.ends_with('/') => base.clone().concat(path.clone()),
        (_, Some((_, o, true))) => Tpl::lit(format!("{o}/")).concat(path.clone()),
        (Some(Part::Lit(s)), _) if base.0.len() == 1 && s.contains('/') => {
            Tpl::lit(&s[..s.rfind('/').unwrap() + 1]).concat(path.clone())
        }
        _ => base.clone().concat(Tpl::lit("/")).concat(path.clone()),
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

/// Longest member path (`a.b.c`, 3 segments) that gets a key. Configuration objects, sinks
/// and sources are a few segments deep; a generated 10 000-link chain made every visitor that
/// keys each link (DOM flows) cubic, because each key re-renders its whole prefix.
pub const MAX_PATH_SEGMENTS: usize = 32;

/// True when the member chain under `e` has more than `MAX_PATH_SEGMENTS` links. Iterative and
/// bounded: at most `MAX_PATH_SEGMENTS + 1` steps, whatever the chain's length.
fn path_too_long(e: &Expression) -> bool {
    let mut cur = e;
    for _ in 0..=MAX_PATH_SEGMENTS {
        cur = match cur.without_parentheses() {
            Expression::StaticMemberExpression(m) => &m.object,
            Expression::ComputedMemberExpression(m) => &m.object,
            _ => return false,
        };
    }
    true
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
                Expression::StringLiteral(s) if !path_too_long(&m.object) => {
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

    /// Key for `a.b.c` given the member node itself (`None` past `MAX_PATH_SEGMENTS`).
    pub fn member_path(&self, m: &oxc_ast::ast::StaticMemberExpression) -> Option<String> {
        if path_too_long(&m.object) {
            return None;
        }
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
            // `new URL(p, b).href`: the URL itself.
            Expression::StaticMemberExpression(m)
                if m.property.name == "href" && matches!(unwrap(&m.object), Expression::NewExpression(_)) =>
            {
                self.tpl_of(&m.object, d)
            }
            e @ (Expression::Identifier(_)
            | Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)) => self.path_of(e).map(Tpl::hole),
            Expression::ConditionalExpression(c) => {
                let then = self.tpl_of(&c.consequent, d);
                let other = self.tpl_of(&c.alternate, d);
                if !(then.as_ref().is_some_and(Tpl::has_literal) || other.as_ref().is_some_and(Tpl::has_literal))
                    && (then.is_none() || other.is_none())
                {
                    return None;
                }
                Some(Tpl(vec![Part::Choice(Box::new(Choice {
                    cond: self.cond_of(&c.test, d),
                    then: then.unwrap_or_else(|| self.hole_for(&c.consequent)),
                    other: other.unwrap_or_else(|| self.hole_for(&c.alternate)),
                }))]))
            }
            Expression::LogicalExpression(l) => {
                let a = self.tpl_of(&l.left, d);
                let b = self.tpl_of(&l.right, d);
                if !(a.as_ref().is_some_and(Tpl::has_literal) || b.as_ref().is_some_and(Tpl::has_literal))
                    && (a.is_none() || b.is_none())
                {
                    return None;
                }
                let ta = a.unwrap_or_else(|| self.hole_for(&l.left));
                let tb = b.unwrap_or_else(|| self.hole_for(&l.right));
                let va = self.value_of(&l.left, d);
                let (cond, then, other) = match l.operator {
                    LogicalOperator::Or => (Cond::Truthy(va), ta, tb),
                    LogicalOperator::Coalesce => (Cond::Not(Box::new(Cond::Nullish(va))), ta, tb),
                    LogicalOperator::And => (Cond::Truthy(va), tb, ta),
                };
                Some(Tpl(vec![Part::Choice(Box::new(Choice { cond, then, other }))]))
            }
            Expression::NewExpression(n) => {
                // `new URL(path, base)` (the global URL only).
                let key = self.path_of(unwrap(&n.callee))?;
                if !matches!(key.as_str(), "URL" | "window.URL" | "globalThis.URL" | "self.URL") {
                    return None;
                }
                let p = arg_expr(&n.arguments, 0)?;
                let path = self.tpl_of(p, d).unwrap_or_else(|| self.hole_for(p));
                let base = arg_expr(&n.arguments, 1).map(|b| self.tpl_of(b, d).unwrap_or_else(|| self.hole_for(b)));
                Some(Tpl(vec![Part::Url(Box::new((path, base.unwrap_or_default())))]))
            }
            Expression::CallExpression(c) => {
                let callee = unwrap(&c.callee);
                if let Expression::StaticMemberExpression(m) = callee {
                    match m.property.name.as_str() {
                        // "a".concat(b, c)
                        "concat" => {
                            let mut out = self.tpl_of(&m.object, d)?;
                            for a in c.arguments.iter().filter_map(|a| a.as_expression()) {
                                out.push(self.tpl_of(a, d).unwrap_or_else(|| self.hole_for(a)));
                            }
                            return Some(out);
                        }
                        // ["", "api", id].join("/")
                        "join" if matches!(unwrap(&m.object), Expression::ArrayExpression(_)) => {
                            let Expression::ArrayExpression(arr) = unwrap(&m.object) else { return None };
                            let sep = match arg_expr(&c.arguments, 0).map(unwrap) {
                                None => ",".to_string(),
                                Some(Expression::StringLiteral(s)) => s.value.to_string(),
                                Some(_) => return None,
                            };
                            let mut out = Tpl::default();
                            for (i, el) in arr.elements.iter().enumerate() {
                                if i > 0 {
                                    out.push(Tpl::lit(sep.as_str()));
                                }
                                match el {
                                    ArrayExpressionElement::SpreadElement(_) => return None,
                                    ArrayExpressionElement::Elision(_) => {}
                                    e => {
                                        let e = e.as_expression()?;
                                        out.push(self.tpl_of(e, d).unwrap_or_else(|| self.hole_for(e)));
                                    }
                                }
                            }
                            return Some(out);
                        }
                        // url.toString()
                        "toString" | "valueOf" if c.arguments.is_empty() => {
                            let t = self.tpl_of(&m.object, d)?;
                            return Some(t);
                        }
                        _ => {}
                    }
                }
                let key = self.path_of(callee)?;
                // encodeURIComponent(x), String(x) → hole named after x
                let name = display(&key);
                if matches!(name.as_str(), "encodeURIComponent" | "encodeURI" | "String") {
                    return arg_expr(&c.arguments, 0).map(|a| match self.tpl_of(a, d) {
                        Some(t) if t.as_literal().is_some() => t,
                        _ => self.hole_for(a),
                    });
                }
                // Any other named function: its return value, resolved during expansion
                // (`serviceRoot()`, `apiUrl("/users")`); a hole `{f()}` when it returns no URL.
                let args = c
                    .arguments
                    .iter()
                    .map(|a| match a.as_expression() {
                        Some(e) => self.tpl_of(e, d).unwrap_or_else(|| self.hole_for(e)),
                        None => Tpl::hole("param"),
                    })
                    .collect();
                Some(Tpl(vec![Part::Call(Box::new(CallPart { callee: key, args }))]))
            }
            _ => None,
        }
    }

    /// A condition from a test expression (`useBeta`, `!x`, `env === "prod"`, `a && b`).
    pub fn cond_of(&self, e: &Expression, depth: u8) -> Cond {
        let d = depth + 1;
        if depth > 32 {
            return Cond::Truthy(Value::Unknown);
        }
        match unwrap(e) {
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                Cond::Not(Box::new(self.cond_of(&u.argument, d)))
            }
            Expression::LogicalExpression(l) => match l.operator {
                LogicalOperator::And => Cond::And(Box::new(self.cond_of(&l.left, d)), Box::new(self.cond_of(&l.right, d))),
                LogicalOperator::Or => Cond::Or(Box::new(self.cond_of(&l.left, d)), Box::new(self.cond_of(&l.right, d))),
                LogicalOperator::Coalesce => Cond::Truthy(Value::Unknown),
            },
            Expression::BinaryExpression(b)
                if matches!(
                    b.operator,
                    BinaryOperator::StrictEquality
                        | BinaryOperator::StrictInequality
                        | BinaryOperator::Equality
                        | BinaryOperator::Inequality
                ) =>
            {
                let strict = matches!(b.operator, BinaryOperator::StrictEquality | BinaryOperator::StrictInequality);
                let c = Cond::Eq { a: self.value_of(&b.left, d), b: self.value_of(&b.right, d), strict };
                if matches!(b.operator, BinaryOperator::StrictInequality | BinaryOperator::Inequality) {
                    Cond::Not(Box::new(c))
                } else {
                    c
                }
            }
            e => Cond::Truthy(self.value_of(e, d)),
        }
    }

    /// The value of an operand: a literal, a binding key, or a string template.
    pub fn value_of(&self, e: &Expression, depth: u8) -> Value {
        if depth > 32 {
            return Value::Unknown;
        }
        if let Some(c) = const_of(e) {
            return Value::Const(c);
        }
        match unwrap(e) {
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::Typeof => {
                Value::TypeOf(Box::new(self.value_of(&u.argument, depth + 1)))
            }
            e @ (Expression::Identifier(_) | Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_)) => {
                self.path_of(e).map(Value::Key).unwrap_or(Value::Unknown)
            }
            e @ (Expression::TemplateLiteral(_)
            | Expression::BinaryExpression(_)
            | Expression::ConditionalExpression(_)
            | Expression::LogicalExpression(_)
            | Expression::CallExpression(_)) => match self.tpl_of(e, depth + 1) {
                Some(t) => Value::Str(t),
                None => Value::Unknown,
            },
            _ => Value::Unknown,
        }
    }
}

/// A primitive written as a literal: `true`, `!0` (minified `true`), `1`, `-1`, `"x"`, `null`,
/// `undefined` (the global), `void 0`.
pub fn const_of(e: &Expression) -> Option<Const> {
    match unwrap(e) {
        Expression::BooleanLiteral(b) => Some(Const::Bool(b.value)),
        Expression::NumericLiteral(n) => Some(Const::Num(n.value.to_bits())),
        Expression::StringLiteral(s) => Some(Const::Str(s.value.to_string())),
        Expression::NullLiteral(_) => Some(Const::Null),
        Expression::Identifier(id) if id.name == "undefined" => Some(Const::Undefined),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            t.quasis.first().map(|q| Const::Str(q.value.cooked.as_ref().unwrap_or(&q.value.raw).to_string()))
        }
        Expression::UnaryExpression(u) => match u.operator {
            UnaryOperator::Void => Some(Const::Undefined),
            UnaryOperator::LogicalNot => const_of(&u.argument).map(|c| Const::Bool(!c.truthy())),
            UnaryOperator::UnaryNegation => match const_of(&u.argument)? {
                Const::Num(b) => Some(Const::Num((-f64::from_bits(b)).to_bits())),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}
