//! Structural features of a JavaScript file for library version attribution: function-level
//! fingerprints and string literals, hashed. The release database (`vdb`) stores the same features
//! for every release of a package; the builder (`examples/fnfp.rs`, `tools/libfp/versions_db.py`)
//! and the scanner compute them with this code, so the hashes agree.
//!
//! **Function fingerprint**: per function (inner functions are separate functions), the ordered
//! sequence of property operations — reads `r:name`, writes `w:name` (assignment targets,
//! object-literal keys), calls `c:name` — on static names and computed string keys, leaving out
//! built-in objects (`Math.max`, `Object.keys`). Minifiers rename variables but keep property
//! names and the order of operations (the observation DEBUN, ASE 2025, builds on). Measured on
//! 160 npm packages: 83 % of a release's fingerprints survive a different build of it, and they
//! are 2.4× more release-specific than strings. Functions with fewer than [`MIN_OPS`] operations
//! give no fingerprint.
//!
//! **String feature**: a string literal (or template part) of 4–200 characters, as the syntax
//! tree has it (escapes decoded).

use std::collections::BTreeSet;

use oxc_allocator::Allocator;
use oxc_ast::ast::{AssignmentTarget, Expression, ObjectPropertyKind, Program, PropertyKey, SimpleAssignmentTarget};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::SourceType;
use oxc_syntax::scope::ScopeFlags;

pub const MIN_OPS: usize = 6;

const BUILTINS: &[&str] = &[
    "Math", "Object", "Array", "JSON", "Number", "String", "Promise", "Reflect", "Symbol", "console", "Date", "RegExp",
    "Boolean", "Error", "Map", "Set", "WeakMap", "WeakSet", "Proxy", "Intl", "BigInt",
];

/// FNV-1a, 64 bits, over a domain tag and the bytes: stable across platforms and versions.
pub fn fnv64(tag: &[u8], bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in tag.iter().chain(bytes) {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// The hash of a string feature.
pub fn string_hash(s: &str) -> u64 {
    fnv64(b"s:", s.as_bytes())
}

/// Features of one file: (hash, source offset), sorted by hash, one entry per distinct hash (the
/// first occurrence).
#[derive(Debug, Default, Clone)]
pub struct Features {
    pub functions: Vec<(u64, u32)>,
    pub strings: Vec<(u64, u32)>,
    /// String literal values of 10–160 characters (the identity index's candidates).
    pub literals: BTreeSet<String>,
    /// Functions seen (with or without a fingerprint).
    pub function_count: usize,
}

/// A function being read: the running FNV-1a state over `f:` and its operations joined by
/// spaces (the same bytes as hashing the joined text, without building it), and the count.
struct Frame {
    hash: u64,
    ops: usize,
    at: u32,
}

const FNV_OFFSET: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

fn feed(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

impl Frame {
    fn new(at: u32) -> Frame {
        Frame { hash: feed(FNV_OFFSET, b"f:"), ops: 0, at }
    }
}

#[derive(Default)]
struct Collector {
    stack: Vec<Frame>,
    functions: Vec<(u64, u32)>,
    strings: Vec<(u64, u32)>,
    literals: BTreeSet<String>,
    function_count: usize,
    /// collect literal texts (the builders need them; the scanner only hashes)
    keep_literals: bool,
}

impl Collector {
    fn op(&mut self, kind: char, name: &str) {
        if let Some(f) = self.stack.last_mut() {
            if f.ops > 0 {
                f.hash = feed(f.hash, b" ");
            }
            f.hash = feed(f.hash, &[kind as u8, b':']);
            f.hash = feed(f.hash, name.as_bytes());
            f.ops += 1;
        }
    }

    fn close(&mut self) {
        if let Some(f) = self.stack.pop() {
            self.function_count += 1;
            if f.ops >= MIN_OPS {
                self.functions.push((f.hash, f.at));
            }
        }
    }

    fn string(&mut self, s: &str, at: u32) {
        let n = s.chars().count();
        if (4..=200).contains(&n) && !s.bytes().all(|b| b.is_ascii_digit()) {
            self.strings.push((string_hash(s), at));
        }
        if self.keep_literals && (10..=160).contains(&n) {
            self.literals.insert(s.to_string());
        }
    }
}

fn builtin(e: &Expression) -> bool {
    matches!(e.without_parentheses(), Expression::Identifier(i) if BUILTINS.contains(&i.name.as_str()))
}

impl<'a> Visit<'a> for Collector {
    fn visit_string_literal(&mut self, it: &oxc_ast::ast::StringLiteral<'a>) {
        self.string(&it.value, it.span.start);
    }

    fn visit_template_literal(&mut self, it: &oxc_ast::ast::TemplateLiteral<'a>) {
        for q in &it.quasis {
            if let Some(c) = &q.value.cooked {
                self.string(c, q.span.start);
            }
        }
        walk::walk_template_literal(self, it);
    }

    fn visit_function(&mut self, it: &oxc_ast::ast::Function<'a>, flags: ScopeFlags) {
        self.stack.push(Frame::new(it.span.start));
        walk::walk_function(self, it, flags);
        self.close();
    }

    fn visit_arrow_function_expression(&mut self, it: &oxc_ast::ast::ArrowFunctionExpression<'a>) {
        self.stack.push(Frame::new(it.span.start));
        walk::walk_arrow_function_expression(self, it);
        self.close();
    }

    fn visit_assignment_expression(&mut self, it: &oxc_ast::ast::AssignmentExpression<'a>) {
        // the right side runs first
        self.visit_expression(&it.right);
        match &it.left {
            AssignmentTarget::StaticMemberExpression(m) => {
                self.visit_expression(&m.object);
                if !builtin(&m.object) {
                    self.op('w', &m.property.name);
                }
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                self.visit_expression(&m.object);
                match &m.expression {
                    Expression::StringLiteral(s) if !builtin(&m.object) => {
                        self.op('w', &s.value);
                        self.string(&s.value, s.span.start);
                    }
                    e => self.visit_expression(e),
                }
            }
            other => {
                if !matches!(other.as_simple_assignment_target(), Some(SimpleAssignmentTarget::AssignmentTargetIdentifier(_))) {
                    walk::walk_assignment_target(self, other);
                }
            }
        }
    }

    fn visit_call_expression(&mut self, it: &oxc_ast::ast::CallExpression<'a>) {
        for a in &it.arguments {
            self.visit_argument(a);
        }
        match it.callee.without_parentheses() {
            Expression::StaticMemberExpression(m) => {
                self.visit_expression(&m.object);
                if !builtin(&m.object) {
                    self.op('c', &m.property.name);
                }
            }
            Expression::ComputedMemberExpression(m) => {
                self.visit_expression(&m.object);
                match &m.expression {
                    Expression::StringLiteral(s) if !builtin(&m.object) => {
                        self.op('c', &s.value);
                        self.string(&s.value, s.span.start);
                    }
                    e => self.visit_expression(e),
                }
            }
            e => self.visit_expression(e),
        }
    }

    fn visit_static_member_expression(&mut self, it: &oxc_ast::ast::StaticMemberExpression<'a>) {
        self.visit_expression(&it.object);
        if !builtin(&it.object) {
            self.op('r', &it.property.name);
        }
    }

    fn visit_computed_member_expression(&mut self, it: &oxc_ast::ast::ComputedMemberExpression<'a>) {
        self.visit_expression(&it.object);
        match &it.expression {
            Expression::StringLiteral(s) if !builtin(&it.object) => {
                self.op('r', &s.value);
                self.string(&s.value, s.span.start);
            }
            e => self.visit_expression(e),
        }
    }

    fn visit_object_expression(&mut self, it: &oxc_ast::ast::ObjectExpression<'a>) {
        for p in &it.properties {
            match p {
                ObjectPropertyKind::ObjectProperty(p) => {
                    self.visit_expression(&p.value);
                    match &p.key {
                        PropertyKey::StaticIdentifier(id) if !p.computed => self.op('w', &id.name),
                        PropertyKey::StringLiteral(s) => {
                            self.op('w', &s.value);
                            self.string(&s.value, s.span.start);
                        }
                        k => self.visit_property_key(k),
                    }
                }
                ObjectPropertyKind::SpreadProperty(s) => self.visit_expression(&s.argument),
            }
        }
    }
}

fn finish(mut c: Collector) -> Features {
    c.close(); // top level
    let dedup = |mut v: Vec<(u64, u32)>| {
        v.sort_unstable();
        v.dedup_by_key(|x| x.0);
        v
    };
    Features { functions: dedup(c.functions), strings: dedup(c.strings), literals: c.literals, function_count: c.function_count }
}

/// Features of a parsed program (hashes only; `literals` stays empty).
pub fn of_program(program: &Program) -> Features {
    collect(program, false)
}

fn collect(program: &Program, keep_literals: bool) -> Features {
    let mut c = Collector { keep_literals, ..Collector::default() };
    c.stack.push(Frame::new(0)); // top level
    c.visit_program(program);
    finish(c)
}

/// Features of source text, literal texts included (parsed here; errors are tolerated as the
/// parser recovers).
pub fn of_source(src: &str) -> Features {
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, src, SourceType::unambiguous()).parse();
    collect(&parsed.program, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minification_keeps_function_fingerprints() {
        let plain = "function load(options, cb) { var self = this; self.cache.clear(); options.url = self.base + options.path; self.emit('start', options); return self.transport.send(options).then(cb); }";
        let minified = "function a(b,c){var d=this;d.cache.clear();b.url=d.base+b.path;d.emit(\"start\",b);return d.transport.send(b).then(c)}";
        let (p, m) = (of_source(plain), of_source(minified));
        assert_eq!(p.functions.len(), 1);
        assert_eq!(p.functions[0].0, m.functions[0].0);
        assert!(p.strings.iter().any(|s| s.0 == string_hash("start")));
    }

    #[test]
    fn streaming_hash_equals_hash_of_the_joined_operations() {
        let f = of_source("function f(o){o.a.b();o.c=1;o.d.e();o.f=o.g;return o.h}");
        let joined = "r:a c:b w:c r:d c:e r:g w:f r:h";
        assert_eq!(f.functions[0].0, fnv64(b"f:", joined.as_bytes()));
    }

    #[test]
    fn different_code_differs() {
        let a = of_source("function f(o){o.a.b();o.c=1;o.d.e();o.f=o.g;return o.h}");
        let b = of_source("function f(o){o.a.b();o.c=1;o.d.e();o.f=o.g;return o.i}");
        assert_ne!(a.functions[0].0, b.functions[0].0);
    }
}
