//! GraphQL operations: names, variables and persisted-query hashes.
//!
//! Three shapes show up in real bundles:
//! - document text in tagged templates (`gql\`query GetUser($id: ID!) {…}\``, the tag
//!   is often renamed by the minifier, so we go by content) or plain strings;
//! - documents precompiled to AST objects by graphql-tag/Apollo build plugins:
//!   `{kind:"OperationDefinition",operation:"query",name:{kind:"Name",value:"GetUser"},…}`;
//! - persisted queries: `{persistedQuery:{version:1,sha256Hash:"…"}}`.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use jsintel_core::GraphqlOp;
use oxc_ast::ast::{
    Expression, ObjectExpression, ObjectPropertyKind, StringLiteral, TaggedTemplateExpression,
    TemplateLiteral,
};
use oxc_ast_visit::{Visit, walk};
use regex::Regex;

use crate::LineIndex;
use crate::bindings::object_prop;
use crate::tpl::unwrap;

static OP_HEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)(?:^|[^\w$])(query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]*)?\s*(\([^()]*\))?\s*(?:@[^{]*)?\{").unwrap()
});
static VAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$([_A-Za-z][_0-9A-Za-z]*)\s*:").unwrap());
static HEX64: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{64}$").unwrap());

/// Operations in a GraphQL document. Anonymous shorthand (`{ me { id } }`) is too
/// generic to recognise in arbitrary strings and is ignored.
pub fn parse_document(text: &str) -> Vec<(String, Option<String>, Vec<String>)> {
    if !text.contains('}') {
        return vec![];
    }
    OP_HEAD
        .captures_iter(text)
        .filter(|c| c.get(2).is_some() || c.get(3).is_some())
        .map(|c| {
            let vars = c
                .get(3)
                .map(|v| VAR.captures_iter(v.as_str()).map(|m| m[1].to_string()).collect())
                .unwrap_or_default();
            (c[1].to_string(), c.get(2).map(|m| m.as_str().to_string()), vars)
        })
        .collect()
}

pub struct GraphqlVisitor<'s> {
    lines: &'s LineIndex,
    seen: BTreeSet<(String, Option<String>, Option<String>)>,
    /// Persisted-query hashes already reported (with their request's name, when known).
    hashes: BTreeSet<String>,
    pub out: Vec<GraphqlOp>,
}

impl<'s> GraphqlVisitor<'s> {
    pub fn new(lines: &'s LineIndex) -> Self {
        GraphqlVisitor { lines, seen: BTreeSet::new(), hashes: BTreeSet::new(), out: Vec::new() }
    }

    fn push(&mut self, op: GraphqlOp) {
        if self.seen.insert((op.operation.clone(), op.name.clone(), op.hash.clone())) {
            self.out.push(op);
        }
    }

    fn from_text(&mut self, text: &str, at: u32) {
        for (operation, name, variables) in parse_document(text) {
            let document = Some(text.trim().to_string()).filter(|d| d.len() <= 8192);
            self.push(GraphqlOp { operation, name, variables, hash: None, document, location: self.lines.locate(at) });
        }
    }
}

fn template_text(t: &TemplateLiteral) -> String {
    // Interpolations are usually fragment documents; keep a placeholder.
    let mut out = String::new();
    for (i, q) in t.quasis.iter().enumerate() {
        out.push_str(q.value.cooked.as_ref().unwrap_or(&q.value.raw));
        if i + 1 < t.quasis.len() {
            out.push_str(" ${…} ");
        }
    }
    out
}

fn str_prop<'a>(e: &'a Expression, key: &str) -> Option<&'a str> {
    match unwrap(object_prop(e, key)?) {
        Expression::StringLiteral(s) => Some(s.value.as_str()),
        _ => None,
    }
}

impl<'a> Visit<'a> for GraphqlVisitor<'_> {
    fn visit_tagged_template_expression(&mut self, it: &TaggedTemplateExpression<'a>) {
        self.from_text(&template_text(&it.quasi), it.span.start);
        // The quasi is handled; still walk the tag and interpolations.
        self.visit_expression(&it.tag);
        for e in &it.quasi.expressions {
            self.visit_expression(e);
        }
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        self.from_text(&template_text(it), it.span.start);
        walk::walk_template_literal(self, it);
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        let v = it.value.as_str();
        if v.len() > 12 && (v.contains("query") || v.contains("mutation") || v.contains("subscription")) {
            self.from_text(v, it.span.start);
        }
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        let props = &it.properties;
        let find = |key: &str| {
            props.iter().find_map(|p| match p {
                ObjectPropertyKind::ObjectProperty(p)
                    if !p.computed && p.key.static_name().as_deref() == Some(key) =>
                {
                    Some(&p.value)
                }
                _ => None,
            })
        };
        let kind = find("kind").and_then(|v| match unwrap(v) {
            Expression::StringLiteral(s) => Some(s.value.as_str()),
            _ => None,
        });
        if kind == Some("OperationDefinition") {
            let operation = find("operation")
                .and_then(|v| match unwrap(v) {
                    Expression::StringLiteral(s) => Some(s.value.to_string()),
                    _ => None,
                })
                .unwrap_or_else(|| "query".into());
            let name = find("name").and_then(|n| str_prop(n, "value")).map(str::to_string);
            let mut variables = Vec::new();
            if let Some(Expression::ArrayExpression(arr)) = find("variableDefinitions").map(unwrap) {
                for el in &arr.elements {
                    let Some(def) = el.as_expression() else { continue };
                    if let Some(v) = object_prop(def, "variable")
                        .and_then(|v| object_prop(v, "name"))
                        .and_then(|n| str_prop(n, "value"))
                    {
                        variables.push(v.to_string());
                    }
                }
            }
            self.push(GraphqlOp { operation, name, variables, hash: None, document: None, location: self.lines.locate(it.span.start) });
        }
        // A persisted-query request body names the operation and its variables next to the
        // hash: `{operationName, variables: {…}, extensions: {persistedQuery: {sha256Hash}}}`.
        // Read them from the enclosing request object; the inner `{version, sha256Hash}`
        // object then adds nothing (it is visited after this one).
        let request_hash = find("extensions")
            .and_then(|x| object_prop(x, "persistedQuery"))
            .or_else(|| find("persistedQuery"))
            .and_then(|p| str_prop(p, "sha256Hash"))
            .filter(|h| HEX64.is_match(h));
        if let Some(hash) = request_hash.filter(|h| !self.hashes.contains(*h)) {
            let name = find("operationName").and_then(|v| match unwrap(v) {
                Expression::StringLiteral(s) => Some(s.value.to_string()),
                _ => None,
            });
            let variables = find("variables").map(crate::bindings::object_keys).unwrap_or_default();
            self.hashes.insert(hash.to_string());
            self.push(GraphqlOp {
                operation: "persisted".into(),
                name,
                variables,
                hash: Some(hash.to_string()),
                document: None,
                location: self.lines.locate(it.span.start),
            });
        } else if request_hash.is_some() {
            // `{persistedQuery: {…}}` inside a request already reported
        } else if let Some(hash) = find("sha256Hash").and_then(|v| match unwrap(v) {
            Expression::StringLiteral(s) if HEX64.is_match(&s.value) => Some(s.value.to_string()),
            _ => None,
        }) {
            if !self.hashes.contains(&hash) {
                self.hashes.insert(hash.clone());
                self.push(GraphqlOp {
                    operation: "persisted".into(),
                    name: None,
                    variables: vec![],
                    hash: Some(hash),
                    document: None,
                    location: self.lines.locate(it.span.start),
                });
            }
        }
        walk::walk_object_expression(self, it);
    }
}
