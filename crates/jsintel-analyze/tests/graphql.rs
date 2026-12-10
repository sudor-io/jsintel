use jsintel_analyze::{Options, analyze};
use jsintel_core::Report;

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

fn ops(r: &Report) -> Vec<(String, Option<String>, Vec<String>)> {
    r.graphql.iter().map(|o| (o.operation.clone(), o.name.clone(), o.variables.clone())).collect()
}

#[test]
fn tagged_templates_even_with_minified_tag() {
    let r = run(r#"
        const Q = gql`query GetUser($id: ID!, $withOrders: Boolean = false) { user(id: $id) { id email } }`;
        const M = (0, o.Ps)`mutation DeleteUser($id: ID!) @auth { deleteUser(id: $id) }`;
        const F = gql`fragment UserParts on User { id }`;
    "#);
    assert_eq!(ops(&r), [
        ("query".into(), Some("GetUser".into()), vec!["id".into(), "withOrders".into()]),
        ("mutation".into(), Some("DeleteUser".into()), vec!["id".into()]),
    ]);
    assert!(r.graphql[0].document.as_deref().unwrap().contains("user(id: $id)"));
}

#[test]
fn query_strings_in_fetch_bodies() {
    let r = run(r#"fetch("/graphql",{method:"POST",body:JSON.stringify({query:"subscription OnPrice($sym: String!){price(sym:$sym){v}}",variables:{sym}})});"#);
    assert_eq!(ops(&r), [("subscription".into(), Some("OnPrice".into()), vec!["sym".into()])]);
}

#[test]
fn precompiled_apollo_documents() {
    let r = run(r#"var d={kind:"Document",definitions:[{kind:"OperationDefinition",operation:"mutation",name:{kind:"Name",value:"ResetPassword"},
        variableDefinitions:[{kind:"VariableDefinition",variable:{kind:"Variable",name:{kind:"Name",value:"email"}}}],selectionSet:{}}]};"#);
    assert_eq!(ops(&r), [("mutation".into(), Some("ResetPassword".into()), vec!["email".into()])]);
}

#[test]
fn persisted_query_hashes() {
    let r = run(r#"var e={extensions:{persistedQuery:{version:1,sha256Hash:"ecf4edb46db40b5132295c0291d62fb65d6759a9eedfa4d5d612dd5ec54a6b38"}}};"#);
    assert_eq!(r.graphql.len(), 1);
    assert_eq!(r.graphql[0].operation, "persisted");
}

#[test]
fn prose_is_not_graphql() {
    let r = run(r#"var a="Run a query to find users", b="mutation testing {is fun}", c="{ me { id } }";"#);
    // "mutation testing {" does look like an operation; that's accepted. Prose without braces isn't.
    assert!(r.graphql.iter().all(|o| o.name.as_deref() != Some("to")), "{:?}", r.graphql);
}

#[test]
fn persisted_queries_keep_their_operation_name_and_variables() {
    let h = "bc7f79d4d4869261a2717d5c91b40c52c106d597344994d638baa4eedc18e91b";
    let r = run(&format!(
        r#"fetch("/graphql",{{method:"POST",body:JSON.stringify({{operationName:"FetchAccounts",variables:{{sku,limit:10}},extensions:{{persistedQuery:{{version:1,sha256Hash:"{h}"}}}}}})}});"#
    ));
    assert_eq!(ops(&r), [("persisted".into(), Some("FetchAccounts".into()), vec!["sku".into(), "limit".into()])]);
    assert_eq!(r.graphql[0].hash.as_deref(), Some(h));
    // a bare persisted-query object (no request around it) still reports the hash
    let r = run(&format!(r#"const ext = {{persistedQuery: {{version: 1, sha256Hash: "{h}"}}}};"#));
    assert_eq!(ops(&r), [("persisted".into(), None, vec![])]);
}
