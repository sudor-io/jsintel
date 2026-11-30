use jsintel_analyze::{Options, analyze};
use jsintel_core::Report;

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

fn flows(r: &Report) -> Vec<(String, String)> {
    r.dom_flows.iter().map(|f| (f.sink.clone(), f.source.clone())).collect()
}

fn has(r: &Report, sink: &str, source: &str) {
    assert!(flows(r).iter().any(|(s, src)| s == sink && src == source), "want {sink} <- {source}; got {:?}", flows(r));
}

#[test]
fn direct_and_chained_flows() {
    let r = run(r##"
        el.innerHTML = location.hash.slice(1);
        const p = new URLSearchParams(window.location.search);
        const q = p.get("q");
        document.write("<b>" + q + "</b>");
    "##);
    has(&r, "innerHTML", "location.hash");
    has(&r, "document.write", "location.search");
}

#[test]
fn postmessage_handlers() {
    let r = run(r##"
        window.addEventListener("message", function (e) { out.innerHTML = e.data.html; });
        window.addEventListener("message", (ev) => { if (ev.origin !== "https://ok.example") return; eval(ev.data); });
    "##);
    let f: Vec<_> = r.dom_flows.iter().map(|f| (f.sink.as_str(), f.note.as_deref().unwrap_or(""))).collect();
    assert!(f.contains(&("innerHTML", "no origin check in handler")), "{f:?}");
    assert!(f.iter().any(|(s, n)| *s == "eval" && n.starts_with("origin is checked")), "{f:?}");
}

#[test]
fn jquery_redirect_react() {
    let r = run(r##"
        $("#out").html(location.hash);
        $(decodeURIComponent(location.hash));
        location.href = new URLSearchParams(location.search).get("next");
        jsx("div", { dangerouslySetInnerHTML: { __html: window.name } });
    "##);
    has(&r, "jQuery .html()", "location.hash");
    has(&r, "jQuery(html)", "location.hash");
    has(&r, "location (redirect / javascript: URL)", "location.search");
    has(&r, "dangerouslySetInnerHTML", "window.name");
}

#[test]
fn safe_patterns_are_not_flagged() {
    let r = run(r##"
        el.innerHTML = DOMPurify.sanitize(location.hash);
        el.innerHTML = encodeURIComponent(location.search);
        if (location.hash === "#x") el.innerHTML = "<b>static</b>";
        el.innerHTML = location.hash.length;
        el.innerHTML = location.hostname;
        setTimeout(function () { go(location.hash); }, 10);
        node.append(location.hash);
        const loc = { hash: "a" }; el.innerHTML = loc.hash;
        el.textContent = location.hash;
    "##);
    assert!(r.dom_flows.is_empty(), "{:?}", flows(&r));
}

#[test]
fn local_variables_named_like_globals_are_not_sources() {
    let r = run(r##"
        function C() { const location = useLocation(); el.innerHTML = "" + location; let name = "x"; el.innerHTML = name; }
    "##);
    assert!(r.dom_flows.is_empty(), "{:?}", flows(&r));
}

#[test]
fn taint_through_function_parameters() {
    let r = run(r##"
        function render(html) { document.getElementById("out").innerHTML = html; }
        const ui = { show: (msg) => $("#msg").html(msg) };
        function step(x) { render("<p>" + x + "</p>"); }
        step(location.hash.slice(1));
        ui.show(document.referrer);
        render("static text");
    "##);
    let f = r.dom_flows.iter().find(|f| f.sink == "innerHTML").expect("innerHTML flow");
    assert_eq!(f.source, "location.hash");
    assert_eq!(f.note.as_deref(), Some("via step(); via render()"));
    has(&r, "jQuery .html()", "document.referrer");
    // Only the tainted calls count: one flow per sink, not one per call.
    assert_eq!(r.dom_flows.len(), 2, "{:?}", flows(&r));
}

#[test]
fn class_methods_and_named_message_handler() {
    let r = run(r##"
        class View { update(html) { this.root.innerHTML = html; } }
        const v = new View();
        function onMessage(e) { v.update(e.data.html); }
        window.addEventListener("message", onMessage);
    "##);
    let f = r.dom_flows.iter().find(|f| f.sink == "innerHTML").expect("innerHTML flow");
    assert_eq!(f.source, "postMessage data");
    assert_eq!(f.note.as_deref(), Some("no origin check in handler; via update()"));
}

#[test]
fn sanitised_argument_does_not_taint() {
    let r = run(r##"
        function render(html) { el.innerHTML = html; }
        render(DOMPurify.sanitize(location.hash));
        render(encodeURIComponent(location.search));
    "##);
    assert!(r.dom_flows.is_empty(), "{:?}", flows(&r));
}
