//! Heuristics for "does this string look like an endpoint?".

const STATIC_EXT: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp", ".woff",
    ".woff2", ".ttf", ".eot", ".otf", ".css", ".scss", ".less", ".mp4", ".webm", ".mp3",
];

const BARE_PREFIXES: &[&str] = &[
    "api/", "rest/", "graphql", "admin/", "internal/", "auth/", "oauth/", "oauth2/", "v1/",
    "v2/", "v3/", "v4/", "rpc/", "ajax/", "ws/",
];

pub fn is_absolute(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    ["http://", "https://", "ws://", "wss://"].iter().any(|p| l.starts_with(p))
}

/// True for absolute URLs and plausible server paths. Holes render as `{x}` and are allowed.
///
/// Also accepted: a path behind an unknown base (`{origin}/api/v1/books/{id}`) and a relative
/// REST path that is being built from a value (`Audio/{id}/universal`): the hole shows the
/// string is assembled into a URL.
pub fn looks_like_endpoint(s: &str) -> bool {
    let s = s.trim();
    // `config.get("url") + "application/" + id + "/message"`: a base that already ends with a
    // slash, then a relative REST path of at least two segments.
    if let Some(rest) = after_leading_holes(s) {
        if relative_rest(rest, false) {
            return true;
        }
    }
    if let Some(rest) = strip_leading_holes(s) {
        // Behind an unknown base the rest must name something: `/{param}` alone does not.
        let literal_word = rest.split('/').any(|g| !g.starts_with('{') && g.chars().filter(char::is_ascii_alphabetic).count() >= 2);
        return rest.len() > 1 && literal_word && looks_like_endpoint(rest);
    }
    if relative_rest(s, true) {
        return true;
    }
    if s.len() < 2 || s.len() > 2048 || s.chars().any(char::is_whitespace) {
        return false;
    }
    if is_absolute(s) {
        // Needs a host with a dot, `localhost` or a hole.
        let rest = s.split_once("://").map(|x| x.1).unwrap_or("");
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        let looks_like_xml_ns = host.ends_with("w3.org") || host.ends_with("xmlsoap.org");
        return !host.is_empty()
            && !looks_like_xml_ns
            && (host.contains('.') || host.starts_with("localhost") || host.contains('{'));
    }
    if s.starts_with("//") {
        return s[2..].split('/').next().is_some_and(|h| h.contains('.'));
    }
    let lower = s.to_ascii_lowercase();
    let path_like = s.starts_with('/') || BARE_PREFIXES.iter().any(|p| lower.starts_with(p));
    if !path_like {
        return false;
    }
    // Regex-ish, glob-ish or markup-ish text. A trailing `/*` is the standard router
    // wildcard (`useMatch("/:owner/:repo/pulls/*")`), not a glob.
    let body = s.strip_suffix("/*").unwrap_or(s);
    if body.contains(['^', '$', '\\', '|', '*', '<', '>', '"', '\'', '`', '[', ']']) {
        return false;
    }
    if !s.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    let path = lower.split(['?', '#']).next().unwrap_or("");
    if STATIC_EXT.iter().any(|e| path.ends_with(e)) {
        return false;
    }
    if filesystem_path(path) {
        return false;
    }
    true
}

/// Server or developer filesystem paths (`/usr/local/bin/node`, `/var/log/syslog`,
/// `/home/user/projects/app`, `/tmp/out.log`, `/dev/null`, `/proc/self/maps`) and
/// framework-internal pages (`/_app`, `/_error`): not URLs a client requests.
///
/// Roots that HTTP APIs also use (`/sys/mounts`, `/bin/api/v1`, `/library/books`,
/// `/applications/{id}`) count as filesystem paths only with a filesystem shape below them:
/// a kernel or device name, a well-known program, a dot-directory or a macOS bundle layout.
fn filesystem_path(path: &str) -> bool {
    const ROOTS: &[&str] = &[
        "/usr/", "/var/log", "/var/lib", "/var/run", "/var/tmp", "/var/cache", "/var/www", "/etc/", "/tmp/", "/opt/", "/private/var",
        "/system/library", "/users/shared",
    ];
    const FILE_EXT: &[&str] = &[".log", ".sock", ".pid", ".conf", ".sh", ".exe", ".dll", ".so", ".dylib", ".plist", ".ini", ".lock", ".bak"];
    if ROOTS.iter().any(|r| path.starts_with(r)) || FILE_EXT.iter().any(|e| path.ends_with(e)) {
        return true;
    }
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let second = segs.get(1).copied().unwrap_or("");
    let shaped = match segs[0] {
        // Linux device nodes, procfs and sysfs top-level directories
        "dev" => {
            matches!(second, "null" | "zero" | "random" | "urandom" | "stdin" | "stdout" | "stderr" | "shm" | "fd" | "pts" | "console" | "ptmx" | "mqueue" | "disk" | "input" | "loop0")
                || second.starts_with("tty")
                || second.starts_with("sd")
                || second.starts_with("nvme")
        }
        "proc" => matches!(second, "self" | "cpuinfo" | "meminfo" | "version" | "mounts" | "sys" | "net" | "stat" | "uptime" | "loadavg") || (!second.is_empty() && second.bytes().all(|b| b.is_ascii_digit())),
        "sys" => matches!(second, "fs" | "class" | "devices" | "kernel" | "block" | "bus" | "module" | "firmware" | "power" | "hypervisor"),
        // a program path: `/bin/sh`, `/sbin/ip` (one segment, no further path)
        "bin" | "sbin" => {
            segs.len() == 2
                && matches!(second, "sh" | "bash" | "zsh" | "dash" | "ksh" | "csh" | "tcsh" | "fish" | "env" | "node" | "python" | "python3" | "perl" | "ruby" | "ls" | "cat" | "echo" | "true" | "false" | "kill" | "ps" | "rm" | "cp" | "mv" | "mkdir" | "chmod" | "chown" | "grep" | "sed" | "awk" | "tar" | "gzip" | "login" | "su" | "sudo" | "ip" | "ifconfig" | "init" | "mount" | "launchctl")
        }
        "root" => second.starts_with('.') || second == "node_modules",
        // macOS: `/Library/Application Support/…`, `/Applications/Safari.app/…`
        "library" => matches!(second, "application support" | "application%20support" | "caches" | "preferences" | "logs" | "frameworks" | "launchagents" | "launchdaemons" | "keychains" | "fonts"),
        "applications" => second.ends_with(".app"),
        _ => false,
    };
    if shaped {
        return true;
    }
    // `/home/<user>/<dir>/…`: a home directory with a typical developer layout below it
    if let Some(rest) = path.strip_prefix("/home/") {
        let segs: Vec<&str> = rest.split('/').collect();
        if segs.len() >= 3 && ["projects", "documents", "downloads", "desktop", "src", "code", "workspace", "dev", "repos", ".config", ".local", ".cache", ".npm", "node_modules"].iter().any(|d| segs[1] == *d) {
            return true;
        }
    }
    matches!(path, "/_app" | "/_error" | "/_document" | "/404" | "/500") || path.starts_with("/_next/")
}

/// `{base}application/{id}` → `application/{id}` (the rest starts with a letter).
fn after_leading_holes(s: &str) -> Option<&str> {
    let mut rest = s;
    while rest.starts_with('{') {
        let close = rest.find('}')?;
        rest = &rest[close + 1..];
    }
    (rest.len() < s.len() && rest.starts_with(|c: char| c.is_ascii_alphabetic())).then_some(rest)
}

/// `{base}/api/x` → `/api/x`; `{a}{b}/x` → `/x`. None when the string does not start with a
/// hole followed by a slash.
fn strip_leading_holes(s: &str) -> Option<&str> {
    let mut rest = s;
    while rest.starts_with('{') {
        let close = rest.find('}')?;
        rest = &rest[close + 1..];
    }
    (rest.len() < s.len() && rest.starts_with('/') && !rest.starts_with("//")).then_some(rest)
}

/// MIME top-level types: `audio/mpeg` is a type, `Audio/{id}/universal` a path.
const MIME_TYPES: &[&str] = &["text", "image", "application", "audio", "video", "font", "multipart", "model", "message"];
/// `and/or`, `true/false`, `yes/no`, `on/off`, `w/o`, `n/a`.
const NOT_PATH_FIRST: &[&str] = &["and", "true", "false", "yes", "no", "on", "off", "w", "n"];

/// A relative REST path: `Users/{id}/Items`, `Collections/{id}`, `Environment/Drives`.
/// Segments are words or holes, the first is a word that is not a MIME type, one word has
/// 3+ letters, and there are at least two segments. With `need_hole`, one segment must be a
/// hole (a value is being built into it); without, the caller has other evidence (an argument
/// of a URL-building function).
pub fn relative_rest(s: &str, need_hole: bool) -> bool {
    if s.starts_with('/') || s.starts_with('.') || s.contains("://") || s.contains(char::is_whitespace) {
        return false;
    }
    let path = s.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    if segs.len() < 2 && !(path.ends_with('/') && need_hole && s.contains('{')) {
        return false;
    }
    let is_hole = |g: &str| g.len() >= 2 && g.starts_with('{') && g.ends_with('}') && !g[1..g.len() - 1].contains(['{', '}']);
    let is_word = |g: &str| {
        g.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && g.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    if segs.iter().any(|g| !(is_hole(g) || is_word(g))) || !is_word(segs[0]) {
        return false;
    }
    let first = segs[0].to_ascii_lowercase();
    if NOT_PATH_FIRST.contains(&first.as_str()) || (segs.len() == 2 && MIME_TYPES.contains(&first.as_str())) {
        return false;
    }
    // YYYY/MM/DD and similar format strings: all segments short upper-case letters.
    if segs.iter().all(|g| g.len() <= 4 && g.chars().all(|c| c.is_ascii_uppercase())) {
        return false;
    }
    if !segs.iter().any(|g| !is_hole(g) && g.chars().filter(|c| c.is_ascii_alphabetic()).count() >= 3) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if STATIC_EXT.iter().any(|e| lower.ends_with(e)) || lower.ends_with(".js") || lower.ends_with(".mjs") {
        return false;
    }
    !need_hole || segs.iter().any(|g| is_hole(g)) || (path.ends_with('/') && s.contains('{'))
}

/// A string naming a JavaScript file we could fetch: `static/js/12.ab.chunk.js`,
/// `./Admin-3f2a.js`, `https://cdn.example.com/app.mjs`. Bare names (`react.js`)
/// are too ambiguous and are ignored.
pub fn is_script_ref(s: &str) -> bool {
    let path = s.split(['?', '#']).next().unwrap_or("");
    s.len() < 1024
        && (path.ends_with(".js") || path.ends_with(".mjs"))
        && path.contains('/')
        && !s.contains(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | '"' | '\'' | '<' | '>' | '*' | '\\'))
        && !path.contains("node_modules/")
}

/// Host part of an absolute URL, unless it is (partly) unresolved.
pub fn host_of(url: &str) -> Option<String> {
    let rest = if is_absolute(url) {
        url.split_once("://")?.1
    } else {
        url.strip_prefix("//")?
    };
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?;
    let host = host.split(':').next()?.to_ascii_lowercase();
    (!host.is_empty() && !host.contains('{') && host.contains('.')).then_some(host)
}

/// Query keys present in a URL template (`/a?x=1&y={y}` → `x`, `y`).
pub fn query_keys(url: &str) -> Vec<String> {
    let Some((_, q)) = url.split_once('?') else { return Vec::new() };
    q.split('#')
        .next()
        .unwrap_or("")
        .split('&')
        .filter_map(|kv| kv.split('=').next())
        .filter(|k| !k.is_empty() && !k.contains('{'))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_heuristics() {
        for ok in ["/api/users", "/v2/orders/{id}", "https://api.example.com/x", "api/v1/me", "//cdn.example.com/a"] {
            assert!(looks_like_endpoint(ok), "{ok}");
        }
        for no in ["/", "application/json", "/^\\d+$/", "/img/logo.png", "a b", "/123", "http://www.w3.org/2000/svg", "text/html"] {
            assert!(!looks_like_endpoint(no), "{no}");
        }
    }

    #[test]
    fn unknown_base_and_relative_paths() {
        for ok in ["{r.originNoSlash}/api/v1/books/{e}/manifest", "{base}{x}/users", "Audio/{e.Id}/universal", "Collections/{n}/Items", "Users/{id}", "{config.url}application/{id}/message", "{base}client/{id}"] {
            assert!(looks_like_endpoint(ok), "{ok}");
        }
        for no in ["{t}/{param}", "{a}", "{prefix}Button", "{base}message", "Next/Previous", "and/or", "YYYY/MM/DD", "image/{fmt}", "@babel/runtime/helpers/esm", "components/{x}.js", "{x}//cdn"] {
            assert!(!looks_like_endpoint(no), "{no}");
        }
        assert!(relative_rest("Environment/DefaultDirectoryBrowser", false));
        assert!(!relative_rest("Environment/DefaultDirectoryBrowser", true));
        assert!(!relative_rest("text/plain", false));
    }

    #[test]
    fn filesystem_roots_need_filesystem_shape() {
        for fs in ["/dev/null", "/dev/tty1", "/proc/self/maps", "/proc/42/status", "/sys/class/net", "/bin/sh", "/usr/bin/env", "/root/.npmrc", "/root/node_modules/x", "/library/caches/app", "/applications/foo.app/contents", "/etc/passwd", "/_error"] {
            assert!(!looks_like_endpoint(fs), "{fs}");
        }
        for api in ["/sys/mounts", "/sys/policies/acl/{name}", "/bin/api/v1", "/bin/report-export", "/dev/projects/{id}", "/proc/orders", "/root/items", "/library/books/{id}", "/applications/{id}/status"] {
            assert!(looks_like_endpoint(api), "{api}");
        }
    }

    #[test]
    fn script_refs() {
        for ok in ["static/js/12.ab.chunk.js", "./Admin-3f2a.js", "/assets/index-x.mjs?v=1", "https://cdn.example.com/a/app.js"] {
            assert!(is_script_ref(ok), "{ok}");
        }
        for no in ["react.js", "a b/c.js", "/x.css", "lib/node_modules/x/index.js", "/api/users"] {
            assert!(!is_script_ref(no), "{no}");
        }
    }

    #[test]
    fn hosts_and_query() {
        assert_eq!(host_of("https://user@api.example.com:8443/x").as_deref(), Some("api.example.com"));
        assert_eq!(host_of("https://{env}.example.com/x"), None);
        assert_eq!(query_keys("/s?q={q}&page=2"), vec!["q", "page"]);
    }
}
