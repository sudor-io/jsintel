//! Response budgets and decoding in crawl mode, on a local in-process server only.

use std::time::Duration;

use jsintel_core::Report;
use jsintel_fetch::{CrawlConfig, crawl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

/// `/` links two scripts: `/big.js` is 2 KB gzip-compressed but over 2 MB decompressed;
/// `/u16.js` is UTF-16LE with a BOM.
async fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf[n..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(k) => n += k,
                    }
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (body, ctype, encoding): (Vec<u8>, &str, Option<&str>) = match path.as_str() {
                    "/big.js" => (include_bytes!("fixtures/big.js.gz").to_vec(), "application/javascript", Some("gzip")),
                    "/u16.js" => {
                        let mut b = vec![0xFF, 0xFE];
                        b.extend("fetch('/api/u16');\n".encode_utf16().flat_map(|u| u.to_le_bytes()));
                        (b, "application/javascript", None)
                    }
                    "/" => (
                        b"<html><script src=\"/big.js\"></script><script src=\"/u16.js\"></script></html>".to_vec(),
                        "text/html",
                        None,
                    ),
                    _ => (b"not found".to_vec(), "text/plain", None),
                };
                let enc = encoding
                    .map(|e| format!("Content-Encoding: {e}\r\n"))
                    .unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n{enc}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });
    base
}

#[tokio::test(flavor = "multi_thread")]
async fn decompressed_size_is_budgeted_and_utf16_is_decoded() {
    let base = serve().await;
    let mut reports: Vec<Report> = Vec::new();
    let cfg = CrawlConfig {
        timeout: Duration::from_secs(5),
        max_bytes: 1 << 20,
        guess_maps: false,
        ..Default::default()
    };
    let stats = crawl(vec![Url::parse(&format!("{base}/")).unwrap()], cfg, |r| {
        reports.push(r)
    })
    .await
    .unwrap();
    // The compressed response is small; the limit applies to what it expands to.
    assert!(
        stats
            .errors
            .iter()
            .any(|e| e.contains("big.js") && e.contains("larger than")),
        "{:?}",
        stats.errors
    );
    assert!(
        !reports
            .iter()
            .any(|r| r.endpoints.iter().any(|e| e.url == "/api/too-big"))
    );
    let u16 = reports
        .iter()
        .find(|r| r.file.ends_with("/u16.js"))
        .expect("u16.js analysed");
    assert_eq!(u16.input.as_ref().unwrap().encoding, "utf-16le");
    assert!(
        u16.endpoints.iter().any(|e| e.url == "/api/u16"),
        "{:?}",
        u16.endpoints
    );
}
