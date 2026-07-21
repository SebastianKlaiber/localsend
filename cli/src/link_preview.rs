use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use linkify::{LinkFinder, LinkKind};
use reqwest::header::{CONTENT_TYPE, LOCATION};
use reqwest::{StatusCode, Url, redirect::Policy};
use scraper::{Html, Selector};

use crate::model::LinkPreview;

const MAX_REDIRECTS: usize = 5;
const MAX_HTML_BYTES: usize = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Default)]
pub struct LinkPreviewFetcher {
    allow_private_networks: bool,
}

impl LinkPreviewFetcher {
    pub async fn fetch_from_message(&self, message: &str) -> Result<Option<LinkPreview>> {
        let Some(url) = first_http_url(message) else {
            return Ok(None);
        };
        self.fetch(url).await.map(Some)
    }

    async fn fetch(&self, mut url: Url) -> Result<LinkPreview> {
        for redirect_count in 0..=MAX_REDIRECTS {
            validate_url(&url)?;
            let host = url
                .host_str()
                .ok_or_else(|| anyhow!("link has no host"))?
                .to_string();
            let port = url
                .port_or_known_default()
                .ok_or_else(|| anyhow!("link has no usable port"))?;
            let addresses =
                resolve_safe_addresses(&host, port, self.allow_private_networks).await?;

            let client = reqwest::Client::builder()
                .redirect(Policy::none())
                .no_proxy()
                .timeout(REQUEST_TIMEOUT)
                .user_agent("LocalSend-LinkPreview/1.0")
                .resolve_to_addrs(&host, &addresses)
                .build()?;
            let response = client.get(url.clone()).send().await?;

            if response.status().is_redirection() {
                if redirect_count == MAX_REDIRECTS {
                    bail!("link redirected too many times");
                }
                let location = response
                    .headers()
                    .get(LOCATION)
                    .context("link redirect omitted Location")?
                    .to_str()
                    .context("link redirect Location is invalid")?;
                url = url.join(location).context("link redirect is invalid")?;
                continue;
            }

            if response.status() != StatusCode::OK {
                bail!("link returned HTTP {}", response.status());
            }
            let is_html = response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| {
                    let value = value.to_ascii_lowercase();
                    value.starts_with("text/html") || value.starts_with("application/xhtml+xml")
                });
            if !is_html {
                bail!("link did not return HTML");
            }

            let html = read_bounded(response).await?;
            let text = String::from_utf8_lossy(&html);
            let mut preview = parse_preview(&url, &text);
            sanitize_asset_urls(&mut preview, self.allow_private_networks).await;
            return Ok(preview);
        }

        unreachable!("redirect loop always returns or errors")
    }

    #[cfg(test)]
    pub(crate) fn allowing_private_networks() -> Self {
        Self {
            allow_private_networks: true,
        }
    }
}

fn first_http_url(message: &str) -> Option<Url> {
    let mut finder = LinkFinder::new();
    finder.kinds(&[LinkKind::Url]);
    finder.links(message).find_map(|link| {
        let url = Url::parse(link.as_str()).ok()?;
        matches!(url.scheme(), "http" | "https").then_some(url)
    })
}

fn validate_url(url: &Url) -> Result<()> {
    if !matches!(url.scheme(), "http" | "https") {
        bail!("only HTTP(S) links can be previewed");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("links containing credentials cannot be previewed");
    }
    if url.host_str().is_none() {
        bail!("link has no host");
    }
    Ok(())
}

async fn resolve_safe_addresses(
    host: &str,
    port: u16,
    allow_private_networks: bool,
) -> Result<Vec<SocketAddr>> {
    let addresses = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("could not resolve link host {host}"))?;
    let addresses = addresses
        .into_iter()
        .filter(|address| allow_private_networks || is_public_ip(address.ip()))
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        bail!("link host resolves only to a private or reserved address");
    }
    Ok(addresses)
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 240)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(ipv4);
    }
    let segments = ip.segments();
    !(ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] == 0x2001 && segments[1] == 0x0db8))
}

async fn read_bounded(response: reqwest::Response) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_HTML_BYTES as u64)
    {
        bail!("link preview HTML is too large");
    }

    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if bytes.len().saturating_add(chunk.len()) > MAX_HTML_BYTES {
            bail!("link preview HTML is too large");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn parse_preview(url: &Url, html: &str) -> LinkPreview {
    let document = Html::parse_document(html);
    let asset_base = base_url(&document)
        .and_then(|value| url.join(&value).ok())
        .unwrap_or_else(|| url.clone());
    let title = meta_content(&document, "property", "og:title")
        .or_else(|| meta_content(&document, "name", "twitter:title"))
        .or_else(|| element_text(&document, "title"))
        .and_then(|value| clean_text(&value, 300));
    let description = meta_content(&document, "property", "og:description")
        .or_else(|| meta_content(&document, "name", "twitter:description"))
        .or_else(|| meta_content(&document, "name", "description"))
        .and_then(|value| clean_text(&value, 1_000));
    let image_url = meta_content(&document, "property", "og:image")
        .or_else(|| meta_content(&document, "name", "twitter:image"))
        .and_then(|value| resolve_http_url(&asset_base, &value));
    let site_name = meta_content(&document, "property", "og:site_name")
        .and_then(|value| clean_text(&value, 200))
        .or_else(|| url.host_str().map(ToString::to_string));
    let favicon_url = favicon(&document).and_then(|value| resolve_http_url(&asset_base, &value));

    LinkPreview {
        url: url.to_string(),
        title,
        description,
        image_url,
        site_name,
        favicon_url,
    }
}

async fn sanitize_asset_urls(preview: &mut LinkPreview, allow_private_networks: bool) {
    if let Some(url) = &preview.image_url
        && !asset_url_is_safe(url, allow_private_networks).await
    {
        preview.image_url = None;
    }
    if let Some(url) = &preview.favicon_url
        && !asset_url_is_safe(url, allow_private_networks).await
    {
        preview.favicon_url = None;
    }
}

async fn asset_url_is_safe(value: &str, allow_private_networks: bool) -> bool {
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if validate_url(&url).is_err() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let Some(port) = url.port_or_known_default() else {
        return false;
    };
    resolve_safe_addresses(host, port, allow_private_networks)
        .await
        .is_ok()
}

fn meta_content(document: &Html, attribute: &str, value: &str) -> Option<String> {
    let selector = Selector::parse(&format!("meta[{attribute}=\"{value}\"]")).ok()?;
    document
        .select(&selector)
        .find_map(|element| element.value().attr("content").map(ToString::to_string))
}

fn element_text(document: &Html, tag: &str) -> Option<String> {
    let selector = Selector::parse(tag).ok()?;
    document
        .select(&selector)
        .next()
        .map(|element| element.text().collect::<Vec<_>>().join(" "))
}

fn favicon(document: &Html) -> Option<String> {
    let selector = Selector::parse("link[href]").ok()?;
    document.select(&selector).find_map(|element| {
        let rel = element.value().attr("rel")?;
        rel.split_ascii_whitespace()
            .any(|part| part.eq_ignore_ascii_case("icon"))
            .then(|| element.value().attr("href").map(ToString::to_string))
            .flatten()
    })
}

fn base_url(document: &Html) -> Option<String> {
    let selector = Selector::parse("base[href]").ok()?;
    document
        .select(&selector)
        .next()
        .and_then(|element| element.value().attr("href"))
        .map(ToString::to_string)
}

fn resolve_http_url(base: &Url, value: &str) -> Option<String> {
    let url = base.join(value.trim()).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.to_string())
}

fn clean_text(value: &str, max_chars: usize) -> Option<String> {
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return None;
    }
    Some(normalized.chars().take(max_chars).collect())
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn fetches_open_graph_preview_over_http() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 2048];
            let _ = socket.read(&mut request).await.unwrap();
            let html = r#"<!doctype html><html><head>
                <meta property="og:title" content="LocalSend News">
                <meta property="og:description" content="Share files nearby">
                <meta property="og:image" content="/cover.png">
                <meta property="og:site_name" content="LocalSend">
                <link rel="icon" href="/favicon.ico">
                <title>Fallback title</title>
                </head></html>"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                html.len(),
                html
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        let preview = LinkPreviewFetcher::allowing_private_networks()
            .fetch_from_message(&format!("See http://{address}/story today"))
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();

        assert_eq!(preview.title.as_deref(), Some("LocalSend News"));
        assert_eq!(preview.description.as_deref(), Some("Share files nearby"));
        assert_eq!(preview.site_name.as_deref(), Some("LocalSend"));
        assert_eq!(
            preview.image_url.as_deref(),
            Some(format!("http://{address}/cover.png").as_str())
        );
        assert_eq!(
            preview.favicon_url.as_deref(),
            Some(format!("http://{address}/favicon.ico").as_str())
        );
    }

    #[tokio::test]
    async fn blocks_private_network_targets_by_default() {
        let error = LinkPreviewFetcher::default()
            .fetch_from_message("http://127.0.0.1/private")
            .await
            .unwrap_err();
        assert!(error.to_string().contains("private or reserved"));
    }

    #[test]
    fn recognizes_wrapped_link_and_rejects_non_http_schemes() -> Result<(), Infallible> {
        assert_eq!(
            first_http_url("Open (https://example.com/page), please")
                .unwrap()
                .as_str(),
            "https://example.com/page"
        );
        assert!(first_http_url("file:///etc/passwd").is_none());
        assert_eq!(
            first_http_url("Read https://example.com/story.")
                .unwrap()
                .as_str(),
            "https://example.com/story"
        );
        assert_eq!(
            first_http_url("https://en.wikipedia.org/wiki/LocalSend_(software)")
                .unwrap()
                .as_str(),
            "https://en.wikipedia.org/wiki/LocalSend_(software)"
        );
        Ok(())
    }

    #[test]
    fn classifies_reserved_addresses() {
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_public_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
        let _: SocketAddr = "127.0.0.1:80".parse().unwrap();
    }
}
