use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const DEFAULT_API_URL: &str = "http://ip-api.com/json/";
const IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Endpoint {
    pub fn parse(url: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| format!("unsupported URL scheme (only http:// is supported): {url}"))?;

        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };

        if authority.is_empty() {
            return Err(format!("missing host in URL: {url}"));
        }

        let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let end_bracket = after_bracket
                .find(']')
                .ok_or_else(|| format!("invalid IPv6 host in URL: {url}"))?;
            let h = &after_bracket[..end_bracket];
            let port_part = &after_bracket[end_bracket + 1..];
            let p = if port_part.is_empty() {
                80
            } else if let Some(p_str) = port_part.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in URL: {url}"))?
            } else {
                return Err(format!("invalid authority in URL: {url}"));
            };
            (h.to_string(), p)
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {url}"))?;
            (h.to_string(), p)
        } else {
            (authority.to_string(), 80)
        };

        if host.is_empty() {
            return Err(format!("empty host in URL: {url}"));
        }

        Ok(Self {
            host,
            port,
            path: path_part.to_string(),
        })
    }

    fn host_header(&self) -> String {
        let host_fmt = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 80 {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }

    pub fn path_with_target(&self, target: Option<&str>) -> Result<String, String> {
        let query = match target {
            Some(t) => {
                validate_target(t)?;
                t
            }
            None => "",
        };

        if self.path.ends_with('/') {
            Ok(format!("{}{query}", self.path))
        } else if query.is_empty() {
            Ok(self.path.clone())
        } else {
            Ok(format!("{}/{query}", self.path))
        }
    }
}

pub fn validate_target(target: &str) -> Result<(), String> {
    if target
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#'))
    {
        return Err(format!("invalid IP or hostname: {target:?}"));
    }
    Ok(())
}

pub fn fetch_ip_info(endpoint: &Endpoint, target: Option<&str>) -> Result<String, String> {
    let request_path = endpoint.path_with_target(target)?;
    fetch_path(endpoint, &request_path, None)
}

pub fn get_url(url: &str, family: Option<IpFamily>) -> Result<String, String> {
    let endpoint = Endpoint::parse(url)?;
    fetch_path(&endpoint, &endpoint.path, family)
}

fn fetch_path(
    endpoint: &Endpoint,
    request_path: &str,
    family: Option<IpFamily>,
) -> Result<String, String> {
    let mut stream = connect_with_timeout(&endpoint.host, endpoint.port, IO_TIMEOUT, family)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let request = format!(
        "GET {request_path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ip-info/{}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        endpoint.host_header(),
        env!("CARGO_PKG_VERSION")
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("failed to send HTTP request: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read HTTP response: {e}"))?;

    parse_http_response(&raw)
}

fn connect_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
    family: Option<IpFamily>,
) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve {host}:{port}: {e}"))?
        .filter(|addr| match family {
            Some(IpFamily::V4) => addr.is_ipv4(),
            Some(IpFamily::V6) => addr.is_ipv6(),
            None => true,
        })
        .collect();

    if addrs.is_empty() {
        return match family {
            Some(IpFamily::V4) => Err(format!("no IPv4 addresses resolved for {host}:{port}")),
            Some(IpFamily::V6) => Err(format!("no IPv6 addresses resolved for {host}:{port}")),
            None => Err(format!("no addresses resolved for {host}:{port}")),
        };
    }

    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }

    Err(format!(
        "failed to connect to {host}:{port}: {}",
        last_err.map_or_else(|| "unknown error".to_string(), |e| e.to_string())
    ))
}

fn parse_http_response(raw: &[u8]) -> Result<String, String> {
    let (head_bytes, body_bytes) = if let Some(idx) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..idx], &raw[idx + 4..])
    } else if let Some(idx) = find_subslice(raw, b"\n\n") {
        (&raw[..idx], &raw[idx + 2..])
    } else {
        return Err("malformed HTTP response: missing header terminator".to_string());
    };

    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| "malformed HTTP response: non-UTF-8 headers".to_string())?;
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "malformed HTTP response: empty status line".to_string())?;
    let status_code = parse_status_code(status_line)?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let val = val.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = Some(len);
                }
            }
        }
    }

    let decoded_body = if is_chunked {
        decode_chunked(body_bytes)?
    } else if let Some(len) = content_length {
        if body_bytes.len() < len {
            return Err(format!(
                "truncated HTTP response body: expected {len} bytes, got {}",
                body_bytes.len()
            ));
        }
        body_bytes[..len].to_vec()
    } else {
        body_bytes.to_vec()
    };

    let body_text = String::from_utf8(decoded_body)
        .map_err(|_| "HTTP response body is not valid UTF-8".to_string())?;

    if !(200..300).contains(&status_code) {
        return Err(format!(
            "HTTP request failed with status {status_code}: {}",
            body_text.trim()
        ));
    }

    Ok(body_text)
}

fn parse_status_code(status_line: &str) -> Result<u16, String> {
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| format!("invalid HTTP status line: {status_line}"))?;
    if !version.starts_with("HTTP/") {
        return Err(format!("invalid HTTP status line: {status_line}"));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| format!("missing HTTP status code: {status_line}"))?;
    code_str
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status code: {code_str}"))
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = find_subslice(data, b"\r\n")
            .ok_or_else(|| "malformed chunked response: missing chunk size CRLF".to_string())?;
        let size_line = std::str::from_utf8(&data[..line_end])
            .map_err(|_| "malformed chunked response: invalid chunk size".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size: {size_hex:?}"))?;
        data = &data[line_end + 2..];

        if chunk_size == 0 {
            break;
        }
        if data.len() < chunk_size + 2 {
            return Err("truncated chunked response body".to_string());
        }
        out.extend_from_slice(&data[..chunk_size]);
        if &data[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err("malformed chunked response: missing trailing CRLF".to_string());
        }
        data = &data[chunk_size + 2..];
    }
    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn spawn_single_response_server(
        response: &'static str,
    ) -> (Endpoint, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local port");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).expect("read request");
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            req
        });
        let endpoint = Endpoint::parse(&format!("http://127.0.0.1:{port}/json/")).unwrap();
        (endpoint, handle)
    }

    #[test]
    fn parses_endpoint_urls() {
        let ep = Endpoint::parse(DEFAULT_API_URL).unwrap();
        assert_eq!(ep.host, "ip-api.com");
        assert_eq!(ep.port, 80);
        assert_eq!(ep.path, "/json/");

        let ep2 = Endpoint::parse("http://127.0.0.1:8080/json?fields=status,query").unwrap();
        assert_eq!(ep2.host, "127.0.0.1");
        assert_eq!(ep2.port, 8080);
        assert_eq!(ep2.path, "/json?fields=status,query");

        assert!(Endpoint::parse("https://ip-api.com/json/").is_err());
    }

    #[test]
    fn fetches_content_length_response_and_sends_target_path() {
        let body = r#"{"status":"success","query":"8.8.8.8"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let resp_static: &'static str = Box::leak(resp.into_boxed_str());
        let (endpoint, handle) = spawn_single_response_server(resp_static);

        let got = fetch_ip_info(&endpoint, Some("8.8.8.8")).expect("fetch ok");
        let req = handle.join().unwrap();
        assert!(req.starts_with("GET /json/8.8.8.8 HTTP/1.1\r\n"));
        assert_eq!(got, body);
    }

    #[test]
    fn fetches_chunked_response_for_self_ip() {
        let resp = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "13\r\n",
            "{\"status\":\"success\"\r\n",
            "13\r\n",
            ",\"query\":\"1.1.1.1\"}\r\n",
            "0\r\n",
            "\r\n"
        );
        let (endpoint, handle) = spawn_single_response_server(resp);
        let got = fetch_ip_info(&endpoint, None).expect("fetch ok");
        let req = handle.join().unwrap();
        assert!(req.starts_with("GET /json/ HTTP/1.1\r\n"));
        assert_eq!(got, r#"{"status":"success","query":"1.1.1.1"}"#);
    }

    #[test]
    fn returns_error_on_non_2xx_status() {
        let resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 12\r\n\r\nrate limited";
        let (endpoint, handle) = spawn_single_response_server(resp);
        let err = fetch_ip_info(&endpoint, Some("8.8.8.8")).unwrap_err();
        let _ = handle.join();
        assert!(err.contains("429"));
        assert!(err.contains("rate limited"));
    }

    #[test]
    fn rejects_invalid_targets() {
        assert!(validate_target("8.8.8.8").is_ok());
        assert!(validate_target("2001:4860:4860::8888").is_ok());
        assert!(validate_target("example.com").is_ok());
        assert!(validate_target("8.8.8.8\r\nEvil: 1").is_err());
        assert!(validate_target("8.8.8.8/extra").is_err());
        assert!(validate_target("8.8.8.8?foo=bar").is_err());
        assert!(validate_target("8.8.8.8 ").is_err());
    }
}
