//! Cleartext HTTP/1.x request and response header extraction.
//!
//! Reads only the start line and header block (stopping at the blank `\r\n\r\n`
//! separator or a bounded 4 KiB cap). Message bodies are never buffered.

use super::wire::Progress;

/// Hard ceiling on header bytes retained per HTTP side.
const MAX_HEADER_BYTES: usize = 4_096;
/// Hard ceiling on lines read per HTTP side before concluding.
const MAX_HEADER_LINES: usize = 64;

/// The request start line and headers of an HTTP/1.x exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    pub method: Vec<u8>,
    pub uri: Vec<u8>,
    pub version: Vec<u8>,
    pub request_line: Vec<u8>,
    /// The raw `Host` header, without its port.
    pub host: Option<Vec<u8>>,
    /// The raw `Host` header as sent on the wire (including port if present).
    pub raw_host: Option<Vec<u8>>,
    pub user_agent: Option<Vec<u8>>,
    pub content_type: Option<Vec<u8>>,
    pub cookie: Option<Vec<u8>>,
    pub referer: Option<Vec<u8>>,
    /// Normalized `Name: Value\r\n` header block.
    pub headers: Vec<u8>,
    /// Suricata-style `\r\nName\r\n` header-name buffer.
    pub header_names: Vec<u8>,
}

/// The response status line and headers of an HTTP/1.x exchange.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    pub version: Vec<u8>,
    pub status_code: u16,
    pub status_msg: Vec<u8>,
    pub response_line: Vec<u8>,
    pub headers: Vec<u8>,
    pub header_names: Vec<u8>,
}

/// Both halves of the opening HTTP/1.x transaction on a connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Transaction {
    pub request: Option<Request>,
    pub response: Option<Response>,
}

impl Transaction {
    pub fn is_empty(&self) -> bool {
        self.request.is_none() && self.response.is_none()
    }
}

/// Reads one HTTP/1.x request up to its blank header-terminator line.
#[derive(Debug, Default)]
pub struct RequestReader {
    line: Vec<u8>,
    lines: usize,
    total_bytes: usize,
    building: Option<Request>,
    finished: Option<Progress>,
}

impl RequestReader {
    pub fn buffered(&self) -> usize {
        self.line.len()
    }

    /// Read the next in-order bytes of the client stream.
    pub fn push(&mut self, data: &[u8], tx: &mut Transaction) -> Progress {
        if let Some(finished) = self.finished {
            return finished;
        }
        let mut rest = data;
        while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
            self.line.extend_from_slice(&rest[..end]);
            rest = &rest[end + 1..];
            let line = std::mem::take(&mut self.line);
            if let Some(progress) = self.read_line(line.trim_ascii_end(), tx) {
                self.finished = Some(progress);
                return progress;
            }
        }
        if self.line.len().saturating_add(rest.len()) > MAX_HEADER_BYTES {
            if let Some(req) = self.building.take() {
                tx.request = Some(req);
            }
            self.line.clear();
            self.finished = Some(Progress::Done);
            return Progress::Done;
        }
        self.line.extend_from_slice(rest);
        Progress::NeedMore
    }

    fn read_line(&mut self, line: &[u8], tx: &mut Transaction) -> Option<Progress> {
        self.lines += 1;
        self.total_bytes = self.total_bytes.saturating_add(line.len() + 2);
        if self.lines == 1 {
            let mut parts = line.split(|b| *b == b' ');
            let (Some(method), Some(uri), Some(version)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Some(Progress::Unrecognized);
            };
            if method.is_empty() || uri.is_empty() || !version.starts_with(b"HTTP/1.") {
                return Some(Progress::Unrecognized);
            }
            let req = Request {
                method: method.to_vec(),
                uri: uri.to_vec(),
                version: version.to_vec(),
                request_line: line.to_vec(),
                ..Request::default()
            };
            // Expose the parsed request immediately so even a one-sided capture
            // without a terminating blank line preserves method/URI.
            tx.request = Some(req.clone());
            self.building = Some(req);
            return None;
        }
        if line.is_empty() || self.lines > MAX_HEADER_LINES || self.total_bytes > MAX_HEADER_BYTES {
            if let Some(req) = self.building.take() {
                tx.request = Some(req);
            }
            return Some(Progress::Done);
        }
        if let (Some(req), Some(colon)) =
            (self.building.as_mut(), line.iter().position(|b| *b == b':'))
        {
            let name = line[..colon].trim_ascii();
            let value = line[colon + 1..].trim_ascii();
            if !name.is_empty() {
                if req.headers.len().saturating_add(line.len() + 2) <= MAX_HEADER_BYTES {
                    req.headers.extend_from_slice(line);
                    req.headers.extend_from_slice(b"\r\n");
                }
                if req.header_names.is_empty() {
                    req.header_names.extend_from_slice(b"\r\n");
                }
                if req.header_names.len().saturating_add(name.len() + 2) <= MAX_HEADER_BYTES / 2 {
                    req.header_names.extend_from_slice(name);
                    req.header_names.extend_from_slice(b"\r\n");
                }
                if name.eq_ignore_ascii_case(b"host") && !value.is_empty() {
                    req.raw_host = Some(value.to_vec());
                    let stripped = without_port(value);
                    if !stripped.is_empty() {
                        req.host = Some(stripped.to_vec());
                    }
                } else if name.eq_ignore_ascii_case(b"user-agent") && !value.is_empty() {
                    req.user_agent = Some(value.to_vec());
                } else if name.eq_ignore_ascii_case(b"content-type") && !value.is_empty() {
                    req.content_type = Some(value.to_vec());
                } else if name.eq_ignore_ascii_case(b"cookie") && !value.is_empty() {
                    req.cookie = Some(value.to_vec());
                } else if name.eq_ignore_ascii_case(b"referer") && !value.is_empty() {
                    req.referer = Some(value.to_vec());
                }
                tx.request = Some(req.clone());
            }
        }
        None
    }
}

/// Reads one HTTP/1.x response status line and headers up to `\r\n\r\n`.
#[derive(Debug, Default)]
pub struct ResponseReader {
    line: Vec<u8>,
    lines: usize,
    total_bytes: usize,
    building: Option<Response>,
    finished: Option<Progress>,
}

impl ResponseReader {
    pub fn buffered(&self) -> usize {
        self.line.len()
    }

    /// Read the next in-order bytes of the server stream.
    pub fn push(&mut self, data: &[u8], tx: &mut Transaction) -> Progress {
        if let Some(finished) = self.finished {
            return finished;
        }
        let mut rest = data;
        while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
            self.line.extend_from_slice(&rest[..end]);
            rest = &rest[end + 1..];
            let line = std::mem::take(&mut self.line);
            if let Some(progress) = self.read_line(line.trim_ascii_end(), tx) {
                self.finished = Some(progress);
                return progress;
            }
        }
        if self.line.len().saturating_add(rest.len()) > MAX_HEADER_BYTES {
            if let Some(resp) = self.building.take() {
                tx.response = Some(resp);
            }
            self.line.clear();
            self.finished = Some(Progress::Done);
            return Progress::Done;
        }
        self.line.extend_from_slice(rest);
        Progress::NeedMore
    }

    fn read_line(&mut self, line: &[u8], tx: &mut Transaction) -> Option<Progress> {
        self.lines += 1;
        self.total_bytes = self.total_bytes.saturating_add(line.len() + 2);
        if self.lines == 1 {
            let Some(sp1) = line.iter().position(|b| *b == b' ') else {
                return Some(Progress::Unrecognized);
            };
            let version = &line[..sp1];
            if !version.starts_with(b"HTTP/1.") {
                return Some(Progress::Unrecognized);
            }
            let after_ver = line[sp1 + 1..].trim_ascii_start();
            let (code_bytes, msg_bytes) = match after_ver.iter().position(|b| *b == b' ') {
                Some(sp2) => (&after_ver[..sp2], after_ver[sp2 + 1..].trim_ascii()),
                None => (after_ver, &[][..]),
            };
            let Some(status_code) = std::str::from_utf8(code_bytes)
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|c| (100..=599).contains(c))
            else {
                return Some(Progress::Unrecognized);
            };
            let resp = Response {
                version: version.to_vec(),
                status_code,
                status_msg: msg_bytes.to_vec(),
                response_line: line.to_vec(),
                ..Response::default()
            };
            tx.response = Some(resp.clone());
            self.building = Some(resp);
            return None;
        }
        if line.is_empty() || self.lines > MAX_HEADER_LINES || self.total_bytes > MAX_HEADER_BYTES {
            if let Some(resp) = self.building.take() {
                tx.response = Some(resp);
            }
            return Some(Progress::Done);
        }
        if let (Some(resp), Some(colon)) =
            (self.building.as_mut(), line.iter().position(|b| *b == b':'))
        {
            let name = line[..colon].trim_ascii();
            if !name.is_empty() {
                if resp.headers.len().saturating_add(line.len() + 2) <= MAX_HEADER_BYTES {
                    resp.headers.extend_from_slice(line);
                    resp.headers.extend_from_slice(b"\r\n");
                }
                if resp.header_names.is_empty() {
                    resp.header_names.extend_from_slice(b"\r\n");
                }
                if resp.header_names.len().saturating_add(name.len() + 2) <= MAX_HEADER_BYTES / 2 {
                    resp.header_names.extend_from_slice(name);
                    resp.header_names.extend_from_slice(b"\r\n");
                }
                tx.response = Some(resp.clone());
            }
        }
        None
    }
}

fn without_port(host: &[u8]) -> &[u8] {
    if host.starts_with(b"[") {
        return host
            .iter()
            .position(|byte| *byte == b']')
            .map_or(host, |end| &host[1..end]);
    }
    host.iter()
        .position(|byte| *byte == b':')
        .map_or(host, |colon| &host[..colon])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_request(stream: &[u8], step: usize) -> (Option<Request>, Progress) {
        let mut reader = RequestReader::default();
        let mut tx = Transaction::default();
        let mut progress = Progress::NeedMore;
        for chunk in stream.chunks(step) {
            progress = reader.push(chunk, &mut tx);
        }
        (tx.request, progress)
    }

    fn read_response(stream: &[u8], step: usize) -> (Option<Response>, Progress) {
        let mut reader = ResponseReader::default();
        let mut tx = Transaction::default();
        let mut progress = Progress::NeedMore;
        for chunk in stream.chunks(step) {
            progress = reader.push(chunk, &mut tx);
        }
        (tx.response, progress)
    }

    #[test]
    fn request_fields_are_read_at_every_segment_size() {
        let stream =
            b"POST /gate.php?id=1 HTTP/1.1\r\nUser-Agent: EvilBot/1.0\r\nhOsT:  bad.example.test:8080 \r\nX-Custom: ok\r\n\r\nbody-ignored";
        for step in 1..stream.len() {
            let (request, progress) = read_request(stream, step);
            assert_eq!(progress, Progress::Done, "{step}");
            let req = request.expect("parsed request");
            assert_eq!(req.method, b"POST");
            assert_eq!(req.uri, b"/gate.php?id=1");
            assert_eq!(req.version, b"HTTP/1.1");
            assert_eq!(req.request_line, b"POST /gate.php?id=1 HTTP/1.1");
            assert_eq!(req.host.as_deref(), Some(&b"bad.example.test"[..]));
            assert_eq!(req.raw_host.as_deref(), Some(&b"bad.example.test:8080"[..]));
            assert_eq!(req.user_agent.as_deref(), Some(&b"EvilBot/1.0"[..]));
            assert!(req.header_names.starts_with(b"\r\nUser-Agent\r\nhOsT\r\n"));
        }
    }

    #[test]
    fn response_status_and_headers_are_read_without_body() {
        let stream = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 999999\r\n\r\n<html>";
        for step in 1..stream.len() {
            let (response, progress) = read_response(stream, step);
            assert_eq!(progress, Progress::Done, "{step}");
            let resp = response.expect("parsed response");
            assert_eq!(resp.version, b"HTTP/1.1");
            assert_eq!(resp.status_code, 200);
            assert_eq!(resp.status_msg, b"OK");
            assert_eq!(resp.response_line, b"HTTP/1.1 200 OK");
        }
    }

    #[test]
    fn a_request_can_name_no_host_or_an_address() {
        let (request, progress) = read_request(b"GET / HTTP/1.0\r\n\r\n", 5);
        assert_eq!(progress, Progress::Done);
        let req = request.unwrap();
        assert_eq!(req.method, b"GET");
        assert_eq!(req.uri, b"/");
        assert_eq!(req.host, None);

        let (request, _) = read_request(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n", 5);
        assert_eq!(request.unwrap().host.as_deref(), Some(&b"2001:db8::1"[..]));
    }

    #[test]
    fn a_line_that_is_not_a_request_is_rejected() {
        assert_eq!(read_request(b"GET lost\r\n", 3).1, Progress::Unrecognized);
        assert_eq!(
            read_response(b"HTTP/1.1 abc\r\n", 4).1,
            Progress::Unrecognized
        );
    }
}
