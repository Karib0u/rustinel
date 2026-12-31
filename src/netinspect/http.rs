//! The host a cleartext HTTP/1.x request names.

use super::wire::Progress;

/// The start of an HTTP/1.x request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// The raw `Host` header, without its port.
    pub host: Option<Vec<u8>>,
}

/// Reads one request up to its `Host` header.
#[derive(Debug, Default)]
pub struct RequestReader {
    line: Vec<u8>,
    /// Lines read, the request line included.
    lines: usize,
    finished: Option<Progress>,
}

impl RequestReader {
    pub fn buffered(&self) -> usize {
        self.line.len()
    }

    /// Read the next in-order bytes of the stream.
    pub fn push(&mut self, data: &[u8], request: &mut Option<Request>) -> Progress {
        if let Some(finished) = self.finished {
            return finished;
        }
        let mut rest = data;
        while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
            self.line.extend_from_slice(&rest[..end]);
            rest = &rest[end + 1..];
            let line = std::mem::take(&mut self.line);
            if let Some(progress) = self.read_line(line.trim_ascii_end(), request) {
                self.finished = Some(progress);
                return progress;
            }
        }
        self.line.extend_from_slice(rest);
        Progress::NeedMore
    }

    fn read_line(&mut self, line: &[u8], request: &mut Option<Request>) -> Option<Progress> {
        self.lines += 1;
        if self.lines == 1 {
            let version = line.rsplit(|byte| *byte == b' ').next()?;
            return (!version.starts_with(b"HTTP/1.")).then_some(Progress::Unrecognized);
        }
        if line.is_empty() {
            *request = Some(Request::default());
            return Some(Progress::Done);
        }
        let colon = line.iter().position(|byte| *byte == b':')?;
        if !line[..colon].eq_ignore_ascii_case(b"host") {
            return None;
        }
        let host = without_port(line[colon + 1..].trim_ascii());
        *request = Some(Request {
            host: (!host.is_empty()).then(|| host.to_vec()),
        });
        Some(Progress::Done)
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

    fn read(stream: &[u8], step: usize) -> (Option<Request>, Progress) {
        let mut reader = RequestReader::default();
        let mut request = None;
        let mut progress = Progress::NeedMore;
        for chunk in stream.chunks(step) {
            progress = reader.push(chunk, &mut request);
        }
        (request, progress)
    }

    #[test]
    fn the_host_is_read_at_every_segment_size() {
        let stream =
            b"GET /a HTTP/1.1\r\nUser-Agent: x\r\nhOsT:  bad.example.test:8080 \r\nA: b\r\n\r\n";
        for step in 1..stream.len() {
            let (request, progress) = read(stream, step);
            assert_eq!(progress, Progress::Done, "{step}");
            assert_eq!(
                request.unwrap().host.as_deref(),
                Some(&b"bad.example.test"[..]),
                "{step}"
            );
        }
    }

    #[test]
    fn a_request_can_name_no_host_or_an_address() {
        let (request, progress) = read(b"GET / HTTP/1.0\r\n\r\n", 5);
        assert_eq!(
            (request, progress),
            (Some(Request::default()), Progress::Done)
        );
        let (request, _) = read(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n", 5);
        assert_eq!(request.unwrap().host.as_deref(), Some(&b"2001:db8::1"[..]));
    }

    #[test]
    fn a_line_that_is_not_a_request_is_rejected() {
        assert_eq!(read(b"GET lost\r\n", 3).1, Progress::Unrecognized);
    }
}
