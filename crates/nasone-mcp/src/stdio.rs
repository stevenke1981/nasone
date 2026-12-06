//! Line-level JSON-RPC pre-filter in front of rmcp's line transport
//! (spike deviation D1, Astra's G5 review).
//!
//! rmcp 3.12.1 silently drops a line it cannot parse and answers some
//! structurally invalid messages without `id: null`. This module owns the
//! real input and output streams:
//!
//! ```text
//! input ──► filter ──(valid lines)──► duplex ──► rmcp
//!             │                                   │
//!             └─(-32700 / -32600)──► channel ◄────┘ (rmcp output lines)
//!                                       │
//!                                       ▼
//!                               single writer ──► output
//! ```
//!
//! - unparseable line (bad JSON or not UTF-8) → `-32700`, `id: null`;
//! - valid JSON that is not a JSON-RPC 2.0 message → `-32600`, with the
//!   message's `id` if it is a string or number, else `id: null`;
//! - blank lines are ignored; everything else is forwarded unchanged.
//!
//! Only the writer task touches the output, one whole line at a time, so
//! filter errors and rmcp responses never interleave. Input EOF closes the
//! duplex, rmcp ends, its output drains, and the writer finishes.

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

/// JSON-RPC "Parse error".
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC "Invalid Request".
pub const INVALID_REQUEST: i64 = -32600;

const DUPLEX_CAPACITY: usize = 1 << 16;

/// What to do with one input line.
#[derive(Debug, Clone, PartialEq)]
pub enum LineVerdict {
    /// Pass the (trimmed) line to rmcp.
    Forward,
    /// Ignore (blank line).
    Skip,
    /// Answer with this JSON-RPC error response instead of forwarding.
    Reply(Value),
}

fn error_response(id: Value, code: i64, message: String) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Classifies one input line (without its trailing newline).
pub fn classify(line: &[u8]) -> LineVerdict {
    let Ok(text) = std::str::from_utf8(line) else {
        return LineVerdict::Reply(error_response(
            Value::Null,
            PARSE_ERROR,
            "Parse error: line is not valid UTF-8".into(),
        ));
    };
    let text = text.trim();
    if text.is_empty() {
        return LineVerdict::Skip;
    }
    let value: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return LineVerdict::Reply(error_response(
                Value::Null,
                PARSE_ERROR,
                format!("Parse error: {e}"),
            ));
        }
    };
    match structural_problem(&value) {
        None => LineVerdict::Forward,
        Some(problem) => {
            let id = match value.get("id") {
                Some(id @ (Value::String(_) | Value::Number(_))) => id.clone(),
                _ => Value::Null,
            };
            LineVerdict::Reply(error_response(
                id,
                INVALID_REQUEST,
                format!("Invalid Request: {problem}"),
            ))
        }
    }
}

/// Why `v` is not a JSON-RPC 2.0 request, notification or response.
fn structural_problem(v: &Value) -> Option<&'static str> {
    let Value::Object(obj) = v else {
        return Some("message must be a JSON object (batches are not supported)");
    };
    if obj.get("jsonrpc") != Some(&json!("2.0")) {
        return Some("`jsonrpc` must be \"2.0\"");
    }
    let id_ok = |id: &Value| matches!(id, Value::String(_) | Value::Number(_));
    match (obj.get("method"), obj.get("id")) {
        (Some(Value::String(_)), None) => None,
        (Some(Value::String(_)), Some(id)) if id_ok(id) => None,
        (Some(Value::String(_)), Some(_)) => Some("`id` must be a string or a number"),
        (Some(_), _) => Some("`method` must be a string"),
        (None, Some(id)) if id_ok(id) => {
            if obj.contains_key("result") || obj.contains_key("error") {
                None
            } else {
                Some("missing `method`")
            }
        }
        (None, _) => Some("missing `method`"),
    }
}

async fn write_line<W: AsyncWrite + Unpin>(out: &mut W, line: &[u8]) -> std::io::Result<()> {
    out.write_all(line).await?;
    out.write_all(b"\n").await?;
    out.flush().await
}

/// Runs `run_server` on a filtered line stream built from `input` and
/// `output`. `run_server` receives rmcp's transport (one duplex end) and must
/// return when rmcp's service ends.
pub async fn filtered<I, O, F, Fut, T>(input: I, output: O, run_server: F) -> T
where
    I: AsyncRead + Unpin + Send + 'static,
    O: AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(tokio::io::DuplexStream) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let (ours, theirs) = tokio::io::duplex(DUPLEX_CAPACITY);
    let (from_rmcp, mut to_rmcp) = tokio::io::split(ours);
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // Single writer: the only task that touches `output`.
    let writer = tokio::spawn(async move {
        let mut output = output;
        while let Some(line) = rx.recv().await {
            if let Err(e) = write_line(&mut output, &line).await {
                eprintln!("nas-mcp: cannot write to stdout: {e}");
                break;
            }
        }
    });

    // rmcp output → writer, line by line.
    let pump_tx = tx.clone();
    let pump = tokio::spawn(async move {
        let mut reader = BufReader::new(from_rmcp);
        loop {
            let mut buf = Vec::new();
            match reader.read_until(b'\n', &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                        buf.pop();
                    }
                    if !buf.is_empty() && pump_tx.send(buf).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // input → filter → rmcp or writer. Dropping `to_rmcp` at EOF ends rmcp.
    let filter = tokio::spawn(async move {
        let mut reader = BufReader::new(input);
        loop {
            let mut buf = Vec::new();
            match reader.read_until(b'\n', &mut buf).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    eprintln!("nas-mcp: cannot read stdin: {e}");
                    break;
                }
            }
            while matches!(buf.last(), Some(b'\n' | b'\r')) {
                buf.pop();
            }
            match classify(&buf) {
                LineVerdict::Skip => {}
                LineVerdict::Reply(resp) => {
                    eprintln!(
                        "nas-mcp: rejected input line: {}",
                        resp["error"]["message"].as_str().unwrap_or("")
                    );
                    if tx.send(resp.to_string().into_bytes()).is_err() {
                        break;
                    }
                }
                LineVerdict::Forward => {
                    let trimmed = String::from_utf8_lossy(&buf);
                    if write_line(&mut to_rmcp, trimmed.trim().as_bytes())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = to_rmcp.shutdown().await;
    });

    let result = run_server(theirs).await;
    // rmcp is done: stop reading input, let its output drain, then finish.
    filter.abort();
    let _ = filter.await;
    let _ = pump.await;
    let _ = writer.await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(line: &str) -> Value {
        match classify(line.as_bytes()) {
            LineVerdict::Reply(v) => v,
            other => panic!("{line}: expected a reply, got {other:?}"),
        }
    }

    #[test]
    fn forwards_valid_messages() {
        for line in [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":"a","method":"ping","params":{}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":3,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":4,"error":{"code":1,"message":"x"}}"#,
            "  {\"jsonrpc\":\"2.0\",\"method\":\"x\"}  ",
        ] {
            assert_eq!(classify(line.as_bytes()), LineVerdict::Forward, "{line}");
        }
        assert_eq!(classify(b""), LineVerdict::Skip);
        assert_eq!(classify(b"   "), LineVerdict::Skip);
    }

    #[test]
    fn parse_errors_get_minus_32700_with_null_id() {
        for line in ["not json", "{", r#"{"jsonrpc":"2.0","id":1,"#] {
            let r = reply(line);
            assert_eq!(r["error"]["code"], json!(PARSE_ERROR), "{line}");
            assert_eq!(r["id"], Value::Null);
            assert_eq!(r["jsonrpc"], json!("2.0"));
        }
        let LineVerdict::Reply(r) = classify(&[0xff, 0xfe, b'{']) else {
            panic!("non-UTF-8 must be rejected");
        };
        assert_eq!(r["error"]["code"], json!(PARSE_ERROR));
    }

    #[test]
    fn invalid_requests_get_minus_32600() {
        for line in [
            r#"{"foo":1}"#,
            "[]",
            r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
            "42",
            r#""str""#,
            "null",
            r#"{"jsonrpc":"1.0","method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","method":5}"#,
        ] {
            let r = reply(line);
            assert_eq!(r["error"]["code"], json!(INVALID_REQUEST), "{line}");
            assert_eq!(r["id"], Value::Null, "{line}");
        }
        // An identifiable id is echoed.
        let r = reply(r#"{"jsonrpc":"2.0","id":7}"#);
        assert_eq!(r["error"]["code"], json!(INVALID_REQUEST));
        assert_eq!(r["id"], json!(7));
        let r = reply(r#"{"jsonrpc":"1.0","id":"x","method":"ping"}"#);
        assert_eq!(r["id"], json!("x"));
    }
}
