//! Lightweight zero-dependency async HTTP/1.1 + NDJSON `AegisClient` Rust SDK.

use std::net::SocketAddr;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::protocol::{
    CreateSandboxRequest, ExecRequest, ExecStreamEvent, FleetSummaryResponse, ForkSandboxRequest,
    HibernateResponse, SandboxInfo, SnapshotResponse,
};

#[derive(Debug, Clone)]
pub struct AegisClient {
    server_addr: SocketAddr,
    api_key: String,
}

#[derive(Debug)]
pub struct HttpRawResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl AegisClient {
    pub fn new(server_addr: SocketAddr, api_key: impl Into<String>) -> Self {
        Self {
            server_addr,
            api_key: api_key.into(),
        }
    }

    pub async fn create_sandbox(
        &self,
        req: &CreateSandboxRequest,
    ) -> Result<SandboxInfo, (u16, String)> {
        let body = serde_json::to_vec(req).unwrap();
        let resp = self.raw_request("POST", "/v1/sandboxes", &body).await?;
        if resp.status == 201 || resp.status == 200 {
            serde_json::from_slice(&resp.body).map_err(|e| (500, e.to_string()))
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn get_sandbox(&self, id: &str) -> Result<SandboxInfo, (u16, String)> {
        let resp = self
            .raw_request("GET", &format!("/v1/sandboxes/{id}"), &[])
            .await?;
        if resp.status == 200 {
            serde_json::from_slice(&resp.body).map_err(|e| (500, e.to_string()))
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn fork_sandbox(
        &self,
        parent_id: &str,
        label: Option<&str>,
    ) -> Result<SandboxInfo, (u16, String)> {
        let body = serde_json::to_vec(&ForkSandboxRequest {
            label: label.map(str::to_owned),
        })
        .unwrap();
        let resp = self
            .raw_request("POST", &format!("/v1/sandboxes/{parent_id}/fork"), &body)
            .await?;
        if resp.status == 201 || resp.status == 200 {
            serde_json::from_slice(&resp.body).map_err(|e| (500, e.to_string()))
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn snapshot_sandbox(&self, id: &str) -> Result<SnapshotResponse, (u16, String)> {
        let resp = self
            .raw_request("POST", &format!("/v1/sandboxes/{id}/snapshot"), &[])
            .await?;
        if resp.status == 200 {
            serde_json::from_slice(&resp.body).map_err(|e| (500, e.to_string()))
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn hibernate_sandbox(&self, id: &str) -> Result<HibernateResponse, (u16, String)> {
        let resp = self
            .raw_request("POST", &format!("/v1/sandboxes/{id}/hibernate"), &[])
            .await?;
        if resp.status == 200 {
            serde_json::from_slice(&resp.body).map_err(|e| (500, e.to_string()))
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn exec_ndjson(
        &self,
        id: &str,
        req: &ExecRequest,
    ) -> Result<Vec<ExecStreamEvent>, (u16, String)> {
        let body = serde_json::to_vec(req).unwrap();
        let resp = self
            .raw_request("POST", &format!("/v1/sandboxes/{id}/exec"), &body)
            .await?;
        if resp.status != 200 {
            return Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ));
        }
        let text = String::from_utf8_lossy(&resp.body);
        let mut events = Vec::new();
        for line in text.lines() {
            if !line.trim().is_empty() {
                let ev: ExecStreamEvent =
                    serde_json::from_str(line).map_err(|e| (500, e.to_string()))?;
                events.push(ev);
            }
        }
        Ok(events)
    }

    pub async fn put_file(&self, id: &str, path: &str, bytes: &[u8]) -> Result<(), (u16, String)> {
        let uri = format!("/v1/sandboxes/{id}/files?path={path}");
        let resp = self.raw_request("PUT", &uri, bytes).await?;
        if resp.status == 204 || resp.status == 200 {
            Ok(())
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn get_file(&self, id: &str, path: &str) -> Result<Vec<u8>, (u16, String)> {
        let uri = format!("/v1/sandboxes/{id}/files?path={path}");
        let resp = self.raw_request("GET", &uri, &[]).await?;
        if resp.status == 200 {
            Ok(resp.body)
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn delete_sandbox(&self, id: &str) -> Result<(), (u16, String)> {
        let resp = self
            .raw_request("DELETE", &format!("/v1/sandboxes/{id}"), &[])
            .await?;
        if resp.status == 204 || resp.status == 200 {
            Ok(())
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn fleet_summary(&self) -> Result<FleetSummaryResponse, (u16, String)> {
        let resp = self.raw_request("GET", "/v1/fleet/summary", &[]).await?;
        if resp.status == 200 {
            serde_json::from_slice(&resp.body).map_err(|e| (500, e.to_string()))
        } else {
            Err((
                resp.status,
                String::from_utf8_lossy(&resp.body).into_owned(),
            ))
        }
    }

    pub async fn raw_request(
        &self,
        method: &str,
        uri: &str,
        body: &[u8],
    ) -> Result<HttpRawResponse, (u16, String)> {
        let mut stream = TcpStream::connect(self.server_addr)
            .await
            .map_err(|e| (599, e.to_string()))?;

        let content_type = if method == "PUT" {
            "application/octet-stream"
        } else {
            "application/json"
        };
        let req_head = format!(
            "{method} {uri} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.server_addr,
            self.api_key,
            body.len()
        );
        stream
            .write_all(req_head.as_bytes())
            .await
            .map_err(|e| (599, e.to_string()))?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .await
                .map_err(|e| (599, e.to_string()))?;
        }

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .map_err(|e| (599, e.to_string()))?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(500);

        loop {
            let mut h = String::new();
            let n = reader
                .read_line(&mut h)
                .await
                .map_err(|e| (599, e.to_string()))?;
            if n == 0 || h == "\r\n" || h == "\n" {
                break;
            }
        }

        let mut raw_body = Vec::new();
        reader
            .read_to_end(&mut raw_body)
            .await
            .map_err(|e| (599, e.to_string()))?;

        // Handle HTTP/1.1 chunked encoding transparently if used by hyper/axum!
        let decoded = if looks_chunked(&raw_body) {
            decode_chunked(&raw_body)
        } else {
            raw_body
        };

        Ok(HttpRawResponse {
            status,
            body: decoded,
        })
    }
}

fn looks_chunked(b: &[u8]) -> bool {
    if let Some(pos) = b.windows(2).position(|w| w == b"\r\n") {
        if pos > 0 && pos <= 8 {
            if let Ok(hex) = std::str::from_utf8(&b[..pos]) {
                if let Ok(len) = usize::from_str_radix(hex.trim(), 16) {
                    return b.ends_with(b"0\r\n\r\n") && pos + 2 + len <= b.len();
                }
            }
        }
    }
    false
}

fn decode_chunked(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    while let Some(pos) = b.windows(2).position(|w| w == b"\r\n") {
        let Ok(hex) = std::str::from_utf8(&b[..pos]) else {
            break;
        };
        let Ok(len) = usize::from_str_radix(hex.trim(), 16) else {
            break;
        };
        b = &b[pos + 2..];
        if len == 0 || b.len() < len + 2 {
            break;
        }
        out.extend_from_slice(&b[..len]);
        b = &b[len + 2..];
    }
    out
}
