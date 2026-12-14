//! The HTTP client of an OAuth server's rmcp transport.
//!
//! rmcp's `auth_header` setting is fixed for the life of a transport, so a refreshed token
//! would need a reconnect, and dropping a connection aborts the calls still running on it.
//! [`BearerClient`] wraps a `reqwest::Client` and reads the access token from a shared cell
//! on every request instead: a refresh only swaps the string in the cell.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use reqwest::header::{HeaderName, HeaderValue};
use rmcp::model::ClientJsonRpcMessage;
use rmcp::transport::common::client_side_sse::BoxedSseResponse;
use rmcp::transport::streamable_http_client::{
    StreamableHttpClient, StreamableHttpError, StreamableHttpPostResponse,
    StreamableHttpResponseLimits,
};

/// A `reqwest::Client` that sends the current value of a token cell as the bearer token.
/// The `auth_header` rmcp passes in is ignored (the transport is built without one). The
/// token of every request is also written to `sent`, so that a 401 can be answered with a
/// refresh of the token that was really sent, not of one read earlier.
#[derive(Clone)]
pub struct BearerClient {
    pub inner: reqwest::Client,
    pub token: Arc<RwLock<Option<String>>>,
    pub sent: Arc<RwLock<Option<String>>>,
}

impl BearerClient {
    pub fn new(
        inner: reqwest::Client,
        token: Arc<RwLock<Option<String>>>,
        sent: Arc<RwLock<Option<String>>>,
    ) -> Self {
        Self { inner, token, sent }
    }

    fn current(&self) -> Option<String> {
        let t = self.token.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut sent = self.sent.write().unwrap_or_else(|e| e.into_inner());
        if *sent != t {
            *sent = t.clone();
        }
        t
    }
}

impl std::fmt::Debug for BearerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is never printed.
        f.debug_struct("BearerClient").finish_non_exhaustive()
    }
}

impl StreamableHttpClient for BearerClient {
    type Error = reqwest::Error;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        _auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        self.inner
            .post_message(uri, message, session_id, self.current(), custom_headers)
            .await
    }

    async fn post_message_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        _auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        self.inner
            .post_message_with_max_sse_event_size(
                uri,
                message,
                session_id,
                self.current(),
                custom_headers,
                max_sse_event_size,
            )
            .await
    }

    async fn post_message_with_response_limits(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        _auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        limits: StreamableHttpResponseLimits,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        self.inner
            .post_message_with_response_limits(
                uri,
                message,
                session_id,
                self.current(),
                custom_headers,
                limits,
            )
            .await
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session_id: Arc<str>,
        _auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), StreamableHttpError<Self::Error>> {
        self.inner
            .delete_session(uri, session_id, self.current(), custom_headers)
            .await
    }

    async fn get_stream(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        _auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<BoxedSseResponse, StreamableHttpError<Self::Error>> {
        self.inner
            .get_stream(
                uri,
                session_id,
                last_event_id,
                self.current(),
                custom_headers,
            )
            .await
    }

    async fn get_stream_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        _auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<BoxedSseResponse, StreamableHttpError<Self::Error>> {
        self.inner
            .get_stream_with_max_sse_event_size(
                uri,
                session_id,
                last_event_id,
                self.current(),
                custom_headers,
                max_sse_event_size,
            )
            .await
    }
}
