//! The HTTP client of an OAuth server's rmcp transport.
//!
//! rmcp's `auth_header` setting is fixed for the life of a transport, so a refreshed token
//! would need a reconnect, and dropping a connection aborts the calls still running on it.
//! [`BearerClient`] wraps a `reqwest::Client` and reads the access token from a shared cell
//! on every request instead: a refresh only swaps the string in the cell.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::child::looks_like_401;
use reqwest::header::{HeaderName, HeaderValue};
use rmcp::model::ClientJsonRpcMessage;
use rmcp::transport::common::client_side_sse::BoxedSseResponse;
use rmcp::transport::streamable_http_client::{
    StreamableHttpClient, StreamableHttpError, StreamableHttpPostResponse,
    StreamableHttpResponseLimits,
};

/// A `reqwest::Client` that sends the current value of a token cell as the bearer token.
/// The `auth_header` rmcp passes in is ignored (the transport is built without one). When
/// a request is answered with 401, the token that request sent is written to `rejected`, so
/// that the 401 is answered with a refresh of the token that was really rejected. The token
/// of the latest request would be wrong: with calls in flight on two tokens, a request sent
/// after a refresh carries the new token, and refreshing that one again would rotate the
/// refresh token for nothing (or drop a valid token when there is no refresh token).
#[derive(Clone)]
pub struct BearerClient {
    pub inner: reqwest::Client,
    pub token: Arc<RwLock<Option<String>>>,
    pub rejected: Arc<RwLock<Option<String>>>,
}

impl BearerClient {
    pub fn new(
        inner: reqwest::Client,
        token: Arc<RwLock<Option<String>>>,
        rejected: Arc<RwLock<Option<String>>>,
    ) -> Self {
        Self {
            inner,
            token,
            rejected,
        }
    }

    fn current(&self) -> Option<String> {
        self.token.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Pass `r` on; when it is a 401, record `sent`, the token of that request, as rejected.
    fn note<T>(
        &self,
        sent: Option<String>,
        r: Result<T, StreamableHttpError<reqwest::Error>>,
    ) -> Result<T, StreamableHttpError<reqwest::Error>> {
        // A 401 with a challenge header is `AuthRequired`; one without it is a status error.
        let is_401 = match &r {
            Err(StreamableHttpError::AuthRequired(_)) => true,
            Err(e) => looks_like_401(&e.to_string()),
            Ok(_) => false,
        };
        if let (true, Some(t)) = (is_401, sent) {
            *self.rejected.write().unwrap_or_else(|e| e.into_inner()) = Some(t);
        }
        r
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
        let sent = self.current();
        let r = self
            .inner
            .post_message(uri, message, session_id, sent.clone(), custom_headers)
            .await;
        self.note(sent, r)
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
        let sent = self.current();
        let r = self
            .inner
            .post_message_with_max_sse_event_size(
                uri,
                message,
                session_id,
                sent.clone(),
                custom_headers,
                max_sse_event_size,
            )
            .await;
        self.note(sent, r)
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
        let sent = self.current();
        let r = self
            .inner
            .post_message_with_response_limits(
                uri,
                message,
                session_id,
                sent.clone(),
                custom_headers,
                limits,
            )
            .await;
        self.note(sent, r)
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session_id: Arc<str>,
        _auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), StreamableHttpError<Self::Error>> {
        let sent = self.current();
        let r = self
            .inner
            .delete_session(uri, session_id, sent.clone(), custom_headers)
            .await;
        self.note(sent, r)
    }

    async fn get_stream(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        _auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<BoxedSseResponse, StreamableHttpError<Self::Error>> {
        let sent = self.current();
        let r = self
            .inner
            .get_stream(uri, session_id, last_event_id, sent.clone(), custom_headers)
            .await;
        self.note(sent, r)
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
        let sent = self.current();
        let r = self
            .inner
            .get_stream_with_max_sse_event_size(
                uri,
                session_id,
                last_event_id,
                sent.clone(),
                custom_headers,
                max_sse_event_size,
            )
            .await;
        self.note(sent, r)
    }
}
