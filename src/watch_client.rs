//! The HTTP client of a child's rmcp transport, wrapped so that the gateway learns what
//! rmcp does not report: a silent re-initialisation of the session and the fate of the
//! notification stream. Requests and answers pass unchanged.

use std::collections::HashMap;
use std::sync::Arc;

use reqwest::header::{HeaderName, HeaderValue};
use rmcp::model::{ClientJsonRpcMessage, ClientRequest};
use rmcp::transport::common::client_side_sse::BoxedSseResponse;
use rmcp::transport::streamable_http_client::{
    StreamableHttpClient, StreamableHttpError, StreamableHttpPostResponse,
    StreamableHttpResponseLimits,
};

use crate::updates::{GetResult, Updates};

/// `inner`, reporting to the update store about connection `conn`.
#[derive(Clone)]
pub struct WatchClient<C> {
    inner: C,
    updates: Arc<Updates>,
    conn: u64,
}

impl<C> WatchClient<C> {
    pub fn new(inner: C, updates: Arc<Updates>, conn: u64) -> Self {
        Self {
            inner,
            updates,
            conn,
        }
    }

    /// Report an `initialize` request before it is sent; true if `message` is one.
    fn before_post(&self, message: &ClientJsonRpcMessage) -> bool {
        let initialize = matches!(
            message,
            ClientJsonRpcMessage::Request(r)
                if matches!(r.request, ClientRequest::InitializeRequest(_))
        );
        if initialize {
            self.updates.on_initialize(self.conn);
        }
        initialize
    }

    fn after_post<E>(
        &self,
        initialize: bool,
        r: &Result<StreamableHttpPostResponse, StreamableHttpError<E>>,
    ) where
        E: std::error::Error + Send + Sync + 'static,
    {
        if !initialize {
            return;
        }
        if let Ok(
            StreamableHttpPostResponse::Json(_, session)
            | StreamableHttpPostResponse::Sse(_, session),
        ) = r
        {
            self.updates.on_session(self.conn, session.is_some());
        }
    }

    fn after_get<T, E>(&self, resumed: bool, r: &Result<T, StreamableHttpError<E>>)
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let result = match r {
            Ok(_) => GetResult::Ok,
            Err(StreamableHttpError::ServerDoesNotSupportSse) => GetResult::NoSse,
            Err(
                StreamableHttpError::AuthRequired(_)
                | StreamableHttpError::InsufficientScope(_)
                | StreamableHttpError::SessionExpired,
            ) => GetResult::Terminal,
            Err(_) => GetResult::Retry,
        };
        self.updates.on_get(self.conn, resumed, result);
    }
}

// Every method is passed on: a missing override would drop rmcp's body limits.
impl<C: StreamableHttpClient + Sync> StreamableHttpClient for WatchClient<C> {
    type Error = C::Error;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        let initialize = self.before_post(&message);
        let r = self
            .inner
            .post_message(uri, message, session_id, auth_header, custom_headers)
            .await;
        self.after_post(initialize, &r);
        r
    }

    async fn post_message_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        let initialize = self.before_post(&message);
        let r = self
            .inner
            .post_message_with_max_sse_event_size(
                uri,
                message,
                session_id,
                auth_header,
                custom_headers,
                max_sse_event_size,
            )
            .await;
        self.after_post(initialize, &r);
        r
    }

    async fn post_message_with_response_limits(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        limits: StreamableHttpResponseLimits,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        let initialize = self.before_post(&message);
        let r = self
            .inner
            .post_message_with_response_limits(
                uri,
                message,
                session_id,
                auth_header,
                custom_headers,
                limits,
            )
            .await;
        self.after_post(initialize, &r);
        r
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session_id: Arc<str>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), StreamableHttpError<Self::Error>> {
        self.inner
            .delete_session(uri, session_id, auth_header, custom_headers)
            .await
    }

    async fn get_stream(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<BoxedSseResponse, StreamableHttpError<Self::Error>> {
        let resumed = last_event_id.is_some();
        let r = self
            .inner
            .get_stream(uri, session_id, last_event_id, auth_header, custom_headers)
            .await;
        self.after_get(resumed, &r);
        r
    }

    async fn get_stream_with_max_sse_event_size(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_header: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
        max_sse_event_size: usize,
    ) -> Result<BoxedSseResponse, StreamableHttpError<Self::Error>> {
        let resumed = last_event_id.is_some();
        let r = self
            .inner
            .get_stream_with_max_sse_event_size(
                uri,
                session_id,
                last_event_id,
                auth_header,
                custom_headers,
                max_sse_event_size,
            )
            .await;
        self.after_get(resumed, &r);
        r
    }
}
