//! mcp-lazy-gateway: a stdio MCP server that reaches child MCP servers on demand.

pub mod audit;
pub mod authcli;
pub mod background;
pub mod child;
pub mod config;
pub mod error;
pub mod gateway;
pub mod hash;
pub mod headers;
pub mod import;
pub mod log;
pub mod logview;
pub mod oauth;
pub mod policy;
pub mod policycli;
pub mod profilecli;
pub mod registry;
pub mod resources;
pub mod scrub;
pub mod server;
pub mod updates;
pub mod validate;
pub mod watch_client;
