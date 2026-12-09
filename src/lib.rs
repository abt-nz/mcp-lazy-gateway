//! mcp-lazy-gateway: a stdio MCP server that reaches child MCP servers on demand.

pub mod audit;
pub mod child;
pub mod config;
pub mod error;
pub mod gateway;
pub mod headers;
pub mod log;
pub mod policy;
pub mod registry;
pub mod scrub;
pub mod server;
pub mod validate;
