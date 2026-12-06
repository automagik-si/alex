//! Delegation slice 1 (council/55): the realtime tool contract and agentd's durable task
//! ledger. A pure library, clock-injected, with no I/O beyond the ledger's own log file, so it
//! builds and tests apart from the agent while lane A's codec work lands.

pub mod ledger;
pub mod schema;
