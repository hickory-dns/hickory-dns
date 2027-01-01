use futures_executor::block_on;
use hickory_server::{
    server::Request,
    zone_handler::{AuthLookup, LookupControlFlow, LookupOptions, ZoneHandler},
};

#[macro_use]
pub mod basic;
#[macro_use]
pub mod dnssec;
#[macro_use]
pub mod dynamic_update;

/// Performs the lookup for the query in `request`
fn search(
    handler: &impl ZoneHandler,
    request: &Request,
    options: LookupOptions,
) -> LookupControlFlow<AuthLookup> {
    let query = request.query();
    block_on(handler.lookup(query.name(), query.query_type(), Some(request), options))
}
