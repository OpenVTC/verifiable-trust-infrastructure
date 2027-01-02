//! What a service's log says about an HTTP request.

use axum::extract::MatchedPath;
use axum::http::Request;
use tracing::{Level, Span};

/// The `route` of a request that matches none.
const NO_ROUTE: &str = "unmatched";

/// The `method` of a request that uses none of the usual ones.
const OTHER_METHOD: &str = "other";

/// The span a service logs a request under, for `tower_http`'s `TraceLayer`:
/// `method`, `route` and `version`, at info for [`Level::INFO`] and at debug
/// for any other level.
///
/// `route` is the route as it was registered (`/calendar/feeds/{token}`),
/// never the path or the query that was asked for: either can hold a
/// credential. So can a path that matches no route or only a catch-all, which
/// is what a mistyped address does, so those are not shown either.
///
/// The layer has to be added with `Router::layer`, which runs after routing.
pub fn request_span<B>(request: &Request<B>, level: Level) -> Span {
    let method = match request.method().as_str() {
        known @ ("GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS") => known,
        _ => OTHER_METHOD,
    };
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or(NO_ROUTE, MatchedPath::as_str);
    let version = request.version();
    if level == Level::INFO {
        tracing::info_span!("request", method, route, ?version)
    } else {
        tracing::debug_span!("request", method, route, ?version)
    }
}
