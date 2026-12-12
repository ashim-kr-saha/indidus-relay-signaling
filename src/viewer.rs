use axum::{
    body::Body,
    extract::Path,
    http::{Response, StatusCode, header},
    response::IntoResponse,
};
use mime_guess;
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "assets/"]
struct Assets;

pub async fn serve_viewer() -> impl IntoResponse {
    serve_asset("index.html".to_string()).await
}

pub async fn static_handler(Path(path): Path<String>) -> impl IntoResponse {
    serve_asset(format!("pkg/{}", path)).await
}

async fn serve_asset(path: String) -> impl IntoResponse {
    match Assets::get(&path) {
        Some(content) => {
            let mime = mime_guess::from_path(&path).first_or_octet_stream();
            let mut builder = Response::builder().header(header::CONTENT_TYPE, mime.as_ref());

            // Add long-term caching for static assets in /pkg/ (WASM, JS, etc)
            if path.starts_with("pkg/") {
                builder =
                    builder.header(header::CACHE_CONTROL, "public, max-age=31536000, immutable");
            } else {
                // Short cache for HTML/index
                builder = builder.header(header::CACHE_CONTROL, "no-cache");
            }

            builder.body(Body::from(content.data)).unwrap_or_else(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to build response",
                )
                    .into_response()
            })
        }
        None => (StatusCode::NOT_FOUND, "404 Not Found").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_viewer_and_wasm_pkg_present() {
        assert!(
            Assets::get("index.html").is_some(),
            "viewer index.html must be embedded"
        );
        assert!(
            Assets::get("pkg/indidus_wasm_share_client.js").is_some(),
            "pkg/indidus_wasm_share_client.js must be built and embedded"
        );
        assert!(
            Assets::get("pkg/indidus_wasm_share_client_bg.wasm").is_some(),
            "pkg/indidus_wasm_share_client_bg.wasm must be built and embedded"
        );
    }
}
