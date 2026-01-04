use axum::{
    extract::State,
    http::{HeaderValue, Method, StatusCode},
    response::Json,
    routing::get,
    Router,
};
use clap::Parser;
use serde::Serialize;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};

#[derive(Parser)]
#[command(name = "js-encrypt-server")]
#[command(about = "Key server for js-encrypt (disguised endpoint)")]
struct Args {
    /// Master key (hex)
    #[arg(long)]
    key: String,

    /// Port to listen on
    #[arg(long, default_value = "3001")]
    port: u16,

    /// Allowed origins (comma-separated, or * for all)
    #[arg(long, default_value = "*")]
    origins: String,
}

#[derive(Clone)]
struct AppState {
    key: String,
}

// Response uses obfuscated field name
#[derive(Serialize)]
struct ConfigResponse {
    c: String,  // "c" instead of "key"
    v: String,  // version/dummy field
}

async fn get_config(State(state): State<Arc<AppState>>) -> Json<ConfigResponse> {
    Json(ConfigResponse {
        c: state.key.clone(),
        v: "1".to_string(),
    })
}

async fn health() -> StatusCode {
    StatusCode::OK
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Validate key format
    if args.key.len() != 64 || hex::decode(&args.key).is_err() {
        eprintln!("Error: Key must be 64 hex characters (32 bytes)");
        std::process::exit(1);
    }

    let state = Arc::new(AppState { key: args.key });

    // CORS configuration
    let cors = if args.origins == "*" {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([Method::GET, Method::OPTIONS])
            .allow_headers(Any)
            .allow_credentials(false)
    } else {
        let origins: Vec<HeaderValue> = args
            .origins
            .split(',')
            .filter_map(|o| o.trim().parse().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::OPTIONS])
            .allow_headers(Any)
            .allow_credentials(true)
    };

    let app = Router::new()
        // Disguised endpoint - looks like config API
        .route("/api/config", get(get_config))
        .route("/health", get(health))
        .layer(cors)
        .with_state(state);

    let addr = format!("0.0.0.0:{}", args.port);
    println!("🔑 Key server running on http://localhost:{}", args.port);
    println!("   Endpoint: /api/config");

    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
