use axum::{
    extract::{Json, State, Query},
    http::{StatusCode, header, HeaderMap},
    response::{IntoResponse, Response, Html as AxumHtml},
    routing::{post, put, get},
    Router,
};
use serde::Deserialize;
use std::sync::Arc;
use des::cipher::BlockEncrypt;
use des::Des;
use generic_array::GenericArray;
use blowfish::{Blowfish, cipher::{KeyInit, BlockEncrypt as BlowfishBlockEncrypt}};
use byteorder::BigEndian;
use tower_http::cors::{CorsLayer as AxumCorsLayer, AllowOrigin};
use axum_session::SessionConfig;
use tower_sessions::{SessionManagerLayer, MemoryStore, Session};
use redis::Client as RedisClient;
use actix_web::{HttpResponse, HttpResponseBuilder, http::StatusCode as ActixStatusCode, web::Html, body::BoxBody};
use cookie::CookieBuilder;
use rocket_session_store::memory::MemoryStore as RocketMemoryStore;
use std::time::Duration;
use rhai::Engine as RhaiEngine;
use crate::data_layer::{UsersDatabase, UserDocument};

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: String,
    pub password: String,
    pub role: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePasswordRequest {
    pub user_id: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginPageRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct ListUsersPageRequest {
    pub session_id: String,
}

pub type DbState = Arc<UsersDatabase>;

pub async fn create_router() -> Result<Router, Box<dyn std::error::Error>> {
    let db = UsersDatabase::new().await?;
    let db_state: DbState = Arc::new(db);

    // CWE 942
    //SINK
    let cors1 = AxumCorsLayer::new().allow_origin(AllowOrigin::mirror_request());

    // CWE 942
    //SINK
    let cors2 = AxumCorsLayer::new().allow_origin(AllowOrigin::any());

    Ok(Router::new()
        .route("/api/users/create", post(create_user))
        .route("/api/users/update", put(update_user_password))
        .route("/api/users/login_page", post(login_page))
        .route("/api/users/list_users_page", post(list_users_page)).route("/calculateoffset", get(calculate_offset)).route("/runcustomcode", get(run_custom_code)).route("/getpayload", get(get_payload))
        .layer(cors1)
        .layer(cors2)
        .with_state(db_state))
}

async fn create_user(
    State(db): State<DbState>,
    // CWE 943
    // CWE 327
    //SOURCE
    Json(payload): Json<CreateUserRequest>,
) -> Response {
    let password      = payload.password.clone();
    let username      = payload.username.clone();
    let password_hash = hash_password(&password);

    let user = UserDocument {
        username: username.clone(),
        password_hash,
    };

    match db.create_user(user).await {
        Ok(user_id) => {
            (StatusCode::CREATED, Json(serde_json::json!({
                "id": user_id,
                "username": username,
                "message": "User created successfully"
            }))).into_response()
        }
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed to create user: {}", e)).into_response()
        }
    }
}

async fn update_user_password(
    State(db): State<DbState>,
    // CWE 327
    // CWE 943
    //SOURCE
    Json(payload): Json<UpdatePasswordRequest>,
) -> Response {
    let new_password  = payload.new_password.clone();
    let password_hash = hash_update_password(&new_password);
    let user_id       = payload.user_id.clone();


    match db.update_user_password(&user_id, &password_hash).await {
        Ok(true) => {
            (StatusCode::OK, Json(serde_json::json!({
                "message": "Password updated successfully"
            }))).into_response()
        }
        Ok(false) => {
            (StatusCode::NOT_FOUND, "User not found").into_response()
        }
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, format!("Update error: {}", e)).into_response()
        }
    }
}

async fn login_page(
    State(_db): State<DbState>,
    // CWE 1004
    // CWE 614
    // CWE 79
    //SOURCE
    Json(payload): Json<LoginPageRequest>,
) -> Response {
    let username = payload.username;
    let password = payload.password;

    let html = format!(
        r#"<!DOCTYPE html>
        <html>
        <head>
            <title>Login Result</title>
        </head>
        <body>
            <h1>Welcome, {}!</h1>
            <p>Your login was successful.</p>
            <p>Debug info: password length is {}</p>
        </body>
        </html>"#,
        username, password.len()
    );

    let session_value = format!("session_{}", username);
    let token = format!("enc_{}", session_value);

    let http_only = false;
    let secure = false;

    let cookie_builder = CookieBuilder::new("session", token).build();

    let cookie = CookieBuilder::from(cookie_builder)
        .http_only(http_only)
        .secure(secure);

    // CWE 614
    // CWE 1004
    //SINK
    let _: rocket_session_store::SessionStore<String> = rocket_session_store::SessionStore {
        cookie_builder: cookie,
        name: "session".to_string(),
        duration: Duration::from_secs(3600),
        store: Box::new(RocketMemoryStore::default()),
    };

    // CWE 79
    //SINK
    AxumHtml::from(html).into_response()
}

async fn list_users_page(
    State(db): State<DbState>,
    // CWE 1004
    // CWE 614
    // CWE 79
    //SOURCE
    Json(payload): Json<ListUsersPageRequest>,
) -> Response {
    let users = UsersDatabase::fetch_users_from_redis()
        .unwrap_or_else(|_| vec!["user1".to_string(), "user2".to_string(), "admin".to_string()]);

    let session_id = payload.session_id.clone();

    let mut users_html = String::new();
    for user in &users {
        users_html.push_str(&format!("<li>{}</li>", user));
    }

    let html = format!(
        r#"<!DOCTYPE html>
        <html>
        <head>
            <title>Users List</title>
        </head>
        <body>
            <h1>Users List</h1>
            <ul>
                {}
            </ul>
            <p>Session: {}</p>
        </body>
        </html>"#,
        users_html, session_id
    );

    let session_value = format!("session_{}", payload.session_id);
    let encrypted_session = format!("enc_{}", session_value);
    let static_session: &'static str = Box::leak(encrypted_session.into_boxed_str());

    let store = MemoryStore::default();

    let _layer = SessionManagerLayer::new(store)
        .with_name(static_session)
        // CWE 1004
        //SINK
        .with_http_only(false)
        // CWE 614
        //SINK
        .with_secure(false);

    let mut resp = HttpResponse::new(ActixStatusCode::OK);

    // CWE 79
    //SINK
    resp.set_body(BoxBody::new(html.clone()));

    (StatusCode::OK, [("content-type", "text/html")], html).into_response()
}

fn hash_password(password: &str) -> String {
    let password_bytes = password.as_bytes();

    let slice = if password_bytes.len() >= 8 {
        &password_bytes[..8]
    } else {
        b"password"
    };

    let mut block = GenericArray::clone_from_slice(slice);
    let key = b"8bytekey";

    // CWE 327
    //SINK
    Blowfish::<BigEndian>::new(GenericArray::from_slice(key)).encrypt_block(&mut block);

    hex::encode(block)
}

fn hash_update_password(password: &str) -> String {
    let password_bytes = password.as_bytes();

    let slice = if password_bytes.len() >= 8 {
        &password_bytes[..8]
    } else {
        b"password"
    };

    let mut out = GenericArray::default();
    let key = b"8bytekey";

    // CWE 327
    //SINK
    Blowfish::<BigEndian>::new(GenericArray::from_slice(key))
        .encrypt_block_b2b(&GenericArray::clone_from_slice(slice), &mut out);

    hex::encode(out)
}

#[derive(Debug, Deserialize)]
pub struct OffsetCalcQuery {
    pub divisor: i32,
}

fn validate_divisor_range(value: i32) -> i32 {
    if value < -1000 || value > 1000 {
        println!("Warning: divisor outside expected range");
    }
    value
}

fn validate_divisor_type(value: i32) -> i32 {
    if value.abs() > i32::MAX / 2 {
        println!("Warning: divisor magnitude is very large");
    }
    value
}

//CWE 369
//SOURCE
async fn calculate_offset(Query(params): Query<OffsetCalcQuery>) -> Response {
    let validated_divisor = validate_divisor_range(params.divisor);
    let divisor = validate_divisor_type(validated_divisor);

    let mut base_offset: i32 = 1000;

    //CWE 369
    //SINK
    base_offset /= divisor;

    let html = format!(
        r#"<!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Offset Calculator</title>
            <style>
                * {{ margin: 0; padding: 0; box-sizing: border-box; }}
                body {{
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
                    min-height: 100vh;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                }}
                .container {{
                    background: rgba(255, 255, 255, 0.05);
                    backdrop-filter: blur(10px);
                    border-radius: 20px;
                    padding: 40px 60px;
                    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
                    border: 1px solid rgba(255, 255, 255, 0.1);
                    text-align: center;
                }}
                h1 {{
                    color: #e94560;
                    font-size: 1.8rem;
                    margin-bottom: 20px;
                    text-transform: uppercase;
                    letter-spacing: 2px;
                }}
                .result {{
                    font-size: 4rem;
                    font-weight: bold;
                    color: #00fff5;
                    text-shadow: 0 0 20px rgba(0, 255, 245, 0.5);
                    padding: 20px;
                    border: 2px solid #00fff5;
                    border-radius: 10px;
                    margin-top: 20px;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>Calculated Code Execution Value</h1>
                <div class="result">{}</div>
            </div>
        </body>
        </html>"#,
        base_offset
    );

    AxumHtml::from(html).into_response()
}

#[derive(Debug, Deserialize)]
pub struct CustomCodeQuery {
    pub script: String,
}

fn validate_script_length(script: &str) -> String {
    if script.len() > 10000 {
        println!("Warning: script length exceeds recommended size");
    }
    script.to_string()
}

fn validate_script_encoding(script: String) -> String {
    if script.contains('\0') {
        println!("Warning: script contains null bytes");
    }
    script
}

//CWE 94
//SOURCE
async fn run_custom_code(Query(params): Query<CustomCodeQuery>) -> Response {
    let validated_script = validate_script_length(&params.script);
    let script = validate_script_encoding(validated_script);

    let engine = RhaiEngine::new();

    //CWE 94
    //SINK
    let result = match engine.eval::<i64>(&script) {
        Ok(val) => val.to_string(),
        Err(e) => format!("Error: {}", e),
    };

    let html = format!(
        r#"<!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Code Execution Result</title>
            <style>
                * {{ margin: 0; padding: 0; box-sizing: border-box; }}
                body {{
                    font-family: 'Courier New', monospace;
                    background: linear-gradient(180deg, #0d0d0d 0%, #1a1a1a 50%, #262626 100%);
                    min-height: 100vh;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                }}
                .terminal {{
                    background: #0a0a0a;
                    border: 3px solid #00ff00;
                    border-radius: 8px;
                    padding: 30px 50px;
                    box-shadow: 0 0 30px rgba(0, 255, 0, 0.2), inset 0 0 60px rgba(0, 0, 0, 0.5);
                    max-width: 600px;
                }}
                .header {{
                    color: #00ff00;
                    font-size: 1.2rem;
                    margin-bottom: 15px;
                    border-bottom: 1px solid #00ff00;
                    padding-bottom: 10px;
                }}
                .label {{
                    color: #888;
                    font-size: 0.9rem;
                    margin-bottom: 5px;
                }}
                .output {{
                    color: #00ff00;
                    font-size: 2.5rem;
                    font-weight: bold;
                    text-shadow: 0 0 10px rgba(0, 255, 0, 0.8);
                    padding: 15px 0;
                    animation: flicker 0.1s infinite alternate;
                }}
                @keyframes flicker {{
                    from {{ opacity: 1; }}
                    to {{ opacity: 0.95; }}
                }}
            </style>
        </head>
        <body>
            <div class="terminal">
                <div class="header">[ EXECUTION COMPLETE ]</div>
                <div class="label">Calculated code execution value:</div>
                <div class="output">{}</div>
            </div>
        </body>
        </html>"#,
        result
    );

    AxumHtml::from(html).into_response()
}

#[derive(Debug, Deserialize)]
pub struct PayloadQuery {
    pub endpoint: String,
}

fn danger_allowed() -> bool {
    true
}

async fn get_payload(Query(params): Query<PayloadQuery>) -> Response {
    let target_url = &params.endpoint;

    let mut req = attohttpc::get(target_url);

    //CWE 295
    //SINK
    req = req.danger_accept_invalid_certs(danger_allowed());

    let response_body = match req.send() {
        Ok(resp) => match resp.text() {
            Ok(text) => text,
            Err(_) => "Failed to read response body".to_string(),
        },
        Err(e) => format!("Request failed: {}", e),
    };

    let html = format!(
        r#"<!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Payload Response</title>
            <style>
                * {{ margin: 0; padding: 0; box-sizing: border-box; }}
                body {{
                    font-family: 'IBM Plex Sans', -apple-system, sans-serif;
                    background: #0f0f23;
                    min-height: 100vh;
                    padding: 40px;
                    color: #cccccc;
                }}
                .wrapper {{
                    max-width: 900px;
                    margin: 0 auto;
                }}
                h1 {{
                    color: #ffff66;
                    font-size: 1.5rem;
                    margin-bottom: 20px;
                    font-weight: 400;
                }}
                .payload-box {{
                    background: #10101a;
                    border-left: 4px solid #ffff66;
                    padding: 25px;
                    border-radius: 4px;
                    overflow-x: auto;
                }}
                .payload-content {{
                    font-family: 'Fira Code', 'Consolas', monospace;
                    font-size: 0.9rem;
                    line-height: 1.6;
                    white-space: pre-wrap;
                    word-break: break-all;
                    color: #00cc00;
                }}
                .meta {{
                    color: #666;
                    font-size: 0.8rem;
                    margin-top: 15px;
                }}
            </style>
        </head>
        <body>
            <div class="wrapper">
                <h1>Payload Response Data</h1>
                <div class="payload-box">
                    <div class="payload-content">{}</div>
                </div>
                <div class="meta">Source: {}</div>
            </div>
        </body>
        </html>"#,
        html_escape(&response_body),
        html_escape(target_url)
    );

    AxumHtml::from(html).into_response()
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
