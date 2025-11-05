use axum::{
    extract::{Json, State},
    http::{StatusCode, header, HeaderMap},
    response::{IntoResponse, Response, Html as AxumHtml},
    routing::{post, put},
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
        .route("/api/users/list_users_page", post(list_users_page))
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

