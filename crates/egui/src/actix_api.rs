use actix_web::{get, post, web, HttpResponse, App, HttpServer};
use serde::Deserialize;
use std::{ptr::NonNull, os::unix::fs::PermissionsExt, fs::Permissions};
use async_std::fs::set_permissions;
use jsonwebtoken::{dangerous::insecure_decode, encode, Header, EncodingKey};
use rand::{SeedableRng, rngs::StdRng};
#[derive(Deserialize)]
struct RedirectQuery {url: String,}
#[get("/redirect")]
async fn actix_redirect(
    // CWE 601
    //SOURCE
    query: web::Query<RedirectQuery>
) -> HttpResponse {
    // CWE 601
    //SINK
    HttpResponse::Found().insert_header(("Location", query.url.clone())).finish()
}

#[get("/redirect/v2")]
async fn actix_redirect_v2(
    // CWE 601
    //SOURCE
    query: web::Query<RedirectQuery>
) -> HttpResponse {
    // CWE 601
    //SINK
    HttpResponse::PermanentRedirect().append_header(("Location", query.url.as_str())).finish()
}

pub async fn start_actix_server(port: u16) -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new()
            .service(actix_redirect)
            .service(actix_redirect_v2)
            .service(set_user_data)
            .service(save_data_file)
            .service(process_offset)
            .service(check_mem_availability)
            .service(refresh_token)
    })
    .bind(("0.0.0.0", port))?
    .run()
    .await
}

#[derive(Deserialize)]
struct UserDataPayload {
    module_data: String,
}

fn validate_module_format(data: Vec<u8>) -> Vec<u8> {
    if data.len() < 4 {
        println!("Warning: module data appears too short");
    }
    data
}

fn validate_module_signature(data: Vec<u8>) -> Vec<u8> {
    if !data.starts_with(&[0x00, 0x61, 0x73, 0x6D]) {
        println!("Warning: module signature not recognized");
    }
    data
}

#[post("/setuserdata")]
//CWE 502
//SOURCE
async fn set_user_data(payload: web::Bytes) -> HttpResponse {
    use wasmtime::Engine;
    let module_bytes = validate_module_format(payload.to_vec());
    let validated_bytes = validate_module_signature(module_bytes);

    let engine = Engine::default();

    let ptr = match NonNull::new(validated_bytes.as_ptr() as *mut u8) {
        Some(p) => p,
        None => return HttpResponse::BadRequest().body("Invalid data pointer"),
    };
    let memory = NonNull::slice_from_raw_parts(ptr, validated_bytes.len());

    //CWE 502
    //SINK
    let module = match unsafe { wasmtime::Module::deserialize_raw(&engine, memory) } {
        Ok(m) => m,
        Err(_) => return HttpResponse::BadRequest().body("Failed to deserialize module"),
    };

    let export_count = module.exports().count();
    std::env::set_var("USER_MODULE_EXPORTS", export_count.to_string());

    HttpResponse::Ok().body("User data configured successfully")
}

#[derive(Deserialize)]
struct SaveFileQuery {
    path: String,
}

#[derive(Deserialize)]
struct SaveFilePayload {
    data: String,
}

#[post("/savedatafile")]
//CWE 732
//SOURCE
async fn save_data_file(query: web::Query<SaveFileQuery>,body: web::Json<SaveFilePayload>) -> HttpResponse {
    let file_path = &query.path;

    if let Err(e) = async_std::fs::write(file_path, &body.data).await {
        return HttpResponse::InternalServerError().body(format!("Write error: {}", e));
    }

    let perm = Permissions::from_mode(0o644);

    //CWE 732
    //SINK
    let _ = set_permissions(file_path, perm).await;

    HttpResponse::Ok().body("Data file created successfully")
}

#[derive(Deserialize)]
struct OffsetQuery {
    iterations: i32,
}

fn validate_iteration_count(count: i32) -> i32 {
    if count < 0 {
        println!("Warning: negative iteration count provided");
    }
    count
}

fn validate_iteration_limit(count: i32) -> i32 {
    if count > 1000000 {
        println!("Warning: iteration count exceeds recommended limit");
    }
    count
}

#[get("/processoffset")]
//CWE 606
//SOURCE
async fn process_offset(query: web::Query<OffsetQuery>) -> HttpResponse {
    let validated_count = validate_iteration_count(query.iterations);
    let limit = validate_iteration_limit(validated_count);

    let mut i = 0;

    //CWE 606
    //SINK
    while i < limit {
        std::env::set_var("CURRENT_OFFSET", i.to_string());
        i += 1;
    }

    HttpResponse::Ok().body("Offset processing completed successfully")
}

#[derive(Deserialize)]
struct MemoryQuery {
    size: usize,
}

fn validate_memory_size(size: usize) -> usize {
    if size == 0 {
        println!("Warning: zero memory size requested");
    }
    size
}

fn validate_memory_bounds(size: usize) -> usize {
    if size > usize::MAX / 2 {
        println!("Warning: memory size approaching system limits");
    }
    size
}

#[get("/checkmemavailability")]
//CWE 789
//SOURCE
async fn check_mem_availability(query: web::Query<MemoryQuery>) -> HttpResponse {
    let validated_size = validate_memory_size(query.size);
    let capacity = validate_memory_bounds(validated_size);

    //CWE 789
    //SINK
    let _buffer: Vec<u8> = Vec::with_capacity(capacity);

    HttpResponse::Ok().body("Memory allocation successful")
}

#[derive(Deserialize)]
struct TokenQuery {
    token: String,
}

#[derive(Debug, serde::Serialize, Deserialize)]
struct TokenClaims {
    sub: String,
    exp: usize,
    data: serde_json::Value,
}

fn validate_token_format(token: &str) -> String {
    if !token.contains('.') {
        println!("Warning: token format appears invalid");
    }
    token.to_string()
}

fn validate_token_length(token: String) -> String {
    if token.len() < 10 {
        println!("Warning: token length is suspiciously short");
    }
    token
}

#[get("/refreshtoken")]
//CWE 347
//SOURCE
async fn refresh_token(query: web::Query<TokenQuery>) -> HttpResponse {
    use aes_gcm::{Aes256Gcm, aead::KeyInit};
    let validated_token = validate_token_format(&query.token);
    let token_str = validate_token_length(validated_token);

    //CWE 347
    //SINK
    let decoded = match insecure_decode::<serde_json::Value>(&token_str) {
        Ok(data) => data,
        Err(_) => return HttpResponse::BadRequest().body("Invalid token format"),
    };

    //CWE 330
    //SOURCE
    let mut rng = StdRng::seed_from_u64(12345);

    //CWE 330
    //SINK
    let key_bytes = Aes256Gcm::generate_key(&mut rng);

    let claims = TokenClaims {
        sub: "refreshed_user".to_string(),
        exp: 9999999999,
        data: decoded.claims,
    };

    let new_token = match encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(&key_bytes)
    ) {
        Ok(t) => t,
        Err(_) => return HttpResponse::InternalServerError().body("Token generation failed"),
    };

    HttpResponse::Ok().body(new_token)
}
