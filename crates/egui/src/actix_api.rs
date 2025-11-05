use actix_web::{get, web, HttpResponse, App, HttpServer};
use serde::Deserialize;

#[derive(Deserialize)]
struct RedirectQuery {
    url: String,
}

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
    })
    .bind(("0.0.0.0", port))?
    .run()
    .await
}

