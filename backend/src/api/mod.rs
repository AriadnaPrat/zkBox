use tokio::net::TcpListener;
use axum::{Router, Json};
use crate::handlers;

struct ApiConfig {
    app: Router,
}
impl ApiConfig {

    pub async fn run() -> () {
        
        /*
        let app = Router::new().route("/", test())
                                .route("/foo", test())
                                .route("/foo/bar", test());

        // run our app with hyper, listening globally on port 3000
        let listener = TcpListener::bind("127.0.0.1:3000").await.unwrap();

        axum::serve(listener, app).await.unwrap();*/

    }
}
