//! Apply migrations. Run as the schema owner, never as an API role.
//!
//! ```text
//! MB_DATABASE_URL="host=… dbname=… user=…" cargo run --bin migrate -- migrations
//! ```

use intelligence_api::db::Database;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database_url = std::env::var("MB_DATABASE_URL").map_err(|_| {
        "MB_DATABASE_URL is not set; refusing to guess a database".to_string()
    })?;
    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("migrations"));

    let database = Database::connect(&database_url, 1)?;
    let applied = database.migrate(&dir).await?;
    if applied.is_empty() {
        println!("no pending migrations in {}", dir.display());
    } else {
        for name in applied {
            println!("applied {name}");
        }
    }
    Ok(())
}
