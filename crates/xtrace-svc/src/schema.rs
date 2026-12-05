//! DB の版と印。6 つの DB は同じ版 (`DB_SCHEMA_VERSION`) と印 (`DB_APPLICATION_ID`) を持つ。
//!
//! 新しい DB には表を作って版と印を付ける。既にある DB は同じ版・同じ印のものだけ開き、
//! 初版より前の試作の DB (印が無い) や、新しい版で作った DB は開かずにエラーにする
//! (表の形が違うまま書き込んで壊さないため)。

use rusqlite::Connection;
use xtrace_common::{DB_APPLICATION_ID, DB_SCHEMA_VERSION};

/// `name` (process など) の DB を確かめ、新しければ `ddl` (CREATE ... IF NOT EXISTS) で表を作る。
/// 版が同じ既存の DB にも `ddl` を流す (ビューの作り直しなど)
pub fn create_or_check(conn: &Connection, name: &str, ddl: &str) -> rusqlite::Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let app: i32 = conn.pragma_query_value(None, "application_id", |r| r.get(0))?;
    if version != 0 && (version != DB_SCHEMA_VERSION || app != DB_APPLICATION_ID) {
        return Err(rusqlite::Error::InvalidParameterName(unsupported(
            name, version, app,
        )));
    }
    conn.execute_batch(&format!(
        "BEGIN; {ddl}
         PRAGMA user_version = {DB_SCHEMA_VERSION}; PRAGMA application_id = {DB_APPLICATION_ID};
         COMMIT;"
    ))
}

fn unsupported(name: &str, version: i64, app: i32) -> String {
    if app != DB_APPLICATION_ID {
        format!(
            "{name} database was made by a pre-release version (schema v{version}, no xtrace mark); \
             move it aside to start a new one"
        )
    } else {
        format!(
            "{name} database schema v{version} is not supported by this app (v{DB_SCHEMA_VERSION})"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DDL: &str = "CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY);";

    #[test]
    fn marks_new_db_and_rejects_others() {
        let c = Connection::open_in_memory().unwrap();
        create_or_check(&c, "test", DDL).unwrap();
        // 2 回目 (同じ版の既存の DB) も開ける
        create_or_check(&c, "test", DDL).unwrap();
        let app: i32 = c
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .unwrap();
        assert_eq!(app, DB_APPLICATION_ID);

        // 初版より前の試作の DB (版はあるが印が無い)
        let old = Connection::open_in_memory().unwrap();
        old.execute_batch("PRAGMA user_version = 3").unwrap();
        let e = create_or_check(&old, "test", DDL).unwrap_err().to_string();
        assert!(e.contains("pre-release"), "{e}");

        // 新しい版
        c.pragma_update(None, "user_version", DB_SCHEMA_VERSION + 1)
            .unwrap();
        let e = create_or_check(&c, "test", DDL).unwrap_err().to_string();
        assert!(e.contains("not supported"), "{e}");
    }
}
