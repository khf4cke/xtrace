//! 開発用: SQLite DB に SQL を実行して結果をタブ区切りで出す (検証環境に sqlite3 が無いため)。
//! 使い方: sql DB_PATH "SQL" [--write]

use rusqlite::{Connection, OpenFlags, types::ValueRef};

fn main() -> rusqlite::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path, sql, rest @ ..] = args.as_slice() else {
        eprintln!("usage: sql DB_PATH \"SQL\" [--write]");
        std::process::exit(2);
    };
    let flags = if rest.iter().any(|a| a == "--write") {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let conn = Connection::open_with_flags(path, flags)?;
    // "ATTACH ...; SELECT ..." のように ; で区切った場合は最後の文の結果だけ出す
    let parts: Vec<&str> = sql
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let (last, before) = parts.split_last().expect("empty SQL");
    for s in before {
        conn.execute_batch(s)?;
    }
    let mut stmt = conn.prepare(last)?;
    let cols = stmt.column_count();
    if cols == 0 {
        let n = stmt.execute([])?;
        println!("{n} rows changed");
        return Ok(());
    }
    println!("{}", stmt.column_names().collect::<Vec<_>>().join("\t"));
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let line: Vec<String> = (0..cols)
            .map(|i| match r.get_ref(i).unwrap() {
                ValueRef::Null => "NULL".into(),
                ValueRef::Integer(v) => v.to_string(),
                ValueRef::Real(v) => v.to_string(),
                ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                ValueRef::Blob(b) => format!("<{} bytes>", b.len()),
            })
            .collect();
        println!("{}", line.join("\t"));
    }
    Ok(())
}
