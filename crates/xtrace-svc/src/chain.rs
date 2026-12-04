//! 改ざん検出用のハッシュチェーン。各 DB のイベント行に
//! `chain_hash = SHA-256(前の行の chain_hash || その行の内容)` を持たせる。
//!
//! 行の内容は id ではなく解決済みの値 (パス文字列、プロセスの pid と開始時刻など) で作るので、
//! 参照先の表 (paths, processes など) を書き換えても検出できる。挿入時と検証時で同じ値の並びになるよう、
//! テーブルごとに「検証用の SELECT」と「挿入時に作る値の並び」を一致させること (テストで確かめる)。
//!
//! 保持期間で古い行を消すときは id の小さい順に消し、最後に消した行の chain_hash を
//! `chain_state.anchor_hash` に残す。検証はそこから続きを辿る。
//! 末尾の行をまとめて消されると検出できないので、先頭 (最新) のハッシュをログにも残す。

use rusqlite::{Connection, OptionalExtension, params, types::Value};
use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub const STATE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS chain_state (
    tbl          TEXT PRIMARY KEY,
    anchor_id    INTEGER NOT NULL,  -- この id 以下の行は検証しない (消した / チェーン導入前)
    anchor_hash  BLOB    NOT NULL   -- anchor_id の行の chain_hash (導入前なら 32 バイトの 0)
);
"#;

/// 値の並びを曖昧さなくバイト列にする (型タグ + 長さ + 中身)
fn encode(values: &[Value], out: &mut Vec<u8>) {
    for v in values {
        match v {
            Value::Null => out.push(0),
            Value::Integer(i) => {
                out.push(1);
                out.extend_from_slice(&i.to_le_bytes());
            }
            Value::Real(f) => {
                out.push(2);
                out.extend_from_slice(&f.to_le_bytes());
            }
            Value::Text(s) => {
                out.push(3);
                out.extend_from_slice(&(s.len() as u64).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            Value::Blob(b) => {
                out.push(4);
                out.extend_from_slice(&(b.len() as u64).to_le_bytes());
                out.extend_from_slice(b);
            }
        }
    }
}

pub fn link(prev: &Hash, values: &[Value]) -> Hash {
    let mut buf = Vec::with_capacity(256);
    encode(values, &mut buf);
    let mut h = Sha256::new();
    h.update(prev);
    h.update(&buf);
    h.finalize().into()
}

pub fn hex(h: &[u8]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// チェーンの状態を用意して、最後の行のハッシュを返す。chain_state が無ければ「今ある行の次から」始める。
pub fn load(conn: &Connection, table: &str) -> rusqlite::Result<Hash> {
    conn.execute_batch(STATE_SCHEMA)?;
    conn.execute(
        &format!(
            "INSERT OR IGNORE INTO chain_state (tbl, anchor_id, anchor_hash)
                 SELECT ?1, coalesce(max(id), 0), zeroblob(32) FROM {table}"
        ),
        [table],
    )?;
    let last: Option<Vec<u8>> = conn
        .query_row(
            &format!(
                "SELECT chain_hash FROM {table} WHERE id = (SELECT max(id) FROM {table})
                       AND id > (SELECT anchor_id FROM chain_state WHERE tbl = ?1)"
            ),
            [table],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let prev = match last {
        Some(h) if h.len() == 32 => h.try_into().unwrap(),
        _ => {
            let a: Vec<u8> = conn.query_row(
                "SELECT anchor_hash FROM chain_state WHERE tbl = ?1",
                [table],
                |r| r.get(0),
            )?;
            a.try_into().unwrap_or([0; 32])
        }
    };
    Ok(prev)
}

/// id が `upto` 以下の行を消す前に、アンカーをその行へ進める (同じトランザクション内で呼ぶ)
pub fn move_anchor(conn: &Connection, table: &str, upto: i64) -> rusqlite::Result<()> {
    let h: Option<Option<Vec<u8>>> = conn
        .query_row(
            &format!("SELECT chain_hash FROM {table} WHERE id = ?1"),
            [upto],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(Some(h)) = h {
        conn.execute(
            "UPDATE chain_state SET anchor_id = ?2, anchor_hash = ?3 WHERE tbl = ?1 AND anchor_id < ?2",
            params![table, upto, h],
        )?;
    } else {
        // チェーン導入前の行: 検証範囲の外なのでアンカー id だけ進める
        conn.execute(
            "UPDATE chain_state SET anchor_id = ?2 WHERE tbl = ?1 AND anchor_id < ?2",
            params![table, upto],
        )?;
    }
    Ok(())
}

/// 保持期間を過ぎた行を、id の小さい順に「最初のまだ新しい行」の手前まで消す (チェーンが先頭から途切れないように)。
/// 1 回に `chunk` 行ずつ、アンカーを進めてから消す。消した行数を返す。
///
/// 最新の 1 行は古くても残す。id は `INTEGER PRIMARY KEY` (max(id) + 1 で振られる) なので、
/// 全部消すと次の行の id が 1 に戻ってアンカーより小さくなり、検証の対象から外れてしまうため。
pub fn delete_expired_prefix(
    conn: &Connection,
    table: &str,
    cutoff: i64,
    chunk: i64,
) -> rusqlite::Result<u64> {
    let mut total = 0u64;
    let newest: i64 = conn.query_row(
        &format!("SELECT coalesce(max(id), 0) FROM {table}"),
        [],
        |r| r.get(0),
    )?;
    loop {
        let rows: Vec<(i64, i64)> = conn
            .prepare_cached(&format!(
                "SELECT id, timestamp FROM {table} WHERE id < ?2 ORDER BY id LIMIT ?1"
            ))?
            .query_map([chunk, newest], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        let expired = rows.iter().take_while(|(_, ts)| *ts < cutoff).count();
        let Some(&(end, _)) = expired.checked_sub(1).and_then(|i| rows.get(i)) else {
            break;
        };
        let tx = conn.unchecked_transaction()?;
        move_anchor(&tx, table, end)?;
        let n = tx.execute(&format!("DELETE FROM {table} WHERE id <= ?1"), [end])?;
        tx.commit()?;
        total += n as u64;
        if expired < rows.len() {
            break;
        }
    }
    Ok(total)
}

/// 末尾 (最新) の行の id とハッシュをログに残す。末尾をまとめて消された時の照合用。
pub fn log_head(conn: &Connection, table: &str, tag: &str, head: &Hash) {
    let id: rusqlite::Result<i64> = conn.query_row(
        &format!("SELECT coalesce(max(id), 0) FROM {table}"),
        [],
        |r| r.get(0),
    );
    match id {
        Ok(id) => crate::log!("{tag}: chain head id={id} hash={}", hex(head)),
        Err(e) => crate::log!("{tag}: chain head unavailable: {e}"),
    }
}

/// 検証結果
#[derive(Debug, Default)]
pub struct VerifyReport {
    pub checked: u64,
    pub anchor_id: i64,
    /// 最初に食い違った行の id と理由
    pub broken: Option<(i64, String)>,
    pub head_id: i64,
    pub head: Hash,
}

/// `select` は `SELECT id, chain_hash, <内容の列...> FROM ... WHERE id > ?1 ORDER BY id` の形
pub fn verify(conn: &Connection, table: &str, select: &str) -> rusqlite::Result<VerifyReport> {
    let (anchor_id, anchor): (i64, Vec<u8>) = conn.query_row(
        "SELECT anchor_id, anchor_hash FROM chain_state WHERE tbl = ?1",
        [table],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mut prev: Hash = anchor.try_into().unwrap_or([0; 32]);
    let mut report = VerifyReport {
        anchor_id,
        head_id: anchor_id,
        head: prev,
        ..Default::default()
    };
    let mut stmt = conn.prepare(select)?;
    let ncols = stmt.column_count();
    let mut rows = stmt.query([anchor_id])?;
    let mut expect_id = Some(anchor_id + 1);
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let stored: Option<Vec<u8>> = row.get(1)?;
        let values: Vec<Value> = (2..ncols).map(|i| row.get(i)).collect::<Result<_, _>>()?;
        let h = link(&prev, &values);
        report.checked += 1;
        if let Some(e) = expect_id
            && id != e
        {
            // id は連番で振られる (途中の行を消すと抜ける)
            report
                .broken
                .get_or_insert((id, format!("rows {e}..{} are missing", id - 1)));
        }
        if stored.as_deref() != Some(&h[..]) {
            report
                .broken
                .get_or_insert((id, "hash mismatch (row changed or chain broken)".into()));
            // 以降は保存値でつなぎ直して、壊れた箇所を 1 つだけ報告する
            prev = stored.and_then(|s| s.try_into().ok()).unwrap_or(h);
        } else {
            prev = h;
        }
        expect_id = Some(id + 1);
        report.head_id = id;
        report.head = prev;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_is_unambiguous() {
        let a = link(
            &[0; 32],
            &[Value::Text("ab".into()), Value::Text("c".into())],
        );
        let b = link(
            &[0; 32],
            &[Value::Text("a".into()), Value::Text("bc".into())],
        );
        let c = link(&[0; 32], &[Value::Null, Value::Integer(0)]);
        let d = link(&[0; 32], &[Value::Integer(0), Value::Null]);
        assert_ne!(a, b);
        assert_ne!(c, d);
    }
}
