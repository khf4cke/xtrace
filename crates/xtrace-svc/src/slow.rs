//! 遅かった書き込みの内訳をログに出す (どこで時間がかかったかを調べるため)。
//! 書き込みスレッドごとに `begin` → 途中で `mark` → `end` と呼ぶ。

use std::{cell::RefCell, time::Instant};

/// これ以上かかった書き込みだけログに出す
const SLOW_MS: u64 = 1000;

/// (前の印の時刻, (名前, ms) の並び)
type Phases = (Option<Instant>, Vec<(&'static str, u64)>);

thread_local! {
    static PHASES: RefCell<Phases> =
        const { RefCell::new((None, Vec::new())) };
}

/// 計り始める
pub fn begin() {
    PHASES.with_borrow_mut(|(last, marks)| {
        *last = Some(Instant::now());
        marks.clear();
    });
}

/// 前の印からここまでを `name` として覚える
pub fn mark(name: &'static str) {
    PHASES.with_borrow_mut(|(last, marks)| {
        if let Some(t) = last {
            marks.push((name, t.elapsed().as_millis() as u64));
            *last = Some(Instant::now());
        }
    });
}

/// 全体が SLOW_MS 以上なら内訳をログに出す
pub fn end(tag: &str, what: &str, rows: usize, total_ms: u64) {
    PHASES.with_borrow_mut(|(last, marks)| {
        if total_ms >= SLOW_MS {
            let parts: Vec<String> = marks.iter().map(|(n, ms)| format!("{n}={ms}ms")).collect();
            crate::log!(
                "{tag}: slow {what} {total_ms}ms rows={rows} ({})",
                parts.join(" ")
            );
        }
        *last = None;
        marks.clear();
    });
}
