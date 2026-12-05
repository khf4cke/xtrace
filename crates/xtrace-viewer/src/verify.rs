//! 「改ざんの検出」の画面: 開いているフォルダの DB のハッシュチェーンを確かめる。
//!
//! 確かめ方 (各表の SELECT とハッシュの計算) はサービスと同じものを使うため、ビューアと同じフォルダの
//! `xtrace-svc.exe --verify` を別プロセスで動かし、その出力を読む。フォルダに無い DB は `--no-*-db` で外す
//! (外さないとサービスの既定の場所の DB を確かめてしまう)。

use std::{
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    sync::mpsc::{Receiver, TryRecvError, channel},
    time::{Duration, Instant},
};

use egui::{RichText, Ui};
use egui_extras::{Column, TableBuilder};

use crate::{
    App,
    theme::{self, Tone},
};

/// 検証の状態
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    Broken,
    Error,
}

/// 1 つの表の結果
#[derive(Debug, PartialEq, Eq)]
pub struct Line {
    pub status: Status,
    /// DB のファイル名 (process.db など)
    pub db: String,
    pub table: String,
    /// 確かめた行数・壊れていた id と理由など (サービスの出力のまま)
    pub detail: String,
}

/// 1 回分の検証
pub struct Report {
    pub lines: Vec<Line>,
    /// 確かめた時刻 (ローカル時刻) と、かかった時間
    pub at: String,
    pub took: Duration,
}

impl Report {
    pub fn count(&self, s: Status) -> usize {
        self.lines.iter().filter(|l| l.status == s).count()
    }
}

/// フォルダの DB と、無い時に付ける `--no-*-db`
const DBS: [(&str, &str, &str); 5] = [
    ("file.db", "--file-db", "--no-file-db"),
    ("registry.db", "--reg-db", "--no-reg-db"),
    ("image.db", "--image-db", "--no-image-db"),
    ("network.db", "--net-db", "--no-net-db"),
    ("hash.db", "--hash-db", "--no-hash-db"),
];

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// ビューアと同じフォルダの xtrace-svc.exe
fn svc_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("xtrace-svc.exe");
    if exe.is_file() {
        Ok(exe)
    } else {
        Err(format!("{} がありません", exe.display()))
    }
}

/// `dir` の DB をすべて確かめる (時間がかかるので別スレッドで呼ぶ)
pub fn run(dir: &Path) -> Result<Report, String> {
    let process = dir.join("process.db");
    if !process.is_file() {
        return Err(format!("{} がありません", process.display()));
    }
    let mut cmd = std::process::Command::new(svc_exe()?);
    cmd.arg("--verify").arg("--db").arg(&process);
    for (name, flag, no) in DBS {
        let p = dir.join(name);
        if p.is_file() {
            cmd.arg(flag).arg(p);
        } else {
            cmd.arg(no);
        }
    }
    let started = Instant::now();
    let out = cmd
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("xtrace-svc.exe を起動できません: {e}"))?;
    let lines = parse(&String::from_utf8_lossy(&out.stdout));
    if lines.is_empty() {
        return Err(format!(
            "xtrace-svc.exe --verify が結果を出しませんでした (終了コード {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(Report {
        lines,
        at: now_local(),
        took: started.elapsed(),
    })
}

/// `OK      <DB のパス> (<表>): <内容>` の形の行を読む (それ以外の行は読み飛ばす)
fn parse(text: &str) -> Vec<Line> {
    text.lines()
        .filter_map(|l| {
            let (status, rest) = l.split_once(' ')?;
            let status = match status {
                "OK" => Status::Ok,
                "BROKEN" => Status::Broken,
                "ERROR" => Status::Error,
                _ => return None,
            };
            let (target, detail) = rest.trim_start().split_once("): ")?;
            let (path, table) = target.rsplit_once(" (")?;
            let db = Path::new(path)
                .file_name()
                .map_or_else(|| path.to_owned(), |n| n.to_string_lossy().into_owned());
            Some(Line {
                status,
                db,
                table: table.to_owned(),
                detail: detail.to_owned(),
            })
        })
        .collect()
}

fn now_local() -> String {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let t = unsafe {
        let mut t = std::mem::zeroed();
        GetLocalTime(&mut t);
        t
    };
    format!(
        "{}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    )
}

/// 画面の状態
#[derive(Default)]
pub struct VerifyState {
    /// 最後の検証 (確かめたフォルダ, 結果)
    last: Option<(String, Result<Report, String>)>,
    /// 検証中 (確かめているフォルダ, 受け口)
    rx: Option<(String, Receiver<Result<Report, String>>)>,
}

impl App {
    pub(crate) fn verify_view(&mut self, ui: &mut Ui) {
        if let Some((dir, rx)) = &self.verify.rx {
            match rx.try_recv() {
                Ok(r) => {
                    self.verify.last = Some((dir.clone(), r));
                    self.verify.rx = None;
                }
                Err(TryRecvError::Disconnected) => self.verify.rx = None,
                Err(TryRecvError::Empty) => {
                    ui.ctx().request_repaint_after(Duration::from_millis(250))
                }
            }
        }
        let p = theme::pal(ui);
        ui.label(
            RichText::new(
                "各 DB の行はハッシュチェーンでつながっていて、途中の行を書き換える・消す・差し込むと先頭からの計算が合わなくなる。\
                 サービスも起動 10 分後と、その後 24 時間ごとに同じ確認をしてログに残す。\
                 同じマシンの管理者がチェーンごと計算し直した改ざんや、末尾を消した・古い DB に戻したことは、\
                 ここでは見つからない (ホストに控えた先頭と照合する: scripts\\chain-anchor.ps1 -Check)。",
            )
            .color(p.weak),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let running = self.verify.rx.is_some();
            if ui
                .add_enabled(!running, egui::Button::new("🛡 検証する"))
                .on_hover_text(format!("{} の DB を確かめる (読み取りだけ)", self.dir))
                .clicked()
            {
                let dir = self.dir.clone();
                let (tx, rx) = channel();
                let d = dir.clone();
                std::thread::spawn(move || {
                    let _ = tx.send(run(Path::new(&d)));
                });
                self.verify.rx = Some((dir, rx));
            }
            if running {
                ui.spinner();
                ui.label(RichText::new("確かめています (大きな DB は数分かかる)").color(p.weak));
            }
        });
        ui.add_space(8.0);
        let Some((dir, last)) = &self.verify.last else {
            return;
        };
        let r = match last {
            Ok(r) => r,
            Err(e) => {
                ui.label(RichText::new(format!("検証できませんでした: {e}")).color(p.danger_fg));
                return;
            }
        };
        let (ok, broken, err) = (
            r.count(Status::Ok),
            r.count(Status::Broken),
            r.count(Status::Error),
        );
        ui.horizontal(|ui| {
            if broken > 0 {
                theme::badge(ui, format!("壊れている {broken}"), Tone::Danger);
            } else if err == 0 {
                theme::badge(ui, "すべて一致", Tone::Plain);
            }
            if err > 0 {
                theme::badge(ui, format!("確かめられない {err}"), Tone::Warn);
            }
            ui.label(
                RichText::new(format!(
                    "{ok} / {} の表が一致 ・ {} に確かめた ({:.1} 秒) ・ {dir}",
                    r.lines.len(),
                    r.at,
                    r.took.as_secs_f32()
                ))
                .color(p.weak),
            );
        });
        ui.add_space(6.0);
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::initial(110.0))
            .column(Column::initial(110.0))
            .column(Column::initial(150.0))
            .column(Column::remainder().clip(true))
            .header(theme::HEAD_H, |mut h| {
                for t in ["状態", "DB", "表", "内容"] {
                    h.col(|ui| {
                        ui.label(theme::bold(t, 12.0).color(theme::pal(ui).weak));
                    });
                }
            })
            .body(|body| {
                body.rows(theme::ROW_H, r.lines.len(), |mut row| {
                    let l = &r.lines[row.index()];
                    row.col(|ui| {
                        let (text, tone) = match l.status {
                            Status::Ok => ("一致", Tone::Plain),
                            Status::Broken => ("壊れている", Tone::Danger),
                            Status::Error => ("確かめられない", Tone::Warn),
                        };
                        theme::badge(ui, text, tone);
                    });
                    row.col(|ui| {
                        ui.label(&l.db);
                    });
                    row.col(|ui| {
                        ui.monospace(&l.table);
                    });
                    row.col(|ui| {
                        let t = RichText::new(&l.detail);
                        ui.label(if l.status == Status::Broken {
                            t.color(theme::pal(ui).danger_fg)
                        } else {
                            t
                        })
                        .on_hover_text(&l.detail);
                    });
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verify_output() {
        let text = "OK      C:\\ProgramData\\xtrace\\process.db (process_events): 12 rows checked after id 0, head id=12 hash=ab\r\n\
                    BROKEN  C:\\copy (1)\\network.db (flows): at id 7: chain_hash does not match; 7 rows read, head id=9 hash=cd\r\n\
                    ERROR   C:\\x\\hash.db (file_hashes): unable to open database file\r\n\
                    compare the head with the last \"chain head\" line in C:\\x\\xtrace.log (or check ...)\r\n";
        let v = parse(text);
        assert_eq!(v.len(), 3);
        assert_eq!(
            v[1],
            Line {
                status: Status::Broken,
                db: "network.db".into(),
                table: "flows".into(),
                detail: "at id 7: chain_hash does not match; 7 rows read, head id=9 hash=cd".into(),
            }
        );
        assert_eq!((v[0].status, v[2].status), (Status::Ok, Status::Error));
    }
}
