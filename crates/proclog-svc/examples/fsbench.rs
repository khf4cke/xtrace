//! 開発用ベンチマーク: ファイル操作とプロセス起動の速さを測る (F6)。
//! 使い方: fsbench DIR [files] [threads] [procs]

use std::{fs, io::Write, path::PathBuf, process::Command, time::Instant};

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(
        args.next()
            .expect("usage: fsbench DIR [files] [threads] [procs]"),
    );
    let files: usize = args.next().map_or(5000, |s| s.parse().unwrap());
    let threads: usize = args.next().map_or(4, |s| s.parse().unwrap());
    let procs: usize = args.next().map_or(200, |s| s.parse().unwrap());
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1 組 = 作成+書き込み 3 回+閉じる、再オープンして追記、名前変更、読み込み、削除
    let t = Instant::now();
    std::thread::scope(|s| {
        for w in 0..threads {
            let dir = &dir;
            s.spawn(move || {
                let buf = vec![0x5au8; 4096];
                for i in 0..files / threads {
                    let a = dir.join(format!("w{w}-{i}.tmp"));
                    let b = dir.join(format!("w{w}-{i}.dat"));
                    let mut f = fs::File::create(&a).unwrap();
                    for _ in 0..3 {
                        f.write_all(&buf).unwrap();
                    }
                    drop(f);
                    fs::OpenOptions::new()
                        .append(true)
                        .open(&a)
                        .unwrap()
                        .write_all(b"x")
                        .unwrap();
                    fs::rename(&a, &b).unwrap();
                    let _ = fs::read(&b).unwrap();
                    fs::remove_file(&b).unwrap();
                }
            });
        }
    });
    let fs_secs = t.elapsed().as_secs_f64();
    let sets = files / threads * threads;

    // メタデータ: 属性 (読み取り専用の付け外し)、更新日時、切り詰め、ハードリンクの作成と削除
    let t = Instant::now();
    std::thread::scope(|s| {
        for w in 0..threads {
            let dir = &dir;
            s.spawn(move || {
                let a = dir.join(format!("m{w}.dat"));
                let l = dir.join(format!("m{w}.lnk"));
                fs::write(&a, vec![0u8; 4096]).unwrap();
                for i in 0..files / threads {
                    let mut p = fs::metadata(&a).unwrap().permissions();
                    p.set_readonly(true);
                    fs::set_permissions(&a, p.clone()).unwrap();
                    #[allow(clippy::permissions_set_readonly_false)]
                    p.set_readonly(false);
                    fs::set_permissions(&a, p).unwrap();
                    let f = fs::OpenOptions::new().write(true).open(&a).unwrap();
                    f.set_modified(
                        std::time::SystemTime::UNIX_EPOCH
                            + std::time::Duration::from_secs(i as u64),
                    )
                    .unwrap();
                    f.set_len(100 + (i % 100) as u64).unwrap();
                    drop(f);
                    fs::hard_link(&a, &l).unwrap();
                    fs::remove_file(&l).unwrap();
                }
            });
        }
    });
    let meta_secs = t.elapsed().as_secs_f64();

    let t = Instant::now();
    for _ in 0..procs {
        Command::new("cmd.exe")
            .args(["/c", "exit 0"])
            .status()
            .unwrap();
    }
    let proc_secs = t.elapsed().as_secs_f64();
    let _ = fs::remove_dir_all(&dir);

    println!(
        "files: {sets} sets in {fs_secs:.2}s = {:.0} sets/s | meta: {sets} sets in {meta_secs:.2}s = {:.0} sets/s | procs: {procs} in {proc_secs:.2}s = {:.1} ms/proc",
        sets as f64 / fs_secs,
        sets as f64 / meta_secs,
        proc_secs * 1000.0 / procs.max(1) as f64
    );
}
