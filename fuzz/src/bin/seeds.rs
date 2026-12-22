//! Writes the starting corpus: `seeds <corpus folder>` creates one folder per target.
fn main() -> std::io::Result<()> {
    let root = std::env::args_os().nth(1).expect("corpus folder");
    for target in rpm_fuzz::TARGETS {
        let dir = std::path::Path::new(&root).join(target.name);
        std::fs::create_dir_all(&dir)?;
        for (i, seed) in (target.seeds)().into_iter().enumerate() {
            std::fs::write(dir.join(format!("seed-{i:02}")), seed)?;
        }
    }
    Ok(())
}
