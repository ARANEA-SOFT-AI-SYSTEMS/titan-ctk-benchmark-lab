use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Fr = 0,
    En = 1,
}

static CURRENT_LANG: AtomicU8 = AtomicU8::new(0);

pub fn current() -> Lang {
    if CURRENT_LANG.load(Ordering::Relaxed) == 1 {
        Lang::En
    } else {
        Lang::Fr
    }
}

pub fn is_en() -> bool {
    current() == Lang::En
}

pub fn set(lang: Lang) {
    CURRENT_LANG.store(lang as u8, Ordering::Relaxed);
}

pub fn set_and_save(lang: Lang) {
    set(lang);
    if let Some(p) = lang_file_path() {
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let code = match lang {
            Lang::Fr => "fr",
            Lang::En => "en",
        };
        let _ = fs::write(p, code);
    }
}

pub fn tr(fr: &'static str, en: &'static str) -> &'static str {
    if is_en() {
        en
    } else {
        fr
    }
}

fn lang_file_path() -> Option<PathBuf> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()?;
    Some(PathBuf::from(home).join("TitanCTKLab").join("lang.txt"))
}

pub fn init_auto() {
    if let Some(p) = lang_file_path() {
        if let Ok(raw) = fs::read_to_string(p) {
            let v = raw.trim().to_ascii_lowercase();
            if v.starts_with("en") {
                set(Lang::En);
                return;
            }
            if v.starts_with("fr") {
                set(Lang::Fr);
                return;
            }
        }
    }

    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            let lower = val.to_ascii_lowercase();
            if lower.starts_with("fr") {
                set(Lang::Fr);
                return;
            }
            if lower.starts_with("en") || (!lower.is_empty() && lower != "c" && lower != "posix") {
                set(Lang::En);
                return;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleLanguages"])
            .output()
        {
            if let Ok(txt) = String::from_utf8(out.stdout) {
                for line in txt.lines() {
                    let trimmed = line
                        .trim()
                        .trim_matches(|c| c == '"' || c == ',' || c == '(' || c == ')');
                    if trimmed.is_empty() {
                        continue;
                    }
                    let lower = trimmed.to_ascii_lowercase();
                    if lower.starts_with("fr") {
                        set(Lang::Fr);
                        return;
                    }
                    set(Lang::En);
                    return;
                }
            }
        }
    }

    set(Lang::Fr);
}
