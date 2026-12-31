//! 高熵随机强密码生成器与强度评估。

use rand::rngs::OsRng;
use rand::Rng;
use zeroize::Zeroizing;

use crate::i18n::t;

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{}|;:,.<>?";
const AMBIGUOUS: &str = "0O1lI";

#[derive(Debug, Clone)]
pub struct PasswordOptions {
    pub length: usize,
    pub use_upper: bool,
    pub use_lower: bool,
    pub use_digits: bool,
    pub use_symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            use_upper: true,
            use_lower: true,
            use_digits: true,
            use_symbols: true,
            exclude_ambiguous: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PasswordStrength {
    pub score: u32,
    pub entropy_bits: f64,
    pub label: &'static str,
}

fn filter_pool(raw: &str, exclude_ambiguous: bool) -> Vec<char> {
    raw.chars()
        .filter(|c| !exclude_ambiguous || !AMBIGUOUS.contains(*c))
        .collect()
}

pub fn generate_password(opts: &PasswordOptions) -> Zeroizing<String> {
    let length = opts.length.clamp(8, 128);
    let mut pools: Vec<Vec<char>> = Vec::new();
    if opts.use_upper {
        pools.push(filter_pool(UPPER, opts.exclude_ambiguous));
    }
    if opts.use_lower {
        pools.push(filter_pool(LOWER, opts.exclude_ambiguous));
    }
    if opts.use_digits {
        pools.push(filter_pool(DIGITS, opts.exclude_ambiguous));
    }
    if opts.use_symbols {
        pools.push(filter_pool(SYMBOLS, opts.exclude_ambiguous));
    }
    if pools.is_empty() {
        pools.push(filter_pool(LOWER, opts.exclude_ambiguous));
    }

    let combined: Vec<char> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let mut chars = Vec::with_capacity(length);
    for pool in &pools {
        if chars.len() < length {
            chars.push(pool[OsRng.gen_range(0..pool.len())]);
        }
    }
    while chars.len() < length {
        chars.push(combined[OsRng.gen_range(0..combined.len())]);
    }
    // Fisher-Yates 安全洗牌，消除固定前位字符池偏差
    for i in (1..chars.len()).rev() {
        let j = OsRng.gen_range(0..=i);
        chars.swap(i, j);
    }
    Zeroizing::new(chars.into_iter().collect())
}

pub fn evaluate_password_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            score: 0,
            entropy_bits: 0.0,
            label: t("strength.none"),
        };
    }
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_ascii_alphanumeric());
    let mut pool = 0.0f64;
    if has_upper {
        pool += 26.0;
    }
    if has_lower {
        pool += 26.0;
    }
    if has_digit {
        pool += 10.0;
    }
    if has_symbol {
        pool += 32.0;
    }
    let pool = pool.max(1.0);
    let entropy = (password.chars().count() as f64) * pool.log2();
    let score = (entropy / 128.0 * 100.0).round().clamp(5.0, 100.0) as u32;
    let label = if entropy < 36.0 {
        t("strength.very_weak")
    } else if entropy < 56.0 {
        t("strength.weak")
    } else if entropy < 76.0 {
        t("strength.medium")
    } else if entropy < 100.0 {
        t("strength.strong")
    } else {
        t("strength.very_strong")
    };
    PasswordStrength {
        score,
        entropy_bits: (entropy * 10.0).round() / 10.0,
        label,
    }
}
