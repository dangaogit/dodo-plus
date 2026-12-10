//! Bilingual localization (Simplified Chinese default, English secondary) for Dodo Plus.

/// Supported UI languages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locale {
    #[default]
    Zh,
    En,
}

impl Locale {
    pub fn control_unavailable(self) -> &'static str {
        self.pick("控制通道断开", "Control channel unavailable")
    }

    pub fn pick<'a>(self, zh: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Zh => zh,
            Self::En => en,
        }
    }
}

/// Formats an ISO-3166 country code with localized name.
pub fn geo_label(code: Option<&str>, locale: Locale) -> String {
    let Some(raw) = code.filter(|s| !s.is_empty()) else {
        return "—".into();
    };
    let iso = raw.to_ascii_uppercase();
    let name = match iso.as_str() {
        "CN" => Some(("中国", "China")),
        "HK" => Some(("香港", "Hong Kong")),
        "TW" => Some(("台湾", "Taiwan")),
        "MO" => Some(("澳门", "Macao")),
        "US" => Some(("美国", "United States")),
        "JP" => Some(("日本", "Japan")),
        "KR" => Some(("韩国", "South Korea")),
        "SG" => Some(("新加坡", "Singapore")),
        "DE" => Some(("德国", "Germany")),
        "GB" => Some(("英国", "United Kingdom")),
        "FR" => Some(("法国", "France")),
        "NL" => Some(("荷兰", "Netherlands")),
        "AU" => Some(("澳大利亚", "Australia")),
        "RU" => Some(("俄罗斯", "Russia")),
        "IN" => Some(("印度", "India")),
        "CA" => Some(("加拿大", "Canada")),
        "IE" => Some(("爱尔兰", "Ireland")),
        "BR" => Some(("巴西", "Brazil")),
        _ => None,
    };
    match name {
        Some((zh, en)) => format!("{iso} {}", locale.pick(zh, en)),
        None => iso,
    }
}

/// Formats throughput in KiB/s or MiB/s with tabular precision.
pub fn format_speed(kib_per_sec: f64) -> String {
    if kib_per_sec >= 1024.0 {
        format!("{:.1} MB/s", kib_per_sec / 1024.0)
    } else {
        format!("{:.0} KB/s", kib_per_sec.max(0.0))
    }
}

/// Formats bytes into B / KiB / MiB.
pub fn format_bytes(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.0} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats elapsed seconds as `HH:MM:SS`.
pub fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}
