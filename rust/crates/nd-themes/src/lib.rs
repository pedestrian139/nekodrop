// SPDX-License-Identifier: GPL-2.0-only
//! CSS design-token theme engine & automatic Legacy v1 (JSON) / v2 (ZIP/XAML) converter.

use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvertedTheme {
    pub id: String,
    pub display_name: String,
    pub mode: String,
    pub css: String,
    pub extracted_assets: Vec<String>,
}

/// Converts a single legacy `.nekotheme` file (v1 JSON or v2 ZIP+XAML) into v3 CSS tokens + optional assets.
pub fn convert_theme_file(path: &Path, asset_out_dir: Option<&Path>) -> Result<ConvertedTheme, String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    let fallback_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "custom".into());

    // ZIP signature "PK\x03\x04" -> v2 ZIP/XAML package
    if raw.starts_with(b"PK\x03\x04") {
        return convert_zip_package(&raw, &fallback_id, asset_out_dir);
    }

    let text = String::from_utf8(raw).map_err(|e| format!("invalid UTF-8 theme: {e}"))?;
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.starts_with('{') {
        convert_json_theme(trimmed, &fallback_id)
    } else if trimmed.starts_with('<') {
        convert_xaml_theme(trimmed, &fallback_id)
    } else {
        Err("unrecognized theme format".into())
    }
}

fn convert_zip_package(
    zip_bytes: &[u8],
    fallback_id: &str,
    asset_out_dir: Option<&Path>,
) -> Result<ConvertedTheme, String> {
    let entries = read_zip_entries(zip_bytes)?;
    let mut id = fallback_id.to_string();
    let mut display_name = fallback_id.to_string();
    let mut mode = "auto".to_string();
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut assets = Vec::new();

    if let Some((_, raw_json)) = entries
        .iter()
        .find(|(n, _)| n.ends_with(".nekotheme") || n.ends_with("theme.json") || n.ends_with("manifest.json"))
    {
        let txt = String::from_utf8_lossy(raw_json);
        if let Ok(parsed) = convert_json_theme(&txt, fallback_id) {
            id = parsed.id;
            display_name = parsed.display_name;
            mode = parsed.mode;
            for line in parsed.css.lines() {
                if let Some((k, v)) = parse_css_var_line(line) {
                    vars.insert(k, v);
                }
            }
        }
    }

    for (name, bytes) in &entries {
        if name.ends_with(".xaml") {
            let txt = String::from_utf8_lossy(bytes);
            extract_xaml_colors(&txt, &mut vars);
        } else if !name.ends_with('/') && !name.ends_with(".json") && !name.ends_with(".nekotheme") {
            let leaf = Path::new(name)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !leaf.is_empty() {
                if let Some(dir) = asset_out_dir {
                    let assets_dir = dir.join("assets");
                    let _ = fs::create_dir_all(&assets_dir);
                    let _ = fs::write(assets_dir.join(&leaf), bytes);
                }
                assets.push(leaf);
            }
        }
    }

    Ok(ConvertedTheme {
        css: render_css(&id, &display_name, &mode, &vars, &BTreeMap::new()),
        id,
        display_name,
        mode,
        extracted_assets: assets,
    })
}

fn convert_xaml_theme(xaml: &str, fallback_id: &str) -> Result<ConvertedTheme, String> {
    let mut vars = BTreeMap::new();
    extract_xaml_colors(xaml, &mut vars);
    if vars.is_empty() {
        return Err("no XAML color tokens found".into());
    }
    let css = render_css(fallback_id, fallback_id, "auto", &vars, &BTreeMap::new());
    Ok(ConvertedTheme {
        id: fallback_id.to_string(),
        display_name: fallback_id.to_string(),
        mode: "auto".into(),
        css,
        extracted_assets: Vec::new(),
    })
}

fn extract_xaml_colors(xaml: &str, vars: &mut BTreeMap<String, String>) {
    for tag in ["<Color ", "<SolidColorBrush "] {
        let mut idx = 0;
        while let Some(pos) = xaml[idx..].find(tag) {
            let start = idx + pos;
            let tag_close = xaml[start..].find('>').map(|e| start + e).unwrap_or(xaml.len());
            let open_tag = &xaml[start..tag_close];
            let body = if tag_close < xaml.len() && !open_tag.ends_with('/') {
                let after = &xaml[tag_close + 1..];
                after.split('<').next().unwrap_or("").trim()
            } else {
                ""
            };
            if let (Some(key), Some(val)) = (
                xml_attr(open_tag, "x:Key"),
                xml_attr(open_tag, "Color").or_else(|| (!body.is_empty()).then_some(body)),
            ) {
                if val.starts_with('#') {
                    vars.insert(to_css_var(key), normalize_color(val));
                }
            }
            idx = tag_close.saturating_add(1);
        }
    }
}

fn xml_attr<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let pat = format!("{name}=\"");
    let pos = s.find(&pat)? + pat.len();
    let end = pos + s[pos..].find('"')?;
    Some(&s[pos..end])
}

fn convert_json_theme(raw: &str, fallback_id: &str) -> Result<ConvertedTheme, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("parse theme json: {e}"))?;
    let id = v["id"].as_str().unwrap_or(fallback_id).to_string();
    let display_name = v["name"]["zh"]
        .as_str()
        .or_else(|| v["name"]["en"].as_str())
        .unwrap_or(&id)
        .to_string();
    let mode = v["mode"].as_str().unwrap_or("auto").to_string();

    let mut light_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut dark_vars: BTreeMap<String, String> = BTreeMap::new();

    if let Some(accent) = v["accent"].as_object() {
        if accent.get("system").and_then(|x| x.as_bool()) == Some(true) {
            light_vars.insert("--nd-accent".into(), "AccentColor".into());
            light_vars.insert("--nd-accent-source".into(), "system".into());
        }
        if let Some(l) = accent.get("light").and_then(|x| x.as_str()) {
            light_vars.insert("--nd-accent".into(), normalize_color(l));
        }
        if let Some(d) = accent.get("dark").and_then(|x| x.as_str()) {
            dark_vars.insert("--nd-accent".into(), normalize_color(d));
        }
        if let Some(lon) = accent.get("lightOn").and_then(|x| x.as_str()) {
            light_vars.insert("--nd-on-accent".into(), normalize_color(lon));
        }
        if let Some(don) = accent.get("darkOn").and_then(|x| x.as_str()) {
            dark_vars.insert("--nd-on-accent".into(), normalize_color(don));
        }
    }
    if v["colourful"].as_bool() == Some(true) {
        light_vars.insert("--nd-colourful".into(), "1".into());
    }

    if let Some(swatch) = v["swatch"].as_object() {
        if let Some(l) = swatch.get("light").and_then(|x| x.as_str()) {
            light_vars.entry("--nd-swatch".into()).or_insert_with(|| normalize_color(l));
        }
        if let Some(d) = swatch.get("dark").and_then(|x| x.as_str()) {
            dark_vars.entry("--nd-swatch".into()).or_insert_with(|| normalize_color(d));
        }
        if swatch.get("type").and_then(|x| x.as_str()) == Some("linear") {
            if let Some(stops) = swatch.get("stops").and_then(|x| x.as_array()) {
                let s = stops
                    .iter()
                    .filter_map(|st| {
                        let c = normalize_color(st.get("color")?.as_str()?);
                        let off = st.get("offset").and_then(|e| e.as_f64()).unwrap_or(0.0) * 100.0;
                        Some(format!("{c} {off:.0}%"))
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                if !s.is_empty() {
                    light_vars.insert("--nd-swatch".into(), format!("linear-gradient(135deg, {s})"));
                }
            }
        }
    }

    if let Some(colors) = v["colors"].as_object() {
        collect_color_map(colors, &mut light_vars);
    }
    if let Some(light) = v["light"].as_object() {
        collect_color_map(light, &mut light_vars);
    }
    if let Some(dark) = v["dark"].as_object() {
        collect_color_map(dark, &mut dark_vars);
    }

    if let Some(geom) = v["geometry"].as_object() {
        for (k, val) in geom {
            if let Some(num) = val.as_f64() {
                light_vars.insert(to_css_var(k), format!("{num}px"));
            }
        }
    }
    if let Some(r) = v["listRowRadius"].as_f64() {
        light_vars.insert("--nd-list-row-radius".into(), format!("{r}px"));
    }

    Ok(ConvertedTheme {
        css: render_css(&id, &display_name, &mode, &light_vars, &dark_vars),
        id,
        display_name,
        mode,
        extracted_assets: Vec::new(),
    })
}

fn collect_color_map(map: &serde_json::Map<String, Value>, out: &mut BTreeMap<String, String>) {
    let mut raw_strings: HashMap<String, String> = HashMap::new();
    for (k, val) in map {
        if let Some(s) = val.as_str() {
            if !s.starts_with('@') {
                raw_strings.insert(k.clone(), s.to_string());
            }
        }
    }
    for (k, val) in map {
        let var = to_css_var(k);
        if let Some(s) = val.as_str() {
            let resolved = resolve_token(s, &raw_strings);
            out.insert(var, resolved);
        } else if let Some(obj) = val.as_object() {
            match obj.get("type").and_then(|t| t.as_str()) {
                Some("linear") => {
                    let from = resolve_token(obj.get("from").and_then(|x| x.as_str()).unwrap_or("#ffffff"), &raw_strings);
                    let to = resolve_token(obj.get("to").and_then(|x| x.as_str()).unwrap_or("#eeeeee"), &raw_strings);
                    out.insert(var, format!("linear-gradient(135deg, {from}, {to})"));
                }
                Some("radial") => {
                    let from = resolve_token(obj.get("from").and_then(|x| x.as_str()).unwrap_or("#ffffff"), &raw_strings);
                    let to = resolve_token(obj.get("to").and_then(|x| x.as_str()).unwrap_or("#eeeeee"), &raw_strings);
                    out.insert(var, format!("radial-gradient(circle at 50% 45%, {from}, {to})"));
                }
                Some("dots") => {
                    let col = resolve_token(obj.get("color").and_then(|x| x.as_str()).unwrap_or("#00000033"), &raw_strings);
                    let spacing = obj.get("spacing").and_then(|x| x.as_f64()).unwrap_or(6.0);
                    let radius = obj.get("radius").and_then(|x| x.as_f64()).unwrap_or(1.0);
                    out.insert(
                        var,
                        format!("radial-gradient(circle, {col} {radius}px, transparent {radius}px) 0 0 / {spacing}px {spacing}px"),
                    );
                }
                Some("bands") => {
                    let stops = obj
                        .get("stops")
                        .and_then(|x| x.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|st| {
                                    let c = normalize_color(st.get("color")?.as_str()?);
                                    let end = st.get("end").and_then(|e| e.as_f64()).unwrap_or(1.0) * 100.0;
                                    Some(format!("{c} {end:.0}%"))
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_else(|| "#007aff 100%".into());
                    out.insert(var, format!("linear-gradient(90deg, {stops})"));
                }
                _ => {}
            }
        }
    }
}

fn resolve_token(raw: &str, table: &HashMap<String, String>) -> String {
    if let Some(rest) = raw.strip_prefix('@') {
        let (tok, alpha_s) = rest.split_once(':').unwrap_or((rest, "1"));
        let alpha: f64 = alpha_s.parse().unwrap_or(1.0);
        let base = table.get(tok).map(String::as_str).unwrap_or("#808080");
        return apply_alpha(base, alpha);
    }
    normalize_color(raw)
}

fn apply_alpha(hex_col: &str, alpha: f64) -> String {
    let h = hex_col.trim_start_matches('#');
    if h.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&h[0..2], 16),
            u8::from_str_radix(&h[2..4], 16),
            u8::from_str_radix(&h[4..6], 16),
        ) {
            return format!("rgba({r}, {g}, {b}, {alpha:.2})");
        }
    }
    normalize_color(hex_col)
}

/// Converts WPF `#AARRGGBB` to CSS `#RRGGBBAA` when 8 hex digits are present.
pub fn normalize_color(s: &str) -> String {
    let t = s.trim();
    if let Some(h) = t.strip_prefix('#') {
        if h.len() == 8 {
            return format!("#{}{}", &h[2..8], &h[0..2]);
        }
    }
    t.to_string()
}

fn to_css_var(key: &str) -> String {
    let mut out = String::from("--nd");
    for ch in key.chars() {
        if ch.is_ascii_uppercase() {
            out.push('-');
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out
}

fn parse_css_var_line(line: &str) -> Option<(String, String)> {
    let t = line.trim().strip_suffix(';')?;
    let (k, v) = t.split_once(':')?;
    let k = k.trim();
    if k.starts_with("--nd-") {
        Some((k.to_string(), v.trim().to_string()))
    } else {
        None
    }
}

fn render_css(
    id: &str,
    name: &str,
    mode: &str,
    light: &BTreeMap<String, String>,
    dark: &BTreeMap<String, String>,
) -> String {
    let mut css = format!("/* NekoDrop Turbo v3 theme: {id} ({name}) mode={mode} */\n:root {{\n");
    for (k, v) in light {
        css.push_str(&format!("  {k}: {v};\n"));
    }
    css.push_str("}\n");
    if !dark.is_empty() {
        css.push_str("@media (prefers-color-scheme: dark) {\n  :root {\n");
        for (k, v) in dark {
            css.push_str(&format!("    {k}: {v};\n"));
        }
        css.push_str("  }\n}\n");
    }
    css
}

/// Minimal pure-Rust ZIP local-file-header extractor supporting STORED (0) & DEFLATE (8).
fn read_zip_entries(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 30 <= data.len() {
        if &data[off..off + 4] != b"PK\x03\x04" {
            break;
        }
        let method = u16::from_le_bytes([data[off + 8], data[off + 9]]);
        let comp_size = u32::from_le_bytes(data[off + 18..off + 22].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([data[off + 26], data[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[off + 28], data[off + 29]]) as usize;
        off += 30;
        if off + name_len + extra_len + comp_size > data.len() {
            return Err("truncated ZIP entry".into());
        }
        let name = String::from_utf8_lossy(&data[off..off + name_len]).into_owned();
        off += name_len + extra_len;
        let raw = &data[off..off + comp_size];
        off += comp_size;

        let decoded = match method {
            0 => raw.to_vec(),
            8 => {
                let mut dec = DeflateDecoder::new(raw);
                let mut v = Vec::new();
                dec.read_to_end(&mut v).map_err(|e| e.to_string())?;
                v
            }
            other => return Err(format!("unsupported ZIP compression method {other}")),
        };
        out.push((name, decoded));
    }
    Ok(out)
}

/// Migrates all user themes under `%LocalAppData%\nekodrop\themes\` into `themes-v3\<id>\theme.css`.
pub fn migrate_user_themes(local_app_data_nekodrop: &Path) -> Result<Vec<PathBuf>, String> {
    let legacy_dir = local_app_data_nekodrop.join("themes");
    let v3_dir = local_app_data_nekodrop.join("themes-v3");
    let mut written = Vec::new();
    if !legacy_dir.exists() {
        return Ok(written);
    }
    let Ok(rd) = fs::read_dir(&legacy_dir) else {
        return Ok(written);
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("nekotheme") && !ext.eq_ignore_ascii_case("json") {
            continue;
        }
        let stem = p
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "custom".into());
        let theme_out = v3_dir.join(&stem);
        if let Ok(converted) = convert_theme_file(&p, Some(&theme_out)) {
            let _ = fs::create_dir_all(&theme_out);
            let css_path = theme_out.join("theme.css");
            fs::write(&css_path, converted.css.as_bytes()).map_err(|e| e.to_string())?;
            written.push(css_path);
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_all_shipped_legacy_themes_and_zip_xaml() {
        let themes_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../app/client/Themes");
        let mut count = 0;
        for entry in fs::read_dir(&themes_dir).unwrap().flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("nekotheme") {
                let c = convert_theme_file(&p, None).expect("convert shipped theme");
                assert!(c.css.contains("--nd-"), "empty CSS vars in {}", p.display());
                count += 1;
            }
        }
        assert!(count >= 9, "expected all 9 shipped themes converted, got {count}");

        // Also verify comic.nekotheme resolves @Text:0.16 to rgba(...)
        let comic = convert_theme_file(&themes_dir.join("comic.nekotheme"), None).unwrap();
        assert!(comic.css.contains("rgba(27, 31, 59, 0.16)"));
        assert!(comic.css.contains("linear-gradient("));

        // Synthetic v2 ZIP package with XAML + asset
        let tmp = std::env::temp_dir().join(format!("nd-theme-zip-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let xaml = b"<ResourceDictionary><Color x:Key=\"PanelBg\">#CC112233</Color></ResourceDictionary>";
        let asset = b"PNGDATA";
        let mut zip = Vec::new();
        for (name, data) in [("styles.xaml", xaml.as_slice()), ("badge.png", asset.as_slice())] {
            zip.extend_from_slice(b"PK\x03\x04");
            zip.extend_from_slice(&20u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&[0u8; 8]);
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(data);
        }
        let zip_path = tmp.join("v2pack.nekotheme");
        fs::write(&zip_path, zip).unwrap();
        let res = convert_theme_file(&zip_path, Some(&tmp.join("out"))).unwrap();
        assert!(res.css.contains("--nd-panel-bg: #112233CC;"));
        assert_eq!(res.extracted_assets, vec!["badge.png"]);
        let _ = fs::remove_dir_all(&tmp);
    }
}
