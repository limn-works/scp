//! The outlet's implementation: the executor Context B runs at the Commit
//! step of a cross-context call. `main.rs` registers SHA-256 of this file's bytes as the
//! outlet's `implementation_hash`, so an edit here changes the hash members
//! see (`05-contexts.md` §5.4, implementation hash target).

/// Translates `input.text` into `input.target_language`.
///
/// # Errors
///
/// A message naming the missing field when `text` or `target_language` is
/// absent or not a string.
pub fn translate(input: &serde_json::Value) -> Result<serde_json::Value, String> {
    let text = input["text"]
        .as_str()
        .ok_or_else(|| "missing 'text'".to_owned())?;
    let target = input["target_language"]
        .as_str()
        .ok_or_else(|| "missing 'target_language'".to_owned())?;
    let translated = match target {
        "es" => format!("Hola, mundo! (translated from: {text})"),
        "fr" => format!("Bonjour le monde! (translated from: {text})"),
        _ => format!("[{target}] {text}"),
    };
    Ok(serde_json::json!({
        "translated": translated,
        "source_language": "en"
    }))
}
