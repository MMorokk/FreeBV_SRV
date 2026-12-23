//! What server plugins see of a turn (`ai.request.filter`).

use freebv_plugin_host::server::ai::{Message, Part, PartKind};
use serde_json::Value;

/// `messages` as plugins get them: every text the AI would read, no
/// pictures. Call it on a history that passed [`super::check::messages`].
pub fn conversation(messages: &[Value]) -> Vec<Message> {
    messages
        .iter()
        .map(|m| Message {
            from_user: m["role"] == "user",
            parts: match &m["content"] {
                Value::String(t) => vec![part(PartKind::Text, t.as_str())],
                c => c
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(block)
                    .collect(),
            },
        })
        .collect()
}

fn part(kind: PartKind, text: impl Into<String>) -> Part {
    Part {
        kind,
        text: text.into(),
    }
}

fn block(b: &Value) -> Option<Part> {
    let text = |k: &str| b[k].as_str().unwrap_or_default();
    Some(match b["type"].as_str()? {
        "text" => part(PartKind::Text, text("text")),
        "thinking" => part(PartKind::Thinking, text("thinking")),
        "image" => part(PartKind::Photo, ""),
        "tool_use" => part(
            PartKind::ToolCall,
            format!("{} {}", text("name"), b["input"]),
        ),
        "tool_result" => part(
            PartKind::ToolResult,
            match &b["content"] {
                Value::Array(parts) => parts
                    .iter()
                    .filter_map(|p| p["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                c => c.as_str().unwrap_or_default().to_owned(),
            },
        ),
        // Encrypted thinking and model switches say nothing readable.
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn plugins_see_every_text_and_no_picture() {
        let c = conversation(&[
            json!({"role": "user", "content": "plain"}),
            json!({"role": "user", "content": [
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "UEhP"}},
                {"type": "text", "text": "What burnt?"}
            ]}),
            json!({"role": "assistant", "content": [
                {"type": "thinking", "thinking": "hm", "signature": "x"},
                {"type": "redacted_thinking", "data": "zz"},
                {"type": "text", "text": "Let me look."},
                {"type": "tool_use", "id": "1", "name": "get_part", "input": {"name": "U7"}}
            ]}),
            json!({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "1", "content": "a buck"},
                {"type": "tool_result", "tool_use_id": "2", "content": [
                    {"type": "text", "text": "one"}, {"type": "text", "text": "two"}
                ]},
                {"type": "tool_result", "tool_use_id": "3"}
            ]}),
        ]);
        let flat: Vec<(bool, PartKind, &str)> = c
            .iter()
            .flat_map(|m| {
                m.parts
                    .iter()
                    .map(|p| (m.from_user, p.kind, p.text.as_str()))
            })
            .collect();
        assert_eq!(
            flat,
            [
                (true, PartKind::Text, "plain"),
                (true, PartKind::Photo, ""),
                (true, PartKind::Text, "What burnt?"),
                (false, PartKind::Thinking, "hm"),
                (false, PartKind::Text, "Let me look."),
                (false, PartKind::ToolCall, r#"get_part {"name":"U7"}"#),
                (true, PartKind::ToolResult, "a buck"),
                (true, PartKind::ToolResult, "one\ntwo"),
                (true, PartKind::ToolResult, ""),
            ]
        );
        assert_eq!(c.len(), 4);
    }
}
