//! Adaptateur **Anthropic** (API Messages native, `POST /messages`, base `https://api.anthropic.com/v1`
//! configurée dans le runtime ; L17-anthropic, PC153). Même comportement que
//! `synco_api/src/services/ai/providerAdapters/anthropic.ts`.
//!
//! - **aucune clé ni version dans la requête** : `x-api-key` et `anthropic-version` sont ajoutés par le
//!   mandataire du superviseur ; le worker ne voit jamais la clé (D1) ;
//! - `system` en champ de premier niveau, `max_tokens` = `maxOutputTokensPerCall`, flux SSE ;
//! - outils `{ name, description, input_schema }`, un seul appel par réponse demandé
//!   (`disable_parallel_tool_use`) ; résultats d'outils en blocs `tool_result` d'un message `user`
//!   (les résultats consécutifs sont regroupés) ;
//! - raisonnement : `thinking: { type: "adaptive", display: "summarized" }` et `output_config.effort`
//!   seulement pour les modèles qui les acceptent ; ni `temperature` (refusée par les modèles récents) ;
//! - identifiants d'appel : `^[a-zA-Z0-9_-]+$` exigé par l'API, les autres caractères deviennent `_` ;
//! - erreurs classées par le champ `error.type`, jamais par le message (il peut recopier le contenu).

use serde_json::{Value, json};

use super::openai::{MAX_SSE_LINE, effort_str};
use super::{
    ChatMessage, ChatRequest, ChatToolCall, FinishReason, HttpCall, LlmAdapter, LlmError, LlmEvent, StreamDecoder,
    Usage, classify_http_error,
};

/// Adaptateur Anthropic.
#[derive(Debug, Clone, Copy, Default)]
pub struct Anthropic;

/// Modèle qui accepte `thinking: adaptive` et `output_config.effort` (Opus 4.6+, Sonnet 4.6+/5+, Haiku 5+,
/// Fable, Mythos). Haiku 4.5 et les modèles plus anciens veulent `budget_tokens` : rien n'est envoyé.
#[must_use]
pub fn supports_adaptive(model: &str) -> bool {
    let m = model.rsplit('/').next().unwrap_or(model);
    ["claude-fable", "claude-mythos", "claude-opus-5", "claude-opus-4-6", "claude-opus-4-7", "claude-opus-4-8"]
        .iter()
        .chain(["claude-sonnet-5", "claude-sonnet-4-6", "claude-haiku-5"].iter())
        .any(|p| m.starts_with(p))
}

/// Taille maximale d'une signature ou de données `redacted_thinking` conservées.
const MAX_SIGNATURE_BYTES: usize = 256 * 1024;
/// Nombre de tours d'outils dont le raisonnement est gardé (le worker n'en rejoue qu'un à la fois).
const MAX_REMEMBERED: usize = 64;

type ReasoningStore = std::sync::Mutex<std::collections::VecDeque<(String, Vec<Value>)>>;

fn store() -> &'static ReasoningStore {
    static S: std::sync::OnceLock<ReasoningStore> = std::sync::OnceLock::new();
    S.get_or_init(Default::default)
}

/// Garde, en mémoire du worker seulement (jamais écrits dans le transcript ni envoyés à l'app), les blocs de
/// raisonnement signés du message dont le premier `tool_use` porte `first_call_id`.
fn remember_reasoning(first_call_id: &str, blocks: Vec<Value>) {
    if blocks.is_empty() {
        return;
    }
    let key = clean_id(first_call_id);
    let mut q = store().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    q.retain(|(k, _)| *k != key);
    q.push_back((key, blocks));
    while q.len() > MAX_REMEMBERED {
        q.pop_front();
    }
}

fn recall_reasoning(first_call_id: &str) -> Vec<Value> {
    let key = clean_id(first_call_id);
    let q = store().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    q.iter().find(|(k, _)| *k == key).map(|(_, b)| b.clone()).unwrap_or_default()
}

fn clean_id(id: &str) -> String {
    let s: String =
        id.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect();
    if s.is_empty() { "call".to_owned() } else { s }
}

fn tool_input(arguments: &str) -> Value {
    match serde_json::from_str::<Value>(arguments) {
        Ok(v @ Value::Object(_)) => v,
        _ => json!({}),
    }
}

/// Messages au format de l'API : les résultats d'outils consécutifs forment UN message `user`.
#[must_use]
pub fn wire_messages(messages: &[ChatMessage]) -> Vec<Value> {
    let mut wire: Vec<Value> = Vec::new();
    for m in messages {
        match m {
            ChatMessage::User { content } => wire.push(json!({ "role": "user", "content": content })),
            ChatMessage::Assistant { content, tool_calls } => {
                // Tour d'outils : l'API veut les blocs de raisonnement signés du message qui contient le
                // `tool_use`, inchangés et AVANT le reste (sans eux : 400 quand la réflexion est active).
                let mut blocks: Vec<Value> = tool_calls.first().map(|tc| recall_reasoning(&tc.id)).unwrap_or_default();
                if let Some(t) = content.as_deref().filter(|t| !t.trim().is_empty()) {
                    blocks.push(json!({ "type": "text", "text": t }));
                }
                for tc in tool_calls {
                    blocks.push(json!({
                        "type": "tool_use", "id": clean_id(&tc.id), "name": tc.name, "input": tool_input(&tc.arguments),
                    }));
                }
                if blocks.is_empty() {
                    blocks.push(json!({ "type": "text", "text": "." }));
                }
                wire.push(json!({ "role": "assistant", "content": blocks }));
            }
            ChatMessage::Tool { tool_call_id, content } => {
                let block = json!({ "type": "tool_result", "tool_use_id": clean_id(tool_call_id), "content": content });
                let last_is_results = wire.last().is_some_and(|w| {
                    w.get("role").and_then(Value::as_str) == Some("user")
                        && w.get("content").and_then(Value::as_array).is_some_and(|a| {
                            a.iter().all(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
                        })
                });
                if last_is_results
                    && let Some(arr) = wire.last_mut().and_then(|w| w.get_mut("content")).and_then(Value::as_array_mut)
                {
                    arr.push(block);
                } else {
                    wire.push(json!({ "role": "user", "content": [block] }));
                }
            }
        }
    }
    wire
}

fn wire_tools(req: &ChatRequest) -> Value {
    Value::Array(
        req.tools
            .iter()
            .map(|t| {
                let mut schema = if t.parameters.is_object() { t.parameters.clone() } else { json!({}) };
                if schema.get("type").is_none() {
                    crate::json_set(&mut schema, "type", json!("object"));
                }
                json!({ "name": t.name, "description": t.description, "input_schema": schema })
            })
            .collect(),
    )
}

impl LlmAdapter for Anthropic {
    fn id(&self) -> &'static str {
        "anthropic"
    }

    fn build(&self, req: &ChatRequest) -> Result<HttpCall, LlmError> {
        let mut body = json!({
            "model": req.model,
            "system": req.system,
            "messages": wire_messages(&req.messages),
            "stream": true,
            "max_tokens": req.max_output_tokens.max(1),
        });
        if supports_adaptive(&req.model) {
            crate::json_set(&mut body, "thinking", json!({ "type": "adaptive", "display": "summarized" }));
            crate::json_set(&mut body, "output_config", json!({ "effort": effort_str(req.reasoning_effort) }));
        }
        if !req.tools.is_empty() {
            crate::json_set(&mut body, "tools", wire_tools(req));
            crate::json_set(&mut body, "tool_choice", json!({ "type": "auto", "disable_parallel_tool_use": true }));
        }
        let headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("accept".into(), "text/event-stream".into()),
        ];
        let body = serde_json::to_vec(&body).map_err(|_| LlmError::Rejected { status: 0 })?;
        Ok(HttpCall { method: "POST", path: "/messages", headers, body })
    }

    fn decoder(&self) -> Box<dyn StreamDecoder> {
        Box::new(MessagesDecoder::default())
    }

    fn classify_error(&self, status: u16, retry_after_secs: Option<u64>, body: &[u8]) -> LlmError {
        let base = classify_http_error(status, retry_after_secs, body);
        if !matches!(base, LlmError::Rejected { .. } | LlmError::Provider { .. }) {
            return base;
        }
        let v = serde_json::from_slice::<Value>(body).unwrap_or(Value::Null);
        match v.get("error").and_then(|e| e.get("type")).and_then(Value::as_str).unwrap_or_default() {
            "authentication_error" | "permission_error" => LlmError::Auth,
            "rate_limit_error" => LlmError::RateLimited { retry_after_secs },
            "overloaded_error" | "api_error" => LlmError::Provider { status },
            "timeout_error" => LlmError::Timeout,
            _ => base,
        }
    }
}

#[derive(Default)]
struct Block {
    kind: BlockKind,
    id: String,
    name: String,
    arguments: String,
    /// Raisonnement (`thinking`) et signature, ou données chiffrées d'un bloc `redacted_thinking`.
    thinking: String,
    signature: String,
    redacted: Option<String>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    #[default]
    Other,
    Text,
    Thinking,
    ToolUse,
    Redacted,
}

/// Décodeur du flux SSE de l'API Messages (`message_start` … `message_stop`).
#[derive(Default)]
pub struct MessagesDecoder {
    line: Vec<u8>,
    blocks: Vec<(u64, Block)>,
    calls: Vec<ChatToolCall>,
    /// Blocs de raisonnement signés du message, à rendre tels quels avec le `tool_use` (boucle d'outils).
    reasoning: Vec<Value>,
    stop_reason: Option<String>,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    stopped: bool,
    done: bool,
    text_bytes: usize,
    args_bytes: usize,
}

impl core::fmt::Debug for MessagesDecoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MessagesDecoder").field("calls", &self.calls.len()).finish_non_exhaustive()
    }
}

fn u(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

impl MessagesDecoder {
    fn count_text(&mut self, n: usize) -> Result<(), LlmError> {
        self.text_bytes = self.text_bytes.saturating_add(n);
        if self.text_bytes > super::MAX_STREAM_TEXT_BYTES { Err(LlmError::TooLarge) } else { Ok(()) }
    }

    fn block_mut(&mut self, index: u64) -> Option<&mut Block> {
        self.blocks.iter_mut().find(|(i, _)| *i == index).map(|(_, b)| b)
    }

    fn event(&mut self, json: &Value, out: &mut Vec<LlmEvent>) -> Result<(), LlmError> {
        match json.get("type").and_then(Value::as_str).unwrap_or_default() {
            "error" => return Err(LlmError::BadStream),
            "message_start" => {
                if let Some(us) = json.get("message").and_then(|m| m.get("usage")) {
                    let sum = ["input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"]
                        .iter()
                        .filter_map(|k| u(us, k))
                        .fold(None, |a: Option<u64>, n| Some(a.unwrap_or(0).saturating_add(n)));
                    self.input_tokens = sum;
                    self.output_tokens = u(us, "output_tokens").or(self.output_tokens);
                }
            }
            "content_block_start" => {
                let index = u(json, "index").unwrap_or(0);
                let cb = json.get("content_block").unwrap_or(&Value::Null);
                let kind = match cb.get("type").and_then(Value::as_str) {
                    Some("text") => BlockKind::Text,
                    Some("thinking") => BlockKind::Thinking,
                    Some("tool_use") => BlockKind::ToolUse,
                    Some("redacted_thinking") => BlockKind::Redacted,
                    _ => BlockKind::Other,
                };
                if self.blocks.len() >= 64 {
                    return Err(LlmError::TooLarge);
                }
                let block = Block {
                    kind,
                    id: cb.get("id").and_then(Value::as_str).unwrap_or_default().to_owned(),
                    name: cb.get("name").and_then(Value::as_str).unwrap_or_default().to_owned(),
                    arguments: String::new(),
                    thinking: String::new(),
                    signature: String::new(),
                    redacted: (kind == BlockKind::Redacted)
                        .then(|| cb.get("data").and_then(Value::as_str).unwrap_or_default().to_owned()),
                };
                if kind == BlockKind::Text
                    && let Some(t) = cb.get("text").and_then(Value::as_str).filter(|t| !t.is_empty())
                {
                    self.count_text(t.len())?;
                    out.push(LlmEvent::Text(t.to_owned()));
                }
                self.blocks.push((index, block));
            }
            "content_block_delta" => {
                let index = u(json, "index").unwrap_or(0);
                let delta = json.get("delta").unwrap_or(&Value::Null);
                match delta.get("type").and_then(Value::as_str) {
                    Some("text_delta") => {
                        if let Some(t) = delta.get("text").and_then(Value::as_str).filter(|t| !t.is_empty()) {
                            self.count_text(t.len())?;
                            out.push(LlmEvent::Text(t.to_owned()));
                        }
                    }
                    Some("thinking_delta") => {
                        if let Some(t) = delta.get("thinking").and_then(Value::as_str).filter(|t| !t.is_empty()) {
                            self.count_text(t.len())?;
                            out.push(LlmEvent::Thinking(t.to_owned()));
                            if let Some(b) = self.block_mut(index) {
                                b.thinking.push_str(t);
                            }
                        }
                    }
                    Some("signature_delta") => {
                        let sig = delta.get("signature").and_then(Value::as_str).unwrap_or_default();
                        if sig.len() > MAX_SIGNATURE_BYTES {
                            return Err(LlmError::TooLarge);
                        }
                        if let Some(b) = self.block_mut(index) {
                            b.signature = sig.to_owned();
                        }
                    }
                    Some("input_json_delta") => {
                        let piece = delta.get("partial_json").and_then(Value::as_str).unwrap_or_default();
                        self.args_bytes = self.args_bytes.saturating_add(piece.len());
                        if self.args_bytes > super::MAX_TOOL_ARGS_BYTES {
                            return Err(LlmError::TooLarge);
                        }
                        if let Some(b) = self.block_mut(index) {
                            b.arguments.push_str(piece);
                        }
                    }
                    _ => {}
                }
            }
            "content_block_stop" => {
                let index = u(json, "index").unwrap_or(0);
                if let Some(pos) = self.blocks.iter().position(|(i, _)| *i == index) {
                    let (_, b) = self.blocks.remove(pos);
                    match b.kind {
                        BlockKind::Thinking if !b.signature.is_empty() && self.reasoning.len() < 8 => {
                            self.reasoning
                                .push(json!({ "type": "thinking", "thinking": b.thinking, "signature": b.signature }));
                        }
                        BlockKind::Redacted if self.reasoning.len() < 8 => {
                            if let Some(data) =
                                b.redacted.as_deref().filter(|d| !d.is_empty() && d.len() <= MAX_SIGNATURE_BYTES)
                            {
                                self.reasoning.push(json!({ "type": "redacted_thinking", "data": data }));
                            }
                        }
                        _ => {}
                    }
                    if b.kind == BlockKind::ToolUse && !b.name.is_empty() && self.calls.len() < 16 {
                        let arguments = if b.arguments.trim().is_empty() { "{}".to_owned() } else { b.arguments };
                        self.calls.push(ChatToolCall { id: b.id, name: b.name, arguments });
                    }
                }
            }
            "message_delta" => {
                if let Some(r) = json.get("delta").and_then(|d| d.get("stop_reason")).and_then(Value::as_str) {
                    self.stop_reason = Some(r.to_owned());
                }
                if let Some(us) = json.get("usage") {
                    self.output_tokens = u(us, "output_tokens").or(self.output_tokens);
                }
            }
            "message_stop" => self.stopped = true,
            _ => {}
        }
        Ok(())
    }

    fn feed_line(&mut self, line: &[u8], out: &mut Vec<LlmEvent>) -> Result<(), LlmError> {
        let text = String::from_utf8_lossy(line);
        let Some(payload) = text.trim().strip_prefix("data:").map(str::trim) else { return Ok(()) };
        if payload.is_empty() {
            return Ok(());
        }
        let Ok(json) = serde_json::from_str::<Value>(payload) else { return Ok(()) };
        self.event(&json, out)
    }
}

impl StreamDecoder for MessagesDecoder {
    fn push(&mut self, chunk: &[u8], out: &mut Vec<LlmEvent>) -> Result<(), LlmError> {
        for &b in chunk {
            if b == b'\n' {
                let line = core::mem::take(&mut self.line);
                self.feed_line(&line, out)?;
            } else {
                if self.line.len() >= MAX_SSE_LINE {
                    return Err(LlmError::BadStream);
                }
                self.line.push(b);
            }
        }
        Ok(())
    }

    fn finish(&mut self, out: &mut Vec<LlmEvent>) -> Result<(), LlmError> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        let rest = core::mem::take(&mut self.line);
        self.feed_line(&rest, out)?;
        // PC9 : un flux fermé avant `message_stop` est un flux coupé (réessayable).
        if !self.stopped {
            return Err(LlmError::BadStream);
        }
        let has_calls = !self.calls.is_empty();
        if let Some(first) = self.calls.first() {
            remember_reasoning(&first.id, core::mem::take(&mut self.reasoning));
        }
        for c in self.calls.drain(..) {
            out.push(LlmEvent::ToolCall(c));
        }
        if self.input_tokens.is_some() || self.output_tokens.is_some() {
            out.push(LlmEvent::Usage(Usage {
                prompt_tokens: self.input_tokens,
                completion_tokens: self.output_tokens,
                total_tokens: None,
                reasoning_tokens: None,
            }));
        }
        let reason = match self.stop_reason.take().as_deref() {
            _ if has_calls => FinishReason::ToolCalls,
            Some("end_turn" | "stop_sequence") | None => FinishReason::Stop,
            Some("max_tokens") => FinishReason::Length,
            Some(other) => FinishReason::Other(other.chars().filter(char::is_ascii_alphanumeric).take(32).collect()),
        };
        out.push(LlmEvent::Done(reason));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use runtime_protocol::pipe::ReasoningEffort;

    use super::super::ToolDef;
    use super::*;

    fn req(model: &str) -> ChatRequest {
        ChatRequest {
            model: model.into(),
            system: "sys".into(),
            messages: vec![
                ChatMessage::User { content: "Bonjour".into() },
                ChatMessage::Assistant {
                    content: Some("Je regarde".into()),
                    tool_calls: vec![
                        ChatToolCall { id: "call.1".into(), name: "list_spaces".into(), arguments: "{}".into() },
                        ChatToolCall { id: "toolu_2".into(), name: "list_members".into(), arguments: "oups".into() },
                    ],
                },
                ChatMessage::Tool { tool_call_id: "call.1".into(), content: "[]".into() },
                ChatMessage::Tool { tool_call_id: "toolu_2".into(), content: "[1]".into() },
            ],
            tools: vec![ToolDef { name: "list_spaces".into(), description: "d".into(), parameters: json!({}) }],
            reasoning_effort: ReasoningEffort::High,
            max_output_tokens: 4096,
            bearer: None,
        }
    }

    fn body(call: &HttpCall) -> Value {
        serde_json::from_slice(&call.body).unwrap()
    }

    #[test]
    fn requete() {
        let call = Anthropic.build(&req("claude-sonnet-5-5")).unwrap();
        assert_eq!((call.method, call.path), ("POST", "/messages"));
        // Invariant : la clé et la version sont ajoutées par le mandataire, jamais par le worker.
        assert!(
            !call
                .headers
                .iter()
                .any(|(k, _)| matches!(k.as_str(), "x-api-key" | "anthropic-version" | "authorization"))
        );
        let b = body(&call);
        assert_eq!(b["system"], "sys");
        assert_eq!(b["max_tokens"], 4096);
        assert_eq!(b["stream"], true);
        assert!(b.get("temperature").is_none());
        assert_eq!(b["thinking"], json!({ "type": "adaptive", "display": "summarized" }));
        assert_eq!(b["output_config"]["effort"], "high");
        assert_eq!(b["tools"][0]["input_schema"]["type"], "object");
        assert_eq!(b["tool_choice"], json!({ "type": "auto", "disable_parallel_tool_use": true }));
        // Identifiant nettoyé, arguments illisibles = objet vide, résultats regroupés en un message.
        assert_eq!(b["messages"][1]["content"][1]["id"], "call_1");
        assert_eq!(b["messages"][1]["content"][2]["input"], json!({}));
        assert_eq!(b["messages"].as_array().unwrap().len(), 3);
        assert_eq!(b["messages"][2]["content"][0]["tool_use_id"], "call_1");
        assert_eq!(
            b["messages"][2]["content"][1],
            json!({ "type": "tool_result", "tool_use_id": "toolu_2", "content": "[1]" })
        );
        let old = body(&Anthropic.build(&req("claude-haiku-4-5")).unwrap());
        assert!(old.get("thinking").is_none() && old.get("output_config").is_none());
    }

    fn decode(chunks: &[&str]) -> Result<Vec<LlmEvent>, LlmError> {
        let mut d = MessagesDecoder::default();
        let mut out = Vec::new();
        for c in chunks {
            d.push(c.as_bytes(), &mut out)?;
        }
        d.finish(&mut out)?;
        Ok(out)
    }

    #[test]
    fn flux_texte_raisonnement_usage() {
        let ev = decode(&[
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":5,\"output_tokens\":1}}}\n\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hm\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"xx\"}}\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n",
            "data: {\"type\":\"ping\"}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Bon\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"jour\"}}\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n",
            "data: {\"type\":\"message_stop\"}\n",
        ])
        .unwrap();
        assert_eq!(
            ev,
            vec![
                LlmEvent::Thinking("hm".into()),
                LlmEvent::Text("Bon".into()),
                LlmEvent::Text("jour".into()),
                LlmEvent::Usage(Usage {
                    prompt_tokens: Some(15),
                    completion_tokens: Some(7),
                    total_tokens: None,
                    reasoning_tokens: None
                }),
                LlmEvent::Done(FinishReason::Stop),
            ]
        );
    }

    #[test]
    fn flux_appel_d_outil_coupe() {
        let ev = decode(&[
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_9\",\"name\":\"search_messages\",\"input\":{}}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"que",
            "ry\\\":\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"wifi\\\"}\"}}\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":3}}\n",
            "data: {\"type\":\"message_stop\"}\n",
        ])
        .unwrap();
        assert_eq!(
            ev,
            vec![
                LlmEvent::ToolCall(ChatToolCall {
                    id: "toolu_9".into(),
                    name: "search_messages".into(),
                    arguments: r#"{"query":"wifi"}"#.into()
                }),
                LlmEvent::Usage(Usage { completion_tokens: Some(3), ..Usage::default() }),
                LlmEvent::Done(FinishReason::ToolCalls),
            ]
        );
    }

    #[test]
    fn fins_erreurs_et_bornes() {
        let max = decode(&[
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n",
            "data: {\"type\":\"message_stop\"}\n",
        ])
        .unwrap();
        assert_eq!(max.last(), Some(&LlmEvent::Done(FinishReason::Length)));
        // Flux coupé : réessayable, jamais de fin synthétique.
        let cut =
            decode(&["data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n"]);
        assert_eq!(cut.unwrap_err(), LlmError::BadStream);
        assert!(LlmError::BadStream.retryable());
        // Erreur annoncée dans le flux (surcharge).
        let err = decode(&["data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"x\"}}\n"]);
        assert_eq!(err.unwrap_err(), LlmError::BadStream);
        // Arguments d'outil au-delà de la borne.
        let big = "x".repeat(600 * 1024);
        let chunk = format!(
            "data: {}\n",
            json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "input_json_delta", "partial_json": big } })
        );
        let mut d = MessagesDecoder::default();
        let mut out = Vec::new();
        d.push(chunk.as_bytes(), &mut out).unwrap();
        assert_eq!(d.push(chunk.as_bytes(), &mut out).unwrap_err(), LlmError::TooLarge);
    }

    #[test]
    fn classement_des_erreurs() {
        let a = Anthropic;
        let t = |s, ty: &str| {
            a.classify_error(
                s,
                Some(2),
                format!(r#"{{"type":"error","error":{{"type":"{ty}","message":"zzz"}}}}"#).as_bytes(),
            )
        };
        assert_eq!(t(401, "authentication_error"), LlmError::Auth);
        assert_eq!(t(403, "permission_error"), LlmError::Auth);
        assert_eq!(t(429, "rate_limit_error"), LlmError::RateLimited { retry_after_secs: Some(2) });
        assert_eq!(t(529, "overloaded_error"), LlmError::Provider { status: 529 });
        assert_eq!(t(404, "not_found_error"), LlmError::Rejected { status: 404 });
        assert_eq!(t(400, "invalid_request_error"), LlmError::Rejected { status: 400 });
        assert_eq!(a.classify_error(429, None, br#"{"error":"proxy_call_budget"}"#), LlmError::CallBudget);
    }

    #[test]
    fn modeles_a_reflexion_adaptative() {
        for m in ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2", "claude-sonnet-4-6"] {
            assert!(supports_adaptive(m), "{m}");
        }
        for m in ["claude-haiku-4-5", "claude-sonnet-4-5", "gpt-4o"] {
            assert!(!supports_adaptive(m), "{m}");
        }
    }

    /// L'API exige, dans la boucle d'outils, les blocs de raisonnement signés du message qui porte le `tool_use` :
    /// conservés avec leur signature intacte et rendus AVANT le `tool_use`. Échoue sans cette conservation.
    #[test]
    fn raisonnement_signe_rendu_avec_le_tool_use() {
        let ev = decode(&[
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"je vois\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"SIG-OPAQUE==\"}}\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"redacted_thinking\",\"data\":\"ENC\"}}\n",
            "data: {\"type\":\"content_block_stop\",\"index\":1}\n",
            "data: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_SIGTEST\",\"name\":\"list_spaces\"}}\n",
            "data: {\"type\":\"content_block_delta\",\"index\":2,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n",
            "data: {\"type\":\"content_block_stop\",\"index\":2}\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n",
            "data: {\"type\":\"message_stop\"}\n",
        ])
        .unwrap();
        let call = ev.iter().find_map(|e| if let LlmEvent::ToolCall(c) = e { Some(c.clone()) } else { None }).unwrap();
        let w = wire_messages(&[
            ChatMessage::User { content: "q".into() },
            ChatMessage::Assistant { content: None, tool_calls: vec![call] },
        ]);
        let blocks = w[1]["content"].as_array().unwrap();
        assert_eq!(blocks[0], json!({ "type": "thinking", "thinking": "je vois", "signature": "SIG-OPAQUE==" }));
        assert_eq!(blocks[1], json!({ "type": "redacted_thinking", "data": "ENC" }));
        assert_eq!(blocks[2]["type"], "tool_use");
        // Un autre tour d'outils sans raisonnement mémorisé n'en reçoit pas.
        let w = wire_messages(&[ChatMessage::Assistant {
            content: None,
            tool_calls: vec![ChatToolCall { id: "toolu_AUTRE".into(), name: "n".into(), arguments: "{}".into() }],
        }]);
        assert_eq!(w[0]["content"].as_array().unwrap().len(), 1);
    }
}
