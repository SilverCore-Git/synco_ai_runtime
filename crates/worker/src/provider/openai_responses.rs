//! Adaptateur **OpenAI sur l'API Responses** (`POST /responses` en SSE), même comportement que
//! `synco_api/src/services/ai/providerAdapters/openaiResponses.ts`.
//!
//! Chat Completions refuse les outils dès qu'un modèle raisonne (gpt-6-luna : « Function tools with
//! reasoning_effort are not supported… use /v1/responses ») ; Responses accepte les deux ensemble.
//! La passerelle, `custom`, Mistral et Gemini restent sur Chat Completions ([`super::openai`]).
//!
//! - `store: false` (le mandataire refuse toute autre valeur) : rien n'est conservé chez OpenAI,
//!   l'historique complet est renvoyé à chaque appel ;
//! - `reasoning.effort` pour les modèles à raisonnement ([`is_openai_reasoning_model`]), `temperature`
//!   pour les autres ; pas de `reasoning.summary` (OpenAI l'exige d'une organisation vérifiée et
//!   renverrait 400) : un résumé reçu malgré tout est rendu en [`LlmEvent::Thinking`] ;
//! - un seul appel d'outil (`parallel_tool_calls: false`), lu complet dans `response.output_item.done` ;
//! - fin : `response.completed` ou `response.incomplete` ; un flux fermé avant est [`LlmError::BadStream`].

use serde_json::{Value, json};

use super::openai::MAX_SSE_LINE;
use super::openai::{effort_str, is_openai_reasoning_model};
use super::{
    ChatMessage, ChatRequest, ChatToolCall, FinishReason, HttpCall, LlmAdapter, LlmError, LlmEvent, StreamDecoder,
    Usage,
};

/// Adaptateur OpenAI (API Responses).
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenAiResponses;

/// Éléments `input[]` de l'API Responses.
#[must_use]
pub fn wire_input(messages: &[ChatMessage]) -> Vec<Value> {
    let mut input = Vec::with_capacity(messages.len());
    for m in messages {
        match m {
            ChatMessage::User { content } => input.push(json!({ "role": "user", "content": content })),
            ChatMessage::Assistant { content, tool_calls } => {
                if let Some(c) = content.as_deref().filter(|c| !c.is_empty()) {
                    input.push(json!({ "role": "assistant", "content": c }));
                }
                for tc in tool_calls {
                    input.push(json!({
                        "type": "function_call", "call_id": tc.id, "name": tc.name,
                        "arguments": if tc.arguments.trim().is_empty() { "{}" } else { tc.arguments.as_str() },
                    }));
                }
            }
            ChatMessage::Tool { tool_call_id, content } => {
                input.push(json!({ "type": "function_call_output", "call_id": tool_call_id, "output": content }));
            }
        }
    }
    input
}

impl LlmAdapter for OpenAiResponses {
    fn id(&self) -> &'static str {
        "openai"
    }

    fn build(&self, req: &ChatRequest) -> Result<HttpCall, LlmError> {
        let mut body = json!({
            "model": req.model,
            "instructions": req.system,
            "input": wire_input(&req.messages),
            "stream": true,
            "store": false,
            "max_output_tokens": req.max_output_tokens,
        });
        if is_openai_reasoning_model(&req.model) {
            crate::json_set(&mut body, "reasoning", json!({ "effort": effort_str(req.reasoning_effort) }));
        } else {
            crate::json_set(&mut body, "temperature", json!(0.5));
        }
        if !req.tools.is_empty() {
            let tools = req
                .tools
                .iter()
                .map(|t| json!({ "type": "function", "name": t.name, "description": t.description, "parameters": t.parameters }))
                .collect();
            crate::json_set(&mut body, "tools", Value::Array(tools));
            crate::json_set(&mut body, "tool_choice", json!("auto"));
            crate::json_set(&mut body, "parallel_tool_calls", json!(false));
        }
        let headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("accept".into(), "text/event-stream".into()),
        ];
        let body = serde_json::to_vec(&body).map_err(|_| LlmError::Rejected { status: 0 })?;
        Ok(HttpCall { method: "POST", path: "/responses", headers, body })
    }

    fn decoder(&self) -> Box<dyn StreamDecoder> {
        Box::new(ResponsesDecoder::default())
    }
}

/// Décodeur du flux SSE de l'API Responses.
#[derive(Default)]
pub struct ResponsesDecoder {
    line: Vec<u8>,
    call: Option<ChatToolCall>,
    usage: Option<Usage>,
    finish: Option<FinishReason>,
    done: bool,
    text_bytes: usize,
}

impl core::fmt::Debug for ResponsesDecoder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponsesDecoder").field("call", &self.call.is_some()).finish_non_exhaustive()
    }
}

fn u(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

impl ResponsesDecoder {
    fn piece(&mut self, ev: &Value) -> Result<Option<String>, LlmError> {
        let Some(d) = ev.get("delta").and_then(Value::as_str).filter(|d| !d.is_empty()) else { return Ok(None) };
        self.text_bytes = self.text_bytes.saturating_add(d.len());
        if self.text_bytes > super::MAX_STREAM_TEXT_BYTES {
            return Err(LlmError::TooLarge);
        }
        Ok(Some(d.to_owned()))
    }

    fn line(&mut self, line: &[u8], out: &mut Vec<LlmEvent>) -> Result<(), LlmError> {
        let text = String::from_utf8_lossy(line);
        let Some(payload) = text.trim().strip_prefix("data:").map(str::trim) else { return Ok(()) };
        if payload.is_empty() || payload == "[DONE]" {
            return Ok(());
        }
        let Ok(ev) = serde_json::from_str::<Value>(payload) else { return Ok(()) };
        match ev.get("type").and_then(Value::as_str).unwrap_or_default() {
            "response.output_text.delta" => {
                if let Some(t) = self.piece(&ev)? {
                    out.push(LlmEvent::Text(t));
                }
            }
            "response.reasoning_summary_text.delta" => {
                if let Some(t) = self.piece(&ev)? {
                    out.push(LlmEvent::Thinking(t));
                }
            }
            "response.output_item.done" => {
                let Some(item) = ev.get("item") else { return Ok(()) };
                if self.call.is_some() || item.get("type").and_then(Value::as_str) != Some("function_call") {
                    return Ok(());
                }
                let s = |k: &str| item.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
                let (id, name, arguments) = (s("call_id"), s("name"), s("arguments"));
                if name.is_empty() {
                    return Ok(());
                }
                if arguments.len().saturating_add(name.len()) > super::MAX_TOOL_ARGS_BYTES {
                    return Err(LlmError::TooLarge);
                }
                let arguments = if arguments.trim().is_empty() { "{}".to_owned() } else { arguments };
                self.call = Some(ChatToolCall { id, name, arguments });
            }
            kind @ ("response.completed" | "response.incomplete") => {
                let response = ev.get("response");
                if let Some(us) = response.and_then(|r| r.get("usage")).filter(|u| u.is_object()) {
                    self.usage = Some(Usage {
                        prompt_tokens: u(us, "input_tokens"),
                        completion_tokens: u(us, "output_tokens"),
                        total_tokens: u(us, "total_tokens"),
                        reasoning_tokens: us.get("output_tokens_details").and_then(|d| u(d, "reasoning_tokens")),
                    });
                }
                self.finish = Some(if kind == "response.completed" {
                    FinishReason::Stop
                } else {
                    match response
                        .and_then(|r| r.get("incomplete_details"))
                        .and_then(|d| d.get("reason"))
                        .and_then(Value::as_str)
                    {
                        Some("max_output_tokens") => FinishReason::Length,
                        Some(other) => {
                            FinishReason::Other(other.chars().filter(char::is_ascii_alphanumeric).take(32).collect())
                        }
                        None => FinishReason::Other("incomplete".into()),
                    }
                });
            }
            "response.failed" | "error" => return Err(LlmError::BadStream),
            _ => {}
        }
        Ok(())
    }
}

impl StreamDecoder for ResponsesDecoder {
    fn push(&mut self, chunk: &[u8], out: &mut Vec<LlmEvent>) -> Result<(), LlmError> {
        for &b in chunk {
            if b == b'\n' {
                let line = core::mem::take(&mut self.line);
                self.line(&line, out)?;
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
        self.line(&rest, out)?;
        // PC9 : un flux fermé sans `response.completed` / `response.incomplete` est coupé (réessayable).
        let Some(mut reason) = self.finish.take() else { return Err(LlmError::BadStream) };
        if let Some(call) = self.call.take() {
            if reason == FinishReason::Stop {
                reason = FinishReason::ToolCalls;
            }
            out.push(LlmEvent::ToolCall(call));
        }
        if let Some(us) = self.usage.take() {
            out.push(LlmEvent::Usage(us));
        }
        out.push(LlmEvent::Done(reason));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::ToolDef;
    use super::*;
    use runtime_protocol::pipe::ReasoningEffort;

    fn req(model: &str) -> ChatRequest {
        ChatRequest {
            model: model.into(),
            system: "sys".into(),
            messages: vec![
                ChatMessage::User { content: "a".into() },
                ChatMessage::Assistant {
                    content: Some("je regarde".into()),
                    tool_calls: vec![ChatToolCall { id: "call_1".into(), name: "n".into(), arguments: String::new() }],
                },
                ChatMessage::Tool { tool_call_id: "call_1".into(), content: "{\"ok\":true}".into() },
            ],
            tools: vec![ToolDef { name: "list_spaces".into(), description: "d".into(), parameters: json!({}) }],
            reasoning_effort: ReasoningEffort::High,
            max_output_tokens: 1000,
            bearer: Some("jamais envoyé".into()),
        }
    }

    fn body(call: &HttpCall) -> Value {
        serde_json::from_slice(&call.body).unwrap()
    }

    #[test]
    fn requete() {
        let call = OpenAiResponses.build(&req("gpt-6-luna")).unwrap();
        assert_eq!(call.path, "/responses");
        assert!(call.headers.iter().all(|(k, _)| k != "authorization"));
        let b = body(&call);
        assert_eq!(b["instructions"], "sys");
        assert_eq!(b["store"], false);
        assert_eq!(b["max_output_tokens"], 1000);
        assert_eq!(b["reasoning"], json!({ "effort": "high" }));
        assert!(b.get("temperature").is_none());
        assert_eq!(
            b["tools"][0],
            json!({ "type": "function", "name": "list_spaces", "description": "d", "parameters": {} })
        );
        assert_eq!(b["parallel_tool_calls"], false);
        assert_eq!(
            b["input"],
            json!([
                { "role": "user", "content": "a" },
                { "role": "assistant", "content": "je regarde" },
                { "type": "function_call", "call_id": "call_1", "name": "n", "arguments": "{}" },
                { "type": "function_call_output", "call_id": "call_1", "output": "{\"ok\":true}" },
            ])
        );
        let b = body(&OpenAiResponses.build(&req("gpt-4o")).unwrap());
        assert!(b.get("reasoning").is_none());
        assert_eq!(b["temperature"], 0.5);
    }

    fn decode(chunks: &[&str]) -> Result<Vec<LlmEvent>, LlmError> {
        let mut d = OpenAiResponses.decoder();
        let mut out = Vec::new();
        for c in chunks {
            d.push(c.as_bytes(), &mut out)?;
        }
        d.finish(&mut out)?;
        Ok(out)
    }

    #[test]
    fn flux_texte_resume_usage() {
        let out = decode(&[
            "event: x\ndata: {\"type\":\"response.reasoning_summary_text.delta\",\"delta\":\"je pense\"}\n\n",
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"Bon\"}\n\ndata: {\"type\":\"response.output_text.del",
            "ta\",\"delta\":\"jour\"}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":5,\"output_tokens\":3,\"total_tokens\":8,\"output_tokens_details\":{\"reasoning_tokens\":1}}}}\n\n",
        ])
        .unwrap();
        assert_eq!(
            out,
            vec![
                LlmEvent::Thinking("je pense".into()),
                LlmEvent::Text("Bon".into()),
                LlmEvent::Text("jour".into()),
                LlmEvent::Usage(Usage {
                    prompt_tokens: Some(5),
                    completion_tokens: Some(3),
                    total_tokens: Some(8),
                    reasoning_tokens: Some(1)
                }),
                LlmEvent::Done(FinishReason::Stop),
            ]
        );
    }

    #[test]
    fn flux_appel_d_outil() {
        let out = decode(&[
            "data: {\"type\":\"response.output_item.added\",\"item\":{\"type\":\"function_call\",\"call_id\":\"call_9\",\"name\":\"list_spaces\",\"arguments\":\"\"}}\n\n",
            "data: {\"type\":\"response.function_call_arguments.delta\",\"delta\":\"{\\\"a\\\"\"}\n\n",
            "data: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"function_call\",\"call_id\":\"call_9\",\"name\":\"list_spaces\",\"arguments\":\"{\\\"a\\\":1}\"}}\n\n",
            "data: {\"type\":\"response.completed\",\"response\":{}}\n\n",
        ])
        .unwrap();
        assert_eq!(
            out,
            vec![
                LlmEvent::ToolCall(ChatToolCall {
                    id: "call_9".into(),
                    name: "list_spaces".into(),
                    arguments: "{\"a\":1}".into()
                }),
                LlmEvent::Done(FinishReason::ToolCalls),
            ]
        );
    }

    #[test]
    fn fins_anormales() {
        let out = decode(&[
            "data: {\"type\":\"response.incomplete\",\"response\":{\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n",
        ])
        .unwrap();
        assert_eq!(out, vec![LlmEvent::Done(FinishReason::Length)]);
        assert_eq!(
            decode(&["data: {\"type\":\"response.output_text.delta\",\"delta\":\"a\"}\n\n"]),
            Err(LlmError::BadStream)
        );
        assert_eq!(decode(&["data: {\"type\":\"response.failed\",\"response\":{}}\n\n"]), Err(LlmError::BadStream));
        assert_eq!(decode(&["data: {\"type\":\"error\",\"code\":\"x\"}\n\n"]), Err(LlmError::BadStream));
    }
}
