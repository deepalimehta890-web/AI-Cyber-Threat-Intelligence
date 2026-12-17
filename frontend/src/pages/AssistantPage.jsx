import { useCallback, useEffect, useState } from "react";
import { Send } from "lucide-react";
import { assistantApi } from "../services/api";

export default function AssistantPage() {
  const [conversations, setConversations] = useState([]);
  const [activeId, setActiveId] = useState(null);
  const [messages, setMessages] = useState([]);
  const [prompt, setPrompt] = useState("");
  const [threatId, setThreatId] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");

  const loadConversations = useCallback(async () => {
    try {
      const list = await assistantApi.conversations();
      setConversations(list || []);
    } catch {
      // Conversation list errors surface on explicit interactions
    }
  }, []);

  useEffect(() => {
    loadConversations();
  }, [loadConversations]);

  const selectConversation = async (conversationId) => {
    setError("");
    try {
      const detail = await assistantApi.conversationDetail(conversationId);
      setActiveId(detail.conversation_id);
      setMessages(detail.messages || []);
    } catch (err) {
      setError(err.message || "Failed to load conversation.");
    }
  };

  const handleSend = async (e) => {
    e.preventDefault();
    if (!prompt.trim()) return;
    setSending(true);
    setError("");

    const userText = prompt.trim();
    setPrompt("");
    setMessages((prev) => [
      ...prev,
      { role: "user", content: userText, timestamp: new Date().toISOString() },
    ]);

    try {
      const res = await assistantApi.chat({
        message: userText,
        conversation_id: activeId || undefined,
        threat_id: threatId.trim() || undefined,
      });
      setActiveId(res.conversation_id);
      setMessages((prev) => [
        ...prev,
        { role: "assistant", content: res.answer, timestamp: new Date().toISOString() },
      ]);
      await loadConversations();
    } catch (err) {
      setError(err.message || "Claude AI request failed.");
    } finally {
      setSending(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Claude AI Security Assistant</h1>
          <p>Ask defensive cybersecurity questions, explain alerts, and review conversation history.</p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => {
            setActiveId(null);
            setMessages([]);
          }}
        >
          New Conversation
        </button>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="grid" style={{ gridTemplateColumns: "280px 1fr", gap: 16 }}>
        <div className="card">
          <h2 className="card-title">History</h2>
          {conversations.length === 0 ? (
            <div style={{ fontSize: 13, color: "#64748b" }}>No previous conversations.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {conversations.map((c) => (
                <button
                  key={c.conversation_id}
                  type="button"
                  className={`btn ${activeId === c.conversation_id ? "btn-primary" : "btn-secondary"} btn-sm`}
                  style={{ justifyContent: "flex-start", textAlign: "left" }}
                  onClick={() => selectConversation(c.conversation_id)}
                >
                  {c.title}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="chat-box">
            {messages.length === 0 ? (
              <div className="empty-state">
                Start a defensive cybersecurity conversation. Observed evidence is always separated from AI hypotheses.
              </div>
            ) : (
              messages.map((m, idx) => (
                <div
                  key={idx}
                  className={`chat-msg ${m.role === "user" ? "chat-msg-user" : "chat-msg-assistant"}`}
                >
                  {m.content}
                </div>
              ))
            )}
          </div>

          <form className="form-grid" onSubmit={handleSend} style={{ marginTop: 14 }}>
            <div className="field">
              <label htmlFor="ctx-threat">Optional Threat ID Context</label>
              <input
                id="ctx-threat"
                className="input"
                value={threatId}
                onChange={(e) => setThreatId(e.target.value)}
                placeholder="Paste a Threat ObjectId to ground the response..."
              />
            </div>
            <div className="form-row">
              <div className="field" style={{ flex: 1 }}>
                <textarea
                  className="textarea"
                  rows={3}
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                  placeholder="Ask about an alert, suspicious login pattern, or defensive remediation..."
                />
              </div>
              <button type="submit" className="btn btn-primary" disabled={sending}>
                <Send size={15} />
                {sending ? "Sending..." : "Send"}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
