import { useCallback, useEffect, useRef, useState } from "react";
import { BookOpen, Search, Trash2, Upload } from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import { ragApi } from "../services/api";

export default function KnowledgeBasePage() {
  const { isAdmin, isAnalystOrAdmin } = useAuth();
  const [documents, setDocuments] = useState([]);
  const [file, setFile] = useState(null);
  const fileInputRef = useRef(null);
  const [title, setTitle] = useState("");
  const [category, setCategory] = useState("owasp");
  const [uploading, setUploading] = useState(false);

  const [question, setQuestion] = useState("");
  const [querying, setQuerying] = useState(false);
  const [ragResult, setRagResult] = useState(null);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const loadDocuments = useCallback(async () => {
    try {
      const docs = await ragApi.listDocuments();
      setDocuments(docs || []);
    } catch (err) {
      setError(err.message || "Failed to load knowledge base documents.");
    }
  }, []);

  useEffect(() => {
    loadDocuments();
  }, [loadDocuments]);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!file) {
      setError("Select a PDF, TXT, or MD cybersecurity reference document.");
      return;
    }
    setUploading(true);
    setError("");
    setSuccess("");
    try {
      const doc = await ragApi.uploadDocument(file, title, category);
      setSuccess(`Indexed '${doc.title}' (${doc.chunk_count} chunk(s)) using ${doc.embedding_model}.`);
      setTitle("");
      setFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
      await loadDocuments();
    } catch (err) {
      setError(err.message || "Document ingestion failed.");
    } finally {
      setUploading(false);
    }
  };

  const handleDelete = async (docId) => {
    setError("");
    try {
      await ragApi.deleteDocument(docId);
      await loadDocuments();
    } catch (err) {
      setError(err.message || "Failed to delete document.");
    }
  };

  const handleQuery = async (e) => {
    e.preventDefault();
    if (!question.trim()) return;
    setQuerying(true);
    setError("");
    try {
      const res = await ragApi.query({
        question: question.trim(),
        top_k: 4,
        include_ai_answer: true,
      });
      setRagResult(res);
    } catch (err) {
      setError(err.message || "Knowledge base query failed.");
    } finally {
      setQuerying(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>RAG Knowledge Base</h1>
          <p>Approved OWASP / incident response documents indexed with Voyage AI &amp; MongoDB Atlas Vector Search.</p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {success && <div className="alert alert-success">{success}</div>}

      <div className="card" style={{ marginBottom: 16 }}>
        <h2 className="card-title"><Search size={15} /> Semantic Knowledge Q&amp;A</h2>
        <form className="form-row" onSubmit={handleQuery}>
          <div className="field" style={{ flex: 1 }}>
            <input
              className="input"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask a defensive security question grounded in uploaded documents..."
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={querying}>
            {querying ? "Searching..." : "Query Knowledge Base"}
          </button>
        </form>

        {ragResult && (
          <div style={{ marginTop: 14 }}>
            {ragResult.note && <div className="alert alert-info">{ragResult.note}</div>}
            {ragResult.answer && (
              <div style={{ background: "#f8fafc", padding: 14, borderRadius: 8, border: "1px solid #e2e8f0", marginBottom: 12, whiteSpace: "pre-wrap", fontSize: 13.5 }}>
                {ragResult.answer}
              </div>
            )}
            {ragResult.sources && ragResult.sources.length > 0 && (
              <div>
                <strong style={{ fontSize: 13 }}>Retrieved Source References:</strong>
                <ul>
                  {ragResult.sources.map((src, i) => (
                    <li key={i} style={{ marginBottom: 8, fontSize: 13 }}>
                      <strong>{src.title}</strong> (Chunk {src.chunk_index}, score {src.score}):{" "}
                      {src.content.slice(0, 260)}...
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>

      {isAnalystOrAdmin && (
        <div className="card" style={{ marginBottom: 16 }}>
          <h2 className="card-title"><Upload size={15} /> Upload Approved Reference Document</h2>
          <form className="form-row" onSubmit={handleUpload}>
            <div className="field">
              <label htmlFor="kb-title">Document Title</label>
              <input id="kb-title" className="input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. OWASP Auth Cheat Sheet" />
            </div>
            <div className="field">
              <label htmlFor="kb-cat">Category</label>
              <select id="kb-cat" className="select" value={category} onChange={(e) => setCategory(e.target.value)}>
                <option value="owasp">OWASP</option>
                <option value="incident_response">Incident Response</option>
                <option value="playbook">SOC Playbook</option>
                <option value="general">General</option>
              </select>
            </div>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="kb-file">File (.pdf, .txt, .md)</label>
              <input
                ref={fileInputRef}
                id="kb-file"
                type="file"
                accept=".pdf,.txt,.md"
                className="input"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={uploading}>
              {uploading ? "Indexing..." : "Index Document"}
            </button>
          </form>
        </div>
      )}

      <div className="card">
        <h2 className="card-title"><BookOpen size={15} /> Indexed Documents ({documents.length})</h2>
        {documents.length === 0 ? (
          <div className="empty-state">No knowledge base documents indexed yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Filename</th>
                  <th>Category</th>
                  <th>Chunks</th>
                  <th>Embedding Model</th>
                  <th>Uploaded By</th>
                  {isAdmin && <th>Actions</th>}
                </tr>
              </thead>
              <tbody>
                {documents.map((d) => (
                  <tr key={d.id}>
                    <td>{d.title}</td>
                    <td><code>{d.filename}</code></td>
                    <td>{d.category}</td>
                    <td>{d.chunk_count}</td>
                    <td><code>{d.embedding_model}</code></td>
                    <td>{d.uploaded_by}</td>
                    {isAdmin && (
                      <td>
                        <button type="button" className="btn btn-danger btn-sm" onClick={() => handleDelete(d.id)}>
                          <Trash2 size={13} /> Delete
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
