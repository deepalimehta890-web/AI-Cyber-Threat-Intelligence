const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");
const TOKEN_STORAGE_KEY = "cyber_intel_access_token";

export function getStoredToken() {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export class ApiError extends Error {
  constructor(message, status, data = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}

function extractErrorMessage(data, fallback) {
  if (!data) return fallback;
  if (typeof data.detail === "string") return data.detail;
  if (Array.isArray(data.detail)) {
    return data.detail
      .map((err) => `${(err.loc || []).join(".")}: ${err.msg}`)
      .join("; ");
  }
  if (typeof data.message === "string") return data.message;
  return fallback;
}

export async function apiRequest(path, options = {}) {
  const { method = "GET", body, headers = {}, isFormData = false } = options;
  const token = getStoredToken();
  const requestHeaders = { ...headers };

  if (token) {
    requestHeaders.Authorization = `Bearer ${token}`;
  }
  if (!isFormData && body !== undefined && !requestHeaders["Content-Type"]) {
    requestHeaders["Content-Type"] = "application/json";
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    headers: requestHeaders,
    body:
      body === undefined
        ? undefined
        : isFormData
          ? body
          : JSON.stringify(body),
  });

  const contentType = response.headers.get("content-type") || "";
  if (contentType.includes("application/pdf")) {
    if (!response.ok) {
      throw new ApiError("Failed to download PDF report.", response.status);
    }
    return response.blob();
  }

  let data = null;
  if (contentType.includes("application/json")) {
    data = await response.json().catch(() => null);
  } else {
    const text = await response.text().catch(() => "");
    data = text ? { detail: text } : null;
  }

  if (!response.ok) {
    if (response.status === 401 && path !== "/api/v1/auth/login") {
      setStoredToken(null);
    }
    throw new ApiError(
      extractErrorMessage(data, `Request failed with status ${response.status}`),
      response.status,
      data
    );
  }

  return data;
}

export const authApi = {
  login: (payload) => apiRequest("/api/v1/auth/login", { method: "POST", body: payload }),
  register: (payload) => apiRequest("/api/v1/auth/register", { method: "POST", body: payload }),
  me: () => apiRequest("/api/v1/auth/me"),
};

export const usersApi = {
  list: () => apiRequest("/api/v1/users"),
  updateRole: (userId, role) =>
    apiRequest(`/api/v1/users/${userId}/role`, { method: "PATCH", body: { role } }),
  updateStatus: (userId, is_active) =>
    apiRequest(`/api/v1/users/${userId}/status`, { method: "PATCH", body: { is_active } }),
};

export const logsApi = {
  upload: (file, fileFormat) => {
    const form = new FormData();
    form.append("file", file);
    const query = fileFormat ? `?file_format=${encodeURIComponent(fileFormat)}` : "";
    return apiRequest(`/api/v1/logs/upload${query}`, {
      method: "POST",
      body: form,
      isFormData: true,
    });
  },
  list: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiRequest(`/api/v1/logs${suffix}`);
  },
};

export const threatsApi = {
  list: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiRequest(`/api/v1/threats${suffix}`);
  },
  stats: () => apiRequest("/api/v1/threats/stats"),
  detail: (threatId) => apiRequest(`/api/v1/threats/${threatId}`),
  detect: (payload = { run_ml: true }) =>
    apiRequest("/api/v1/threats/detect", { method: "POST", body: payload }),
  evaluateMl: () => apiRequest("/api/v1/threats/ml/evaluate", { method: "POST" }),
  updateStatus: (threatId, status, note) =>
    apiRequest(`/api/v1/threats/${threatId}/status`, {
      method: "PATCH",
      body: { status, note: note || null },
    }),
};

export const analyticsApi = {
  overview: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiRequest(`/api/v1/analytics/overview${suffix}`);
  },
};

export const assistantApi = {
  chat: (payload) => apiRequest("/api/v1/assistant/chat", { method: "POST", body: payload }),
  explainThreat: (threatId, conversationId) => {
    const query = conversationId ? `?conversation_id=${encodeURIComponent(conversationId)}` : "";
    return apiRequest(`/api/v1/assistant/explain-threat/${threatId}${query}`, { method: "POST" });
  },
  explainLogs: (payload) =>
    apiRequest("/api/v1/assistant/explain-logs", { method: "POST", body: payload }),
  conversations: () => apiRequest("/api/v1/assistant/conversations"),
  conversationDetail: (conversationId) =>
    apiRequest(`/api/v1/assistant/conversations/${conversationId}`),
};

export const ragApi = {
  listDocuments: () => apiRequest("/api/v1/rag/documents"),
  uploadDocument: (file, title, category) => {
    const form = new FormData();
    form.append("file", file);
    if (title) form.append("title", title);
    if (category) form.append("category", category);
    return apiRequest("/api/v1/rag/documents", {
      method: "POST",
      body: form,
      isFormData: true,
    });
  },
  deleteDocument: (documentId) =>
    apiRequest(`/api/v1/rag/documents/${documentId}`, { method: "DELETE" }),
  query: (payload) => apiRequest("/api/v1/rag/query", { method: "POST", body: payload }),
};

export const agentsApi = {
  investigate: (payload) =>
    apiRequest("/api/v1/agents/investigate", { method: "POST", body: payload }),
  list: () => apiRequest("/api/v1/agents/investigations"),
  detail: (investigationId) => apiRequest(`/api/v1/agents/investigations/${investigationId}`),
};

export const incidentsApi = {
  list: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && String(v).trim() !== "") {
        qs.set(k, String(v));
      }
    });
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiRequest(`/api/v1/incidents${suffix}`);
  },
  detail: (incidentId) => apiRequest(`/api/v1/incidents/${incidentId}`),
  create: (payload) => apiRequest("/api/v1/incidents", { method: "POST", body: payload }),
  createFromThreat: (threatId, payload = {}) =>
    apiRequest(`/api/v1/incidents/from-threat/${threatId}`, { method: "POST", body: payload }),
  update: (incidentId, payload) =>
    apiRequest(`/api/v1/incidents/${incidentId}`, { method: "PATCH", body: payload }),
  addNote: (incidentId, content) =>
    apiRequest(`/api/v1/incidents/${incidentId}/notes`, {
      method: "POST",
      body: { content },
    }),
  downloadPdf: (incidentId) => apiRequest(`/api/v1/incidents/${incidentId}/report.pdf`),
};

export const healthApi = {
  ready: () => apiRequest("/health/ready"),
};
