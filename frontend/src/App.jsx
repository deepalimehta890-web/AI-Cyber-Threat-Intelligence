import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import ProtectedRoute from "./components/ProtectedRoute";
import { AuthProvider } from "./hooks/useAuth";
import DashboardLayout from "./layouts/DashboardLayout";
import AnalyticsPage from "./pages/AnalyticsPage";
import AssistantPage from "./pages/AssistantPage";
import DashboardPage from "./pages/DashboardPage";
import IncidentDetailPage from "./pages/IncidentDetailPage";
import IncidentsPage from "./pages/IncidentsPage";
import InvestigationsPage from "./pages/InvestigationsPage";
import KnowledgeBasePage from "./pages/KnowledgeBasePage";
import LogExplorerPage from "./pages/LogExplorerPage";
import LogUploadPage from "./pages/LogUploadPage";
import LoginPage from "./pages/LoginPage";
import ProfilePage from "./pages/ProfilePage";
import RegisterPage from "./pages/RegisterPage";
import ThreatDetailPage from "./pages/ThreatDetailPage";
import ThreatsPage from "./pages/ThreatsPage";

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          <Route
            element={
              <ProtectedRoute>
                <DashboardLayout />
              </ProtectedRoute>
            }
          >
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route
              path="/logs/upload"
              element={
                <ProtectedRoute allowedRoles={["admin", "analyst"]}>
                  <LogUploadPage />
                </ProtectedRoute>
              }
            />
            <Route path="/logs" element={<LogExplorerPage />} />
            <Route path="/threats" element={<ThreatsPage />} />
            <Route path="/threats/:threatId" element={<ThreatDetailPage />} />
            <Route path="/analytics" element={<AnalyticsPage />} />
            <Route path="/assistant" element={<AssistantPage />} />
            <Route path="/knowledge-base" element={<KnowledgeBasePage />} />
            <Route path="/investigations" element={<InvestigationsPage />} />
            <Route path="/incidents" element={<IncidentsPage />} />
            <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
            <Route path="/profile" element={<ProfilePage />} />
          </Route>

          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
