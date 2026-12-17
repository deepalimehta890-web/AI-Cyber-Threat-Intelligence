import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  BookOpen,
  Bot,
  FileSearch,
  LogOut,
  MessageSquare,
  Settings,
  ShieldAlert,
  Upload,
} from "lucide-react";
import { useAuth } from "../hooks/useAuth";
import StatusBadge from "../components/StatusBadge";

const NAV_SECTIONS = [
  {
    label: "Operations",
    items: [
      { to: "/dashboard", label: "Overview", icon: Activity },
      { to: "/logs/upload", label: "Upload Logs", icon: Upload, analystOnly: true },
      { to: "/logs", label: "Log Explorer", icon: FileSearch },
      { to: "/threats", label: "Threat Detection", icon: ShieldAlert },
      { to: "/analytics", label: "Analytics", icon: BarChart3 },
    ],
  },
  {
    label: "AI & Intelligence",
    items: [
      { to: "/assistant", label: "AI Security Assistant", icon: MessageSquare },
      { to: "/knowledge-base", label: "Knowledge Base (RAG)", icon: BookOpen },
      { to: "/investigations", label: "AI Investigation Agent", icon: Bot },
    ],
  },
  {
    label: "Response & Admin",
    items: [
      { to: "/incidents", label: "Incidents & Reports", icon: AlertTriangle },
      { to: "/profile", label: "Profile & Settings", icon: Settings },
    ],
  },
];

export default function DashboardLayout() {
  const { user, isAnalystOrAdmin, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="sidebar-brand-mark">
            <ShieldAlert size={20} color="#477F7A" strokeWidth={2} />
          </div>
          <div>
            <div className="sidebar-brand-title">AI Cyber Threat Intel</div>
            <div className="sidebar-brand-sub">Defensive Intelligence</div>
          </div>
        </div>

        <nav className="sidebar-nav">
          {NAV_SECTIONS.map((section) => (
            <div key={section.label}>
              <div className="nav-section-label">{section.label}</div>
              {section.items
                .filter((item) => !item.analystOnly || isAnalystOrAdmin)
                .map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === "/logs"}
                      className={({ isActive }) =>
                        `nav-link${isActive ? " active" : ""}`
                      }
                    >
                      <Icon size={16} />
                      <span>{item.label}</span>
                    </NavLink>
                  );
                })}
            </div>
          ))}
        </nav>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-heading">
            <span className="topbar-title">AI Cyber Threat &amp; Data Intelligence Platform</span>
            <span className="topbar-tagline">Detect Threats. Analyze Data. Investigate Smarter.</span>
          </div>
          <div className="topbar-user">
            <span>{user?.name}</span>
            <StatusBadge value={user?.role} />
            <button type="button" className="btn btn-secondary btn-sm" onClick={handleLogout}>
              <LogOut size={14} />
              Sign out
            </button>
          </div>
        </header>

        <main className="page-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
