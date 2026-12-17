import { useCallback, useEffect, useState } from "react";
import StatusBadge from "../components/StatusBadge";
import { useAuth } from "../hooks/useAuth";
import { healthApi, usersApi } from "../services/api";

export default function ProfilePage() {
  const { user, isAdmin } = useAuth();
  const [readiness, setReadiness] = useState(null);
  const [users, setUsers] = useState([]);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const loadAdminAndHealth = useCallback(async () => {
    try {
      const ready = await healthApi.ready();
      setReadiness(ready);
      if (isAdmin) {
        const list = await usersApi.list();
        setUsers(list || []);
      }
    } catch (err) {
      setError(err.message || "Failed to load profile diagnostics.");
    }
  }, [isAdmin]);

  useEffect(() => {
    loadAdminAndHealth();
  }, [loadAdminAndHealth]);

  const handleRoleChange = async (userId, role) => {
    setError("");
    setSuccess("");
    try {
      await usersApi.updateRole(userId, role);
      setSuccess("Updated user role.");
      await loadAdminAndHealth();
    } catch (err) {
      setError(err.message || "Failed to update role.");
    }
  };

  const handleToggleActive = async (targetUser) => {
    setError("");
    setSuccess("");
    try {
      await usersApi.updateStatus(targetUser.id, !targetUser.is_active);
      setSuccess(`Updated active status for ${targetUser.email}.`);
      await loadAdminAndHealth();
    } catch (err) {
      setError(err.message || "Failed to update account status.");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>User Profile &amp; Settings</h1>
          <p>Authenticated account details, system readiness, and RBAC administration.</p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {success && <div className="alert alert-success">{success}</div>}

      <div className="grid grid-2" style={{ marginBottom: 16 }}>
        <div className="card">
          <h2 className="card-title">Your Account</h2>
          <p><strong>Name:</strong> {user?.name}</p>
          <p><strong>Email:</strong> {user?.email}</p>
          <p><strong>Role:</strong> <StatusBadge value={user?.role} /></p>
          <p><strong>Status:</strong> <StatusBadge value={user?.is_active ? "active" : "inactive"} /></p>
        </div>

        <div className="card">
          <h2 className="card-title">Backend Readiness</h2>
          {readiness ? (
            <>
              <p><strong>Service Status:</strong> <StatusBadge value={readiness.status} /></p>
              <p><strong>MongoDB Connected:</strong> {readiness.mongodb_connected ? "Yes" : "No"}</p>
              <p><strong>Environment:</strong> <code>{readiness.environment}</code></p>
            </>
          ) : (
            <div className="empty-state">Checking readiness...</div>
          )}
        </div>
      </div>

      {isAdmin && (
        <div className="card">
          <h2 className="card-title">User Administration (Admin Only)</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>{u.name}</td>
                    <td>{u.email}</td>
                    <td>
                      <select
                        className="select"
                        style={{ width: 130 }}
                        value={u.role}
                        onChange={(e) => handleRoleChange(u.id, e.target.value)}
                      >
                        <option value="viewer">viewer</option>
                        <option value="analyst">analyst</option>
                        <option value="admin">admin</option>
                      </select>
                    </td>
                    <td><StatusBadge value={u.is_active ? "active" : "inactive"} /></td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => handleToggleActive(u)}
                      >
                        {u.is_active ? "Deactivate" : "Activate"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
