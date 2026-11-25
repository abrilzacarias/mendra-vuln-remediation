import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./layout/AppShell";
import { ProtectedRoute } from "./auth/ProtectedRoute";
import { LandingPage } from "./pages/LandingPage";
import { LoginPage } from "./pages/LoginPage";
import { OnboardingPage } from "./pages/OnboardingPage";
import { DashboardPage } from "./pages/DashboardPage";
import { FindingsSastPage } from "./pages/FindingsSastPage";
import { FindingsScaPage } from "./pages/FindingsScaPage";
import { FindingDetailPage } from "./pages/FindingDetailPage";
import { PullRequestPage } from "./pages/PullRequestPage";
import { PullRequestDetailPage } from "./pages/PullRequestDetailPage";
import { MetricsPage } from "./pages/MetricsPage";
import { ConfigPage } from "./pages/ConfigPage";
import { FalsePositivesPage } from "./pages/FalsePositivesPage";

export function App() {
  return (
    <Routes>
      {/* Public */}
      <Route path="/" element={<LandingPage />} />
      <Route path="/login" element={<LoginPage />} />

      {/* Everything else requires an authenticated session */}
      <Route element={<ProtectedRoute />}>
        <Route path="/onboarding" element={<OnboardingPage />} />
        <Route element={<AppShell />}>
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/hallazgos" element={<Navigate to="/hallazgos/sca" replace />} />
          <Route path="/hallazgos/sast" element={<FindingsSastPage />} />
          <Route path="/hallazgos/sca" element={<FindingsScaPage />} />
          <Route path="/hallazgos/falsos-positivos" element={<FalsePositivesPage />} />
          <Route path="/hallazgos/:id" element={<FindingDetailPage />} />
          <Route path="/hallazgos/:id/remediacion" element={<FindingDetailPage />} />
          <Route path="/pull-requests" element={<PullRequestPage />} />
          <Route path="/pull-requests/:iid" element={<PullRequestDetailPage />} />
          <Route path="/metricas" element={<MetricsPage />} />
          <Route path="/configuracion" element={<ConfigPage />} />
          <Route path="/repositories/add" element={<Navigate to="/onboarding" replace />} />
        </Route>
      </Route>

      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}
