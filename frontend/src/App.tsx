import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./layout/AppShell";
import { OnboardingPage } from "./pages/OnboardingPage";
import { DashboardPage } from "./pages/DashboardPage";
import { FindingsSastPage } from "./pages/FindingsSastPage";
import { FindingsScaPage } from "./pages/FindingsScaPage";
import { FindingDetailPage } from "./pages/FindingDetailPage";
import { PullRequestPage } from "./pages/PullRequestPage";
import { PullRequestDetailPage } from "./pages/PullRequestDetailPage";
import { MetricsPage } from "./pages/MetricsPage";
import { ConfigPage } from "./pages/ConfigPage";

export function App() {
  return (
    <Routes>
      {/* onboarding has its own chrome (no sidebar) */}
      <Route path="/onboarding" element={<OnboardingPage />} />

      {/* everything else lives inside the shell with the sidebar */}
      <Route element={<AppShell />}>
        <Route path="/" element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/hallazgos" element={<Navigate to="/hallazgos/sca" replace />} />
        <Route path="/hallazgos/sast" element={<FindingsSastPage />} />
        <Route path="/hallazgos/sca" element={<FindingsScaPage />} />
        <Route path="/hallazgos/:id" element={<FindingDetailPage />} />
        {/* Old remediation route folded into the finding detail page */}
        <Route path="/hallazgos/:id/remediacion" element={<FindingDetailPage />} />
        <Route path="/pull-requests" element={<PullRequestPage />} />
        <Route path="/pull-requests/:iid" element={<PullRequestDetailPage />} />
        <Route path="/metricas" element={<MetricsPage />} />
        <Route path="/configuracion" element={<ConfigPage />} />
      </Route>

      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}
