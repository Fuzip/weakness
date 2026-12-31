import { Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { AppPage } from "./pages/AppPage";
import { NotFound } from "./pages/NotFound";
import { OverviewPage } from "./pages/OverviewPage";
import { ScansPage } from "./pages/ScansPage";
import { HostsPage } from "./pages/HostsPage";

export function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<OverviewPage />} />
        <Route path="scans" element={<ScansPage />} />
        <Route path="hosts" element={<HostsPage />} />
        <Route path="scans/:id" element={<OverviewPage />} />
        <Route path="apps/:host/:app" element={<AppPage />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
