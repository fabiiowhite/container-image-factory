import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "./style.css";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, Navigate, NavLink, Route, Routes, useLocation } from "react-router";
import { motion, MotionConfig } from "motion/react";
import { Box, Blocks } from "lucide-react";
import { Logo } from "./Logo";
import { DetailRoute } from "./Detail";
import { Integrations } from "./Integrations";
import { Inventory } from "./Inventory";
import { ToastProvider } from "./ui";

function Page() {
  const location = useLocation();
  return <motion.main key={location.pathname.split("/").slice(0, 3).join("/")} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: .2, ease: "easeOut" }}>
    <Routes>
      <Route index element={<Navigate to="/images" replace />} />
      <Route path="/images" element={<Inventory />} />
      <Route path="/images/:id/:section?" element={<DetailRoute />} />
      <Route path="/integrations" element={<Integrations />} />
      <Route path="/settings" element={<Navigate to="/integrations" replace />} />
      <Route path="/registries" element={<Navigate to="/integrations" replace />} />
      <Route path="*" element={<Navigate to="/images" replace />} />
    </Routes>
  </motion.main>;
}

function App() {
  return <BrowserRouter><MotionConfig reducedMotion="user"><ToastProvider><div className="shell">
    <aside className="sidebar">
      <Link className="brand" to="/images" aria-label="Container Image Factory"><Logo /><strong>Container Image Factory</strong></Link>
      <nav aria-label="Primary navigation">
        <NavLink to="/images"><Box size={16} /> Images</NavLink>
        <NavLink to="/integrations"><Blocks size={16} /> Integrations</NavLink>
      </nav>
    </aside>
    <div className="workspace"><Page /></div>
  </div></ToastProvider></MotionConfig></BrowserRouter>;
}

createRoot(document.getElementById("root")!).render(<App />);
