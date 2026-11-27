import { useEffect } from "react";
import { Header } from "./components/Header";
import { StatusBanner } from "./components/StatusBanner";
import { Toast } from "./components/Toast";
import { useKeyboard } from "./hooks/useKeyboard";
import { HoneypotDrawer } from "./live/HoneypotDrawer";
import { Benchmark } from "./screens/Benchmark";
import { Evidence } from "./screens/Evidence";
import { Live } from "./screens/Live";
import { Setup } from "./screens/Setup";
import { restoreRun, useApp } from "./store/app";

export function App() {
  const screen = useApp((s) => s.screen);
  useKeyboard();
  useEffect(() => {
    void restoreRun();
  }, []);
  return (
    <div className="app">
      <Header />
      <main style={{ display: "contents" }}>
        {screen === "setup" && <Setup />}
        {screen === "bench" && <Benchmark />}
        {screen === "live" && <Live />}
        {screen === "evidence" && <Evidence />}
      </main>
      <StatusBanner />
      <HoneypotDrawer />
      <Toast />
    </div>
  );
}
