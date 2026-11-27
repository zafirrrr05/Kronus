import { useEffect } from "react";
import { Header } from "./components/Header";
import { restoreRun, useApp } from "./store/app";

export function App() {
  const screen = useApp((s) => s.screen);
  useEffect(() => {
    void restoreRun();
  }, []);
  return (
    <div className="app">
      <Header />
      <main style={{ display: "contents" }}>
        <section className="screen on" id={screen} />
      </main>
    </div>
  );
}
