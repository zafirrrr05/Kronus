import { useApp } from "../store/app";

/** What to do when a screen has nothing to show yet. */
export function EmptyState({ title, text }: { title: string; text: string }) {
  const setScreen = useApp((s) => s.setScreen);
  return (
    <div className="empty">
      <h2>{title}</h2>
      <p>{text}</p>
      <div>
        <button type="button" className="btn primary" onClick={() => setScreen("setup")}>
          Go to Set up
        </button>
      </div>
    </div>
  );
}
