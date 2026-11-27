import { useApp } from "../store/app";

/** A quiet banner while the stream reconnects, and the server's error with its hint. */
export function StatusBanner() {
  const connection = useApp((s) => s.connection);
  const error = useApp((s) => s.run.error);
  if (error) {
    return (
      <div className="banner error" role="alert">
        The run stopped with an error: {error.message}
        {error.hint ? ` ${error.hint}` : ""}
      </div>
    );
  }
  if (connection === "reconnecting") {
    return (
      <div className="banner" role="status">
        Reconnecting to the server…
      </div>
    );
  }
  return null;
}
