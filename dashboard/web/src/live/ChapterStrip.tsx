import { useApp } from "../store/app";

/** One segment per chapter received so far (sizes are not known ahead, so not drawn),
    the current chapter's title and caption, and overall progress as processed of total. */
export function ChapterStrip() {
  const chapters = useApp((s) => s.run.chapters);
  const chapter = useApp((s) => s.run.chapter);
  const tick = useApp((s) => s.run.tick);
  const started = useApp((s) => s.run.started);
  const total = tick?.total ?? started?.total_events ?? 0;
  const processed = tick?.processed ?? 0;
  const fraction = total ? processed / total : 0;
  return (
    <div className="chapters">
      <div>
        <div className="track" aria-label="Chapters">
          {chapters.map((c) => (
            <div key={c.index} className={`seg${chapter?.index === c.index ? " on" : ""}`} style={{ flex: 1 }}>
              <div className="bar">
                <i style={{ width: chapter && c.index < chapter.index ? "100%" : chapter?.index === c.index ? "50%" : "0%" }} />
              </div>
              <span>{c.title}</span>
            </div>
          ))}
        </div>
        <div className="progress" aria-label="Flows replayed">
          <div className="bar">
            <i style={{ width: `${Math.min(100, fraction * 100)}%` }} />
          </div>
          <span>
            <b data-testid="processed">{processed}</b> of <b data-testid="total">{total}</b> flows replayed
          </span>
        </div>
      </div>
      <div className="caption" aria-live="polite">
        <b>{chapter ? chapter.title : "Starting"}</b>
        <span>{chapter ? chapter.caption : "Waiting for the first chapter."}</span>
      </div>
    </div>
  );
}
