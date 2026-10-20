import { useMemo } from "react";
import { diffLines } from "diff";

/**
 * Side-by-side / unified diff viewer. Takes the original and fixed text (as
 * stored on the Patch — the "target unit", not the whole file), computes a
 * line-level diff, and renders it using the design tokens from globals.css.
 */

type Mode = "side-by-side" | "unified";

type Props = {
  original: string;
  fixed: string;
  mode?: Mode;
  startLine?: number;      // 1-indexed starting line in the source file
  leftTitle?: string;
  rightTitle?: string;
  leftMeta?: string;       // small text to the right of the title (e.g. commit sha)
  rightMeta?: string;      // e.g. branch name
};

type Row =
  | { kind: "ctx"; leftN: number; rightN: number; text: string }
  | { kind: "del"; leftN: number; text: string }
  | { kind: "add"; rightN: number; text: string };

export function DiffView({
  original,
  fixed,
  mode = "side-by-side",
  startLine = 1,
  leftTitle = "Original",
  rightTitle = "Corregido por Mendra",
  leftMeta,
  rightMeta,
}: Props) {
  const rows = useMemo(() => buildRows(original, fixed, startLine), [original, fixed, startLine]);
  const added = rows.filter((r) => r.kind === "add").length;
  const removed = rows.filter((r) => r.kind === "del").length;

  return (
    <div className="diff">
      <DiffHeader
        leftTitle={leftTitle}
        rightTitle={rightTitle}
        leftMeta={leftMeta}
        rightMeta={rightMeta}
        added={added}
        removed={removed}
      />
      {mode === "side-by-side" ? <SideBySide rows={rows} /> : <Unified rows={rows} />}
    </div>
  );
}

function DiffHeader({
  leftTitle, rightTitle, leftMeta, rightMeta, added, removed,
}: {
  leftTitle: string; rightTitle: string;
  leftMeta?: string; rightMeta?: string;
  added: number; removed: number;
}) {
  return (
    <div className="dh">
      <div>
        <span>{leftTitle}</span>
        <span className="mono">{leftMeta ?? `−${removed}`}</span>
      </div>
      <div>
        <span>{rightTitle}</span>
        <span className="mono">{rightMeta ?? `+${added}`}</span>
      </div>
    </div>
  );
}

function SideBySide({ rows }: { rows: Row[] }) {
  // Pair rows into (left, right) tuples so each DOM row has 4 columns.
  // Deletes land on the left, adds on the right; context mirrors both.
  const pairs: Array<{
    leftN: number | null; leftText: string | null; leftKind: "ctx" | "del" | "em";
    rightN: number | null; rightText: string | null; rightKind: "ctx" | "add" | "em";
  }> = [];

  let i = 0;
  while (i < rows.length) {
    const r = rows[i];
    if (r.kind === "ctx") {
      pairs.push({
        leftN: r.leftN, leftText: r.text, leftKind: "ctx",
        rightN: r.rightN, rightText: r.text, rightKind: "ctx",
      });
      i += 1;
      continue;
    }
    // Collect contiguous deletes + adds, pair them row-by-row
    const dels: Extract<Row, { kind: "del" }>[] = [];
    const adds: Extract<Row, { kind: "add" }>[] = [];
    while (i < rows.length && rows[i].kind === "del") { dels.push(rows[i] as any); i++; }
    while (i < rows.length && rows[i].kind === "add") { adds.push(rows[i] as any); i++; }
    const max = Math.max(dels.length, adds.length);
    for (let k = 0; k < max; k++) {
      const d = dels[k];
      const a = adds[k];
      pairs.push({
        leftN: d?.leftN ?? null, leftText: d?.text ?? null, leftKind: d ? "del" : "em",
        rightN: a?.rightN ?? null, rightText: a?.text ?? null, rightKind: a ? "add" : "em",
      });
    }
  }

  return (
    <>
      {pairs.map((p, idx) => (
        <div className="dr" key={idx}>
          <span className={`n ${p.leftKind === "del" ? "rm" : p.leftKind === "em" ? "em" : ""}`}>
            {p.leftN ?? ""}
          </span>
          <span className={p.leftKind === "del" ? "rm" : p.leftKind === "em" ? "em" : ""}>
            {p.leftKind === "del" ? `−  ${p.leftText}` : p.leftText ?? ""}
          </span>
          <span className={`n b ${p.rightKind === "add" ? "ad" : p.rightKind === "em" ? "em" : ""}`}>
            {p.rightN ?? ""}
          </span>
          <span className={p.rightKind === "add" ? "ad" : p.rightKind === "em" ? "em" : ""}>
            {p.rightKind === "add" ? `+  ${p.rightText}` : p.rightText ?? ""}
          </span>
        </div>
      ))}
    </>
  );
}

function Unified({ rows }: { rows: Row[] }) {
  return (
    <>
      {rows.map((r, idx) => {
        if (r.kind === "ctx") {
          return (
            <div className="dl" key={idx}>
              <i>{r.leftN}</i>
              <i>{r.rightN}</i>
              <span>{"  "}{r.text}</span>
            </div>
          );
        }
        if (r.kind === "del") {
          return (
            <div className="dl rm" key={idx}>
              <i>{r.leftN}</i>
              <i></i>
              <span>−  {r.text}</span>
            </div>
          );
        }
        return (
          <div className="dl ad" key={idx}>
            <i></i>
            <i>{r.rightN}</i>
            <span>+  {r.text}</span>
          </div>
        );
      })}
    </>
  );
}

function buildRows(original: string, fixed: string, startLine: number): Row[] {
  const rows: Row[] = [];
  const chunks = diffLines(original, fixed);
  let leftN = startLine;
  let rightN = startLine;

  for (const chunk of chunks) {
    const lines = chunk.value.split("\n");
    // diffLines keeps a trailing empty string when the text ends with a newline;
    // drop it so we don't render a spurious blank row.
    if (lines[lines.length - 1] === "") lines.pop();

    if (chunk.added) {
      for (const line of lines) {
        rows.push({ kind: "add", rightN, text: line });
        rightN += 1;
      }
    } else if (chunk.removed) {
      for (const line of lines) {
        rows.push({ kind: "del", leftN, text: line });
        leftN += 1;
      }
    } else {
      for (const line of lines) {
        rows.push({ kind: "ctx", leftN, rightN, text: line });
        leftN += 1;
        rightN += 1;
      }
    }
  }
  return rows;
}
