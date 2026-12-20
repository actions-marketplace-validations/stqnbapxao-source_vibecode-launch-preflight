import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { PreflightAuditor } from "../src/index.mjs";

const tmpDirs = [];

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vlp-jsx-"));
  tmpDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop(), { recursive: true, force: true });
  }
});

describe("JsxSafetyAuditor", () => {
  const auditor = new PreflightAuditor();

  it("JSX-01: flags unguarded window/localStorage/document in render but allows useEffect and typeof guards", () => {
    const dir = makeTempRepo({
      "components/HydrationTest.tsx": `
        "use client";
        import { useEffect } from "react";
        export function HydrationTest() {
          const unsafeWidth = window.innerWidth;
          const safeWidth = typeof window !== "undefined" ? window.innerWidth : 0;
          useEffect(() => {
            document.title = localStorage.getItem("t") || "App";
          }, []);
          return <div data-a={unsafeWidth} data-b={safeWidth} />;
        }
      `
    });
    const res = auditor.audit(dir, { only: ["jsx-a11y"] });
    const jsx01 = res.findings.filter((f) => f.rule_id === "JSX-01");
    assert.equal(jsx01.length, 1);
    assert.match(jsx01[0].message, /window\./);
  });

  it("JSX-02: flags Date.now() and Math.random() in render while allowing inside onClick/useEffect", () => {
    const dir = makeTempRepo({
      "components/Clock.tsx": `
        import { useEffect } from "react";
        export function Clock() {
          const badNow = Date.now();
          useEffect(() => { console.log(Math.random()); }, []);
          return <button type="button" onClick={() => console.log(Date.now())}>{badNow}</button>;
        }
      `
    });
    const res = auditor.audit(dir, { only: ["jsx-a11y"] });
    const jsx02 = res.findings.filter((f) => f.rule_id === "JSX-02");
    assert.equal(jsx02.length, 1);
  });

  it("JSX-03 & JSX-04: flags <img> missing alt or width/height and handles arrow expressions inside props", () => {
    const dir = makeTempRepo({
      "components/Gallery.tsx": `
        export function Gallery() {
          return (
            <div>
              <img src="/bad.png" />
              <img
                src="/good.png"
                alt=""
                width={400}
                height={300}
                onError={(e) => { if (e.currentTarget) return; }}
              />
            </div>
          );
        }
      `
    });
    const res = auditor.audit(dir, { only: ["jsx-a11y"] });
    assert.equal(res.findings.filter((f) => f.rule_id === "JSX-03").length, 1);
    assert.equal(res.findings.filter((f) => f.rule_id === "JSX-04").length, 1);
  });

  it("JSX-05: flags clickable <div onClick> / <span onClick> lacking role/tabIndex/onKeyDown", () => {
    const dir = makeTempRepo({
      "components/Cards.tsx": `
        export function Cards({ onOpen }: { onOpen: () => void }) {
          return (
            <div>
              <div onClick={onOpen}>Bad card</div>
              <span role="button" tabIndex={0} onClick={onOpen} onKeyDown={(e) => e.key === "Enter" && onOpen()}>Good span</span>
            </div>
          );
        }
      `
    });
    const res = auditor.audit(dir, { only: ["jsx-a11y"] });
    const jsx05 = res.findings.filter((f) => f.rule_id === "JSX-05");
    assert.equal(jsx05.length, 1);
    assert.match(jsx05[0].message, /<div onClick>/);
  });

  it("JSX-06: flags icon-only <button> without aria-label and allows aria-label or sr-only text", () => {
    const dir = makeTempRepo({
      "components/Toolbar.tsx": `
        export function Toolbar() {
          return (
            <div>
              <button type="button"><svg><path d="M0 0h8" /></svg></button>
              <button type="button" aria-label="Close"><svg><path d="M0 0h8" /></svg></button>
              <button type="button"><svg><path d="M0 0h8" /></svg><span className="sr-only">Menu</span></button>
              <button type="button">Save</button>
            </div>
          );
        }
      `
    });
    const res = auditor.audit(dir, { only: ["jsx-a11y"] });
    const jsx06 = res.findings.filter((f) => f.rule_id === "JSX-06");
    assert.equal(jsx06.length, 1);
  });

  it("ignores server-only 'use server' actions for browser global checks", () => {
    const dir = makeTempRepo({
      "app/actions/submit.ts": `"use server";\nexport async function createId() { return Date.now(); }\n`
    });
    const res = auditor.audit(dir, { only: ["jsx-a11y"] });
    assert.equal(res.findings.length, 0);
  });
});
