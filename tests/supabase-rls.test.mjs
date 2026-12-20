import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { PreflightAuditor } from "../src/index.mjs";

const tmpDirs = [];

function makeTempRepo(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vlp-rls-"));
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

describe("SupabaseRlsAuditor", () => {
  const auditor = new PreflightAuditor();

  it("RLS-01: flags CREATE TABLE in public schema missing ENABLE ROW LEVEL SECURITY while ignoring auth schema", () => {
    const dir = makeTempRepo({
      "supabase/migrations/001_tables.sql": `
        CREATE TABLE public.invoices (id uuid PRIMARY KEY);
        CREATE TABLE auth.custom_audit (id uuid PRIMARY KEY);
      `
    });
    const res = auditor.audit(dir, { only: ["supabase-rls"] });
    const rls01 = res.findings.filter((f) => f.rule_id === "RLS-01");
    assert.equal(rls01.length, 1);
    assert.match(rls01[0].message, /public\.invoices/);
  });

  it("RLS-02: flags RLS-enabled table with zero CREATE POLICY statements", () => {
    const dir = makeTempRepo({
      "supabase/migrations/001.sql": `
        CREATE TABLE public.workspaces (id uuid PRIMARY KEY);
        ALTER TABLE public.workspaces ENABLE ROW LEVEL SECURITY;
      `
    });
    const res = auditor.audit(dir, { only: ["supabase-rls"] });
    assert.ok(res.findings.some((f) => f.rule_id === "RLS-02"));
  });

  it("RLS-03: flags permissive USING (true) / WITH CHECK (true) on anon/PUBLIC but allows service_role", () => {
    const dir = makeTempRepo({
      "supabase/migrations/001.sql": `
        CREATE TABLE public.items (id uuid PRIMARY KEY);
        ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "open_all" ON public.items FOR ALL USING (true);
        CREATE POLICY "svc_only" ON public.items FOR ALL TO service_role USING (true);
      `
    });
    const res = auditor.audit(dir, { only: ["supabase-rls"] });
    const rls03 = res.findings.filter((f) => f.rule_id === "RLS-03");
    assert.equal(rls03.length, 1);
    assert.match(rls03[0].message, /open_all/);
  });

  it("RLS-04: flags SECURITY DEFINER functions missing SET search_path and passes when pinned", () => {
    const dir = makeTempRepo({
      "supabase/migrations/001.sql": `
        CREATE FUNCTION public.bad_fn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;
        CREATE FUNCTION public.good_fn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$ BEGIN END; $$;
      `
    });
    const res = auditor.audit(dir, { only: ["supabase-rls"] });
    const rls04 = res.findings.filter((f) => f.rule_id === "RLS-04");
    assert.equal(rls04.length, 1);
    assert.match(rls04[0].message, /bad_fn/);
  });

  it("RLS-05: flags unindexed auth.uid() policy columns but allows primary key and indexed columns", () => {
    const dir = makeTempRepo({
      "supabase/migrations/001.sql": `
        CREATE TABLE public.profiles (id uuid PRIMARY KEY, org_id uuid NOT NULL);
        ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "pk_ok" ON public.profiles FOR SELECT TO authenticated USING ((SELECT auth.uid()) = id);
        CREATE POLICY "missing_idx" ON public.profiles FOR SELECT TO authenticated USING ((SELECT auth.uid()) = org_id);
      `
    });
    const res = auditor.audit(dir, { only: ["supabase-rls"] });
    const rls05 = res.findings.filter((f) => f.rule_id === "RLS-05");
    assert.equal(rls05.length, 1);
    assert.match(rls05[0].message, /org_id/);
  });

  it("RLS-06: flags uncached bare auth.uid() and GRANT ALL TO anon", () => {
    const dir = makeTempRepo({
      "supabase/migrations/001.sql": `
        CREATE TABLE public.docs (id uuid PRIMARY KEY, user_id uuid NOT NULL);
        CREATE INDEX idx_docs_user_id ON public.docs (user_id);
        ALTER TABLE public.docs ENABLE ROW LEVEL SECURITY;
        CREATE POLICY "uncached" ON public.docs FOR SELECT TO authenticated USING (auth.uid() = user_id);
        GRANT ALL ON TABLE public.docs TO anon;
      `
    });
    const res = auditor.audit(dir, { only: ["supabase-rls"] });
    const rls06 = res.findings.filter((f) => f.rule_id === "RLS-06");
    assert.equal(rls06.length, 2);
  });

  it("cross-migration resolution: passes 6/6 when RLS, policies, and index live in a later migration file", () => {
    const dir = makeTempRepo({
      "supabase/migrations/001_schema.sql": `
        CREATE TABLE public.tasks (id uuid PRIMARY KEY, user_id uuid NOT NULL);
      `,
      "supabase/migrations/002_rls.sql": `
        ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;
        CREATE INDEX idx_tasks_user ON public.tasks (user_id);
        CREATE POLICY "owner" ON public.tasks FOR ALL TO authenticated USING ((SELECT auth.uid()) = user_id) WITH CHECK ((SELECT auth.uid()) = user_id);
      `
    });
    const res = auditor.audit(dir, { only: ["supabase-rls"] });
    assert.equal(res.summary.score, 6);
    assert.equal(res.findings.length, 0);
  });
});
