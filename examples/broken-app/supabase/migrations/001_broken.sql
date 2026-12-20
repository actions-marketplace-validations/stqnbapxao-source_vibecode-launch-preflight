-- Table missing ENABLE ROW LEVEL SECURITY (RLS-01)
CREATE TABLE public.orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  amount numeric NOT NULL
);

-- Table with RLS enabled but zero policies (RLS-02)
CREATE TABLE public.audit_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event text NOT NULL
);
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- Table with permissive policy (RLS-03), unindexed auth.uid() column (RLS-05), and uncached auth.uid() (RLS-06)
CREATE TABLE public.notes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id uuid NOT NULL,
  body text NOT NULL
);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY "notes_public_write"
  ON public.notes
  FOR ALL
  TO anon
  USING (true)
  WITH CHECK (true);

CREATE POLICY "notes_owner_read"
  ON public.notes
  FOR SELECT
  TO authenticated
  USING (auth.uid() = owner_id);

-- SECURITY DEFINER function missing SET search_path (RLS-04)
CREATE OR REPLACE FUNCTION public.promote_admin(target_user uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  UPDATE public.orders SET amount = 0 WHERE user_id = target_user;
END;
$$;
