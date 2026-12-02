-- # Multi-user music library with auth and storage
-- 
-- 1. New Tables
-- - tracks: one row per uploaded song: id (uuid pk), user_id (uuid, not null,
--   default auth.uid(), FK -> auth.users cascade), title (text not null),
--   artist (text not null default 'Unknown artist'), album (text default ''),
--   audio_path (text not null; object path in private 'audio' bucket, e.g. "<uid>/<uuid>.mp3"),
--   cover_path (text nullable; object path in private 'covers' bucket, null = placeholder),
--   duration (numeric default 0, seconds), created_at (timestamptz default now()).
-- 
-- 2. Security
-- - RLS enabled on tracks.
-- - Grant SELECT/INSERT/UPDATE/DELETE to authenticated only (sign-in required app).
-- - Four owner-scoped policies: auth.uid() = user_id.
-- 
-- 3. Storage
-- - Two private buckets: 'audio' (mp3/wav) and 'covers' (jpg/png).
-- - Storage policies: authenticated users may only read/write objects inside
--   their own top-level folder named after their user id.

CREATE TABLE IF NOT EXISTS tracks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL DEFAULT auth.uid() REFERENCES auth.users(id) ON DELETE CASCADE,
  title text NOT NULL,
  artist text NOT NULL DEFAULT 'Unknown artist',
  album text NOT NULL DEFAULT '',
  audio_path text NOT NULL,
  cover_path text,
  duration numeric NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tracks_user_created ON tracks (user_id, created_at DESC);

ALTER TABLE tracks ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT, UPDATE, DELETE ON tracks TO authenticated;

DROP POLICY IF EXISTS "select_own_tracks" ON tracks;
CREATE POLICY "select_own_tracks" ON tracks FOR SELECT
TO authenticated USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "insert_own_tracks" ON tracks;
CREATE POLICY "insert_own_tracks" ON tracks FOR INSERT
TO authenticated WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "update_own_tracks" ON tracks;
CREATE POLICY "update_own_tracks" ON tracks FOR UPDATE
TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "delete_own_tracks" ON tracks;
CREATE POLICY "delete_own_tracks" ON tracks FOR DELETE
TO authenticated USING (auth.uid() = user_id);

INSERT INTO storage.buckets (id, name, public)
VALUES ('audio', 'audio', false), ('covers', 'covers', false)
ON CONFLICT (id) DO NOTHING;

-- Per-user folder isolation for the audio bucket
DROP POLICY IF EXISTS "audio_select_own_folder" ON storage.objects;
CREATE POLICY "audio_select_own_folder" ON storage.objects FOR SELECT
TO authenticated
USING (bucket_id = 'audio' AND (storage.foldername(name))[1] = auth.uid()::text);

DROP POLICY IF EXISTS "audio_insert_own_folder" ON storage.objects;
CREATE POLICY "audio_insert_own_folder" ON storage.objects FOR INSERT
TO authenticated
WITH CHECK (bucket_id = 'audio' AND (storage.foldername(name))[1] = auth.uid()::text);

DROP POLICY IF EXISTS "audio_delete_own_folder" ON storage.objects;
CREATE POLICY "audio_delete_own_folder" ON storage.objects FOR DELETE
TO authenticated
USING (bucket_id = 'audio' AND (storage.foldername(name))[1] = auth.uid()::text);

-- Per-user folder isolation for the covers bucket
DROP POLICY IF EXISTS "covers_select_own_folder" ON storage.objects;
CREATE POLICY "covers_select_own_folder" ON storage.objects FOR SELECT
TO authenticated
USING (bucket_id = 'covers' AND (storage.foldername(name))[1] = auth.uid()::text);

DROP POLICY IF EXISTS "covers_insert_own_folder" ON storage.objects;
CREATE POLICY "covers_insert_own_folder" ON storage.objects FOR INSERT
TO authenticated
WITH CHECK (bucket_id = 'covers' AND (storage.foldername(name))[1] = auth.uid()::text);

DROP POLICY IF EXISTS "covers_delete_own_folder" ON storage.objects;
CREATE POLICY "covers_delete_own_folder" ON storage.objects FOR DELETE
TO authenticated
USING (bucket_id = 'covers' AND (storage.foldername(name))[1] = auth.uid()::text);