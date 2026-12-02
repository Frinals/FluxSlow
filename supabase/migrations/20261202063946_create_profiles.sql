-- # Profiles table: nickname + unique username per auth user
-- 
-- 1. New Tables
-- - profiles: one row per auth user:
--   - id (uuid, primary key, references auth.users, cascade delete)
--   - nickname (text, display name shown in the app)
--   - username (text, unique handle: lowercase latin letters/digits/underscores)
--   - created_at (timestamptz)
--   A trigger creates an empty profile row automatically for every new signup.
-- 
-- 2. Security
-- - RLS enabled; each user can SELECT/UPDATE only their own row (no INSERT/DELETE: the trigger owns row creation).
-- - Grants: SELECT + UPDATE to authenticated.
-- 
-- 3. Helper functions (RPC)
-- - check_username_available(username): SECURITY DEFINER, returns boolean so the
--   sign-up form can show a taken/available hint BEFORE the account exists.
--   Username rules enforced here: 3-24 chars, [a-z0-9_], not starting with a digit.
-- - username_to_email(username): SECURITY DEFINER, returns the login email for a
--   handle so users can sign in with username + password.
--   Both are revoked from PUBLIC and granted to anon + authenticated explicitly.

CREATE TABLE IF NOT EXISTS profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  nickname text NOT NULL DEFAULT '',
  username text UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_profiles_username ON profiles (lower(username));

ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;

GRANT SELECT, UPDATE ON profiles TO authenticated;

DROP POLICY IF EXISTS "select_own_profile" ON profiles;
CREATE POLICY "select_own_profile" ON profiles FOR SELECT
TO authenticated USING (auth.uid() = id);

DROP POLICY IF EXISTS "update_own_profile" ON profiles;
CREATE POLICY "update_own_profile" ON profiles FOR UPDATE
TO authenticated USING (auth.uid() = id) WITH CHECK (auth.uid() = id);

-- Auto-create an (empty) profile row for every new user
CREATE OR REPLACE FUNCTION create_profile_on_signup()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  INSERT INTO profiles (id) VALUES (NEW.id) ON CONFLICT (id) DO NOTHING;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
AFTER INSERT ON auth.users
FOR EACH ROW EXECUTE FUNCTION create_profile_on_signup();

-- Username availability check used by the sign-up form (pre-auth)
CREATE OR REPLACE FUNCTION check_username_available(p_username text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE available boolean;
BEGIN
  IF p_username !~ '^[a-z][a-z0-9_]{2,23}$' THEN
    RETURN false;
  END IF;
  SELECT NOT EXISTS (SELECT 1 FROM profiles WHERE lower(username) = lower(p_username)) INTO available;
  RETURN available;
END $$;

REVOKE EXECUTE ON FUNCTION check_username_available(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION check_username_available(text) TO anon, authenticated;

-- Resolve a username handle to its login email (used for username login)
CREATE OR REPLACE FUNCTION username_to_email(p_username text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE email_out text;
BEGIN
  IF p_username !~ '^[a-z][a-z0-9_]{2,23}$' THEN
    RETURN NULL;
  END IF;
  SELECT u.email INTO email_out
  FROM profiles p JOIN auth.users u ON u.id = p.id
  WHERE lower(p.username) = lower(p_username)
  LIMIT 1;
  RETURN email_out;
END $$;

REVOKE EXECUTE ON FUNCTION username_to_email(text) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION username_to_email(text) TO anon, authenticated;