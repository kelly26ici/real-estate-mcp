-- Reusable Least-Privilege Read-Only Role Template for PostgreSQL / Supabase
--
-- Adapt the table/view names and column lists below to match each project's
-- schema. Never point DATABASE_URL at the `postgres` superuser or Supabase's
-- `service_role` key.

-- 1. Create a dedicated read-only login role for the MCP server.
CREATE ROLE mcp_readonly_reader WITH LOGIN PASSWORD 'REPLACE_WITH_STRONG_SECRET';

-- 2. Enforce read-only transactions and short query timeouts at the role level.
ALTER ROLE mcp_readonly_reader SET default_transaction_read_only = on;
ALTER ROLE mcp_readonly_reader SET statement_timeout = '5000';

-- 3. Strip default access to everything in the schema first.
REVOKE ALL ON SCHEMA public FROM mcp_readonly_reader;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM mcp_readonly_reader;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM mcp_readonly_reader;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM mcp_readonly_reader;

GRANT USAGE ON SCHEMA public TO mcp_readonly_reader;

-- 4. Grant SELECT ONLY on public-safe columns or thin sanitized views.
-- Option A (Recommended): Create thin views exposing only non-sensitive fields:
--
--   CREATE OR REPLACE VIEW public.mcp_listings_view AS
--   SELECT id, address, city, state, zip_code, area, property_type, style,
--          year_built, price, bedrooms, bathrooms, square_feet, lot_size,
--          description, features, images, agent_id, list_date, status, open_house
--   FROM public.listings
--   WHERE status = 'Active';
--
--   GRANT SELECT ON public.mcp_listings_view TO mcp_readonly_reader;
--   GRANT SELECT ON public.mcp_agents_view TO mcp_readonly_reader;
--   GRANT SELECT ON public.mcp_recent_sales_view TO mcp_readonly_reader;
--
-- Option B: Column-level SELECT grants directly on existing tables:
--
--   GRANT SELECT (id, address, city, state, price, bedrooms, bathrooms, square_feet, agent_id, status)
--     ON public.listings TO mcp_readonly_reader;
--
-- If logged-in agents/admins will ask the AI for client counts/details
-- (protected by auth_context.py), grant SELECT ONLY on the needed client columns:
--
--   GRANT SELECT (id, name, type, status, contact_info, preferences, agent_id, timeline)
--     ON public.clients TO mcp_readonly_reader;
--
-- NEVER grant SELECT on `users`, `auth.*`, `payments`, `api_keys`, or private internal tables.
