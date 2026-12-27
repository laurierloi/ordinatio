-- The logins of the server, after `ord admin setup`. Run as a superuser:
--   psql -v app="'...'" -v maint="'...'" -v auth="'...'" -v admin="'...'" -f logins.sql
CREATE ROLE ord_app   LOGIN PASSWORD :app   IN ROLE scr_runtime;
CREATE ROLE ord_maint LOGIN PASSWORD :maint IN ROLE scr_maintenance;
CREATE ROLE ord_auth  LOGIN PASSWORD :auth  IN ROLE scr_auth;
CREATE ROLE ord_admin LOGIN PASSWORD :admin IN ROLE scr_admin;
