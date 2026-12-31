CREATE SCHEMA app;
CREATE TABLE app.customers (
  customer_id uuid NOT NULL PRIMARY KEY,
  org_id      uuid,
  phone       text COLLATE "C",
  phone_ds    text COLLATE "C",
  phone_bi    varchar(150) COLLATE "C",
  key_label   varchar(200) COLLATE "C" NOT NULL,
  key_version bigint NOT NULL,
  row_version bigint NOT NULL DEFAULT 1
);
CREATE INDEX idx_customers_phone_bi ON app.customers (phone_bi);
GRANT USAGE ON SCHEMA app TO app_runtime;
GRANT SELECT, INSERT, UPDATE ON app.customers TO app_runtime;
