-- For examples/run.sh and CI only: the application role of first-column.sql (the "Protect your
-- first column" guide on the website), given to the test user the examples run as.
CREATE ROLE app_runtime NOLOGIN;
GRANT app_runtime TO pqca_rt;
