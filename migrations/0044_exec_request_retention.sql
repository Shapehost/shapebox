ALTER TABLE machine_execs ADD COLUMN request_window_unix bigint NOT NULL DEFAULT 0 CHECK(request_window_unix=0 OR request_window_unix BETWEEN 1577836800 AND 4102444799);
CREATE TABLE exec_request_watermarks(project_id text PRIMARY KEY REFERENCES projects(id), reject_through_unix bigint NOT NULL CHECK(reject_through_unix>=0));
CREATE INDEX machine_execs_expiring_retention ON machine_execs(project_id,request_window_unix) WHERE request_window_unix>0;
