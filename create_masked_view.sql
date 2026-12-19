CREATE OR REPLACE VIEW `secure-rag-project-2026.security_demo.customers_masked` AS
SELECT id, name, '***' AS email, '***' AS ssn,
       CONCAT('XXXXXX', SUBSTR(phone, -4)) AS phone, region
FROM `secure-rag-project-2026.security_demo.customers`;