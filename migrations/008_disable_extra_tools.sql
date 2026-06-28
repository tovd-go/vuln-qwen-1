-- 008_disable_extra_tools.sql: Only keep fscan + afrog enabled
-- All other tools (xray, httpx, subfinder, naabu, nuclei, custom) are disabled

UPDATE tools SET enabled = false WHERE name NOT IN ('fscan', 'afrog');
UPDATE tools SET enabled = true WHERE name IN ('fscan', 'afrog');
