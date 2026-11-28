-- Supprime les lignes créées par les tests (à lancer avant de mesurer sur Juice Shop)
DELETE FROM vuln WHERE cible IN ('test-piege', 'test-kev') RETURNING titre;
