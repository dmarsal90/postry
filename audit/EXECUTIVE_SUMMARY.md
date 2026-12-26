# Resumen ejecutivo

**Veredicto: NOT_READY** para distribuirse como paquete npm. Commit `334964d54c127eae773303a9f1f87dc9466a26f5`.

Postry instala limpio, su suite (25 pruebas) pasa en Node 22.13, 22, 24 y 26 con PostgreSQL, no hay secretos en el historial y `npm audit` da 0. Pero esas pruebas no cubren los fallos principales:

1. Un tenant puede dejar sin correo a una dirección de otro, y nadie verifica quién es dueño de un dominio.
2. DMARC se puede esquivar (dos direcciones en From; dominios bajo co.uk y similares) y SPF rechaza rangos legítimos.
3. Un error temporal de 6 segundos (greylisting) convierte el mensaje en rebote definitivo.
4. El backend PostgreSQL muere si cae una conexión inactiva o llega una petición HTTP malformada.
5. El ejemplo de inicio rápido del README no funciona, y la licencia no permite distribuir.

**Hallazgos:** CRITICAL 0 · HIGH 8 · MEDIUM 25 · LOW 12 · INFO 1 (17 bloquean release).
**Pruebas:** existentes 25/25 (sumando la ejecución con PostgreSQL y la de STARTTLS en host); de auditoría 37: 5 controles pasan, 32 reproducen defectos.
**Gates:** ver TEST_RESULTS.md. Pendientes: CodeQL, SAST en CI, revisión legal, revisión humana, staging público.

Siguiente paso: aplicar REMEDIATION_PLAN.md empezando por P0.
