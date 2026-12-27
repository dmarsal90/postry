# Preparación de release candidate

Este documento describe gates; no autoriza publicar el paquete, desplegar SMTP público ni enviar correo real.

## Estado V5

`NOT_READY`. Resultados en [`audit/v5/`](../audit/v5/).

## Gates pendientes

- Aprobación legal de la licencia; `UNLICENSED` y `private: true` mientras tanto.
- Revisión humana independiente.
- CI remoto con CodeQL y Semgrep en verde sobre el SHA del release.
- Si se pretende SMTP público: staging con IP, DNS y certificado, interoperabilidad autorizada y entregabilidad en buzones propios.
- Proveedores reales, solo si se anuncian.

No publicar ni hacer merge mientras haya gates obligatorios abiertos.
