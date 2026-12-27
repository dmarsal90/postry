# Rendimiento V4

No se repitió el profiling comparativo del caso histórico de MIME de 150 kB, ni se midieron event-loop delay, memoria o carga sostenida. Las suites locales pasan en aproximadamente 2,1 s, pero eso no constituye evidencia de rendimiento bajo carga. La alerta histórica de bloqueo no se declara cerrada por esta ejecución. Los límites de tamaño existentes siguen aplicándose; falta una campaña controlada y reproducible.
