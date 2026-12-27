# Regresión V4

| Suite | Resultado | Lectura |
|---|---:|---|
| Producto, Node 22 | 34 PASS, 0 FAIL, 9 SKIP | Ocho skips son PostgreSQL sin servicio; uno corresponde a un gate que solo se exige en CI. |
| Auditoría V1 original | 27 PASS, 3 FAIL, 7 SKIP | No se modificó. Dos fixtures DKIM no conformes; una expectativa 409 contradice el 403 uniforme anti-oráculo. |
| Auditoría V2 original | 38 PASS, 2 FAIL, 11 SKIP | No se modificó. DKIM fixture no conforme y loopback sin opt-in. |
| Auditoría V3 original | 137 PASS, 0 FAIL, 26 SKIP | 163 casos registrados; 26 PostgreSQL omitidos. |

V4 añadió regresiones PostgreSQL para carrera de cuota y webhook lento. Ambas se compilaron y fueron incluidas en la suite, pero quedaron SKIP por falta de PostgreSQL; no se califican como superadas. Las sumas se sustentan en logs de `evidence/`.
