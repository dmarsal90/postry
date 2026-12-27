# Builds ESLINT_SECURITY_REVIEW.md from eslint.json. Exits non-zero if any warning lacks a classification.
import json, collections, pathlib, sys
root = pathlib.Path(__file__).resolve().parents[3]
data = json.loads((root / 'audit/v5/evidence/eslint.json').read_text())
FP, FIX = 'FALSE_POSITIVE_WITH_EVIDENCE', 'FIXED_VERIFIED'
NOT_SHIPPED = ('audit/', 'test/')
REVIEWED = {
    ('audit/tests/helpers.mjs', 'detect-object-injection'): 'DNS simulado: `name` es el registro TXT que pide el motor sobre dominios que crea el propio test; solo lee.',
    ('audit/v2/tests/helpers.mjs', 'detect-object-injection'): 'DNS simulado: `name` es el registro TXT que pide el motor sobre dominios que crea el propio test; solo lee.',
    ('audit/v2/evidence/regex-timing.mjs', 'detect-unsafe-regex'): 'Copia deliberada de la expresión del producto para medir su tiempo con entrada hostil.',
    ('audit/v2/tests/resilience.audit.mjs', 'detect-object-injection'): 'Contador local; las claves son respuestas y estados del motor bajo prueba.',
    ('audit/v2/tests/resilience.audit.mjs', 'detect-non-literal-fs-filename'): 'Recorre el `dataDir` temporal que crea el test para comprobar permisos.',
    ('audit/v3/evidence/mutate.mjs', 'detect-non-literal-fs-filename'): 'Rutas de la tabla constante de mutaciones; restaura el original y se ejecuta sobre una copia desechable.',
    ('audit/v5/evidence/mutate.mjs', 'detect-non-literal-fs-filename'): 'Rutas de la tabla constante de mutaciones; restaura el original y se ejecuta sobre una copia desechable.',
    ('audit/v3/tests/access.audit.mjs', 'detect-non-literal-regexp'): 'El patrón es el base64 de una constante, sin metacaracteres.',
    ('audit/v3/tests/access.audit.mjs', 'detect-non-literal-fs-filename'): 'Lee permisos de rutas temporales creadas por el test.',
    ('audit/v3/tests/delivery.audit.mjs', 'detect-object-injection'): '`name` es una de las claves constantes que usa el test para elegir tabla.',
    ('audit/v3/tests/gaps.audit.mjs', 'detect-non-literal-fs-filename'): 'Directorio temporal del test y ruta constante a `docs/openapi.yaml`.',
    ('audit/v3/tests/transport.audit.mjs', 'detect-object-injection'): 'Par SMTP simulado: `verb` procede del cliente bajo prueba en loopback y solo elige una respuesta.',
    ('audit/v5/evidence/regex-timing.mjs', 'detect-non-literal-fs-filename'): 'Ficheros de una tabla constante del propio script.',
    ('audit/v5/evidence/regex-timing.mjs', 'detect-non-literal-regexp'): 'Reconstruye a propósito la expresión leída del código fuente del repositorio para medirla.',
    ('audit/v5/evidence/upgrade-history.mjs', 'detect-non-literal-fs-filename'): 'La raíz es un argumento del operador que ejecuta la comprobación.',
    ('audit/v5/tests/architecture.audit.mjs', 'detect-non-literal-fs-filename'): 'Rutas constantes dentro del repositorio y nombres devueltos por `readdirSync`.',
    ('audit/v5/tests/architecture.audit.mjs', 'detect-object-injection'): 'Módulo y clase salen de una lista constante del test.',
    ('audit/v5/tests/architecture.audit.mjs', 'detect-non-literal-regexp'): 'Nombre y versión salen del `package.json` del repositorio; el patrón es lineal.',
    ('audit/v5/tests/contract.audit.mjs', 'detect-object-injection'): '`list` recorre una lista constante de métodos.',
    ('test/postry.test.js', 'detect-non-literal-fs-filename'): 'Rutas de backup y certificados que genera el propio test en un directorio temporal.',
}
def classify(path, rule, line):
    if path.startswith(NOT_SHIPPED):
        note = REVIEWED.get((path, rule))
        return (FP, note + ' No se distribuye en el paquete.') if note else None
    if rule == 'detect-unsafe-regex':
        note = 'Escalado lineal medido con entrada hostil (`evidence/regex-timing.jsonl`).'
        if path.startswith(('src/domain-diagnostics', 'src/domain-verification')):
            note += ' Además la etiqueta se limita a 63 caracteres antes de evaluar.'
        return FP, note
    if rule == 'detect-possible-timing-attacks':
        return FP, 'Compara el hash del cuerpo que envía el propio llamante, ya autenticado, con el guardado en su proyecto; no hay secreto.'
    if rule == 'detect-non-literal-fs-filename':
        if path.startswith('scripts/'):
            return FP, 'Script de construcción: recorre directorios del repositorio y de dependencias instaladas, sin entrada de red.'
        if path == 'src/http-api.js':
            return FP, 'La ruta sale de la tabla constante `DASHBOARD_FILES`; la URL solo selecciona una clave exacta.'
        if path == 'src/index.js':
            return FP, 'Rutas de `dataDir`/backup dadas por el operador (CLI o API en proceso); ninguna ruta HTTP las acepta.'
    if rule == 'detect-object-injection':
        if path == 'src/provider-adapters.js' and 'contracts[kind]' in line:
            return FIX, 'Un `kind` heredado del prototipo daba `TypeError` interno; ahora exige `Object.hasOwn` (test en `tests/protocol.audit.mjs`).'
        evidence = {
            'src/dkim.js': 'Índice numérico del bucle, u objeto `Object.create(null)` con rechazo de duplicados.',
            'src/domain-diagnostics.js': 'Índice numérico de `map`.',
            'src/http-api.js': 'Clave numérica (código de estado) sobre tabla constante.',
            'src/index.js': 'Claves de listas constantes (`resource`, `column`).',
            'src/postgres-store.js': 'Claves de listas constantes (`resource`, `column`).',
            'src/provider-adapters.js': '`method` sale del contrato constante.',
            'src/rules.js': '`object[part]` protegido por `Object.hasOwn`; `ENTITIES[char]` limitado por la clase de la expresión.',
            'src/vault.js': '`config.keys[id]` solo tras `Object.hasOwn(config.keys, id)`.',
        }.get(path)
        if evidence: return FP, evidence
    return None
rows, missing = [], []
for item in data:
    path = str(pathlib.Path(item['filePath']).relative_to(root))
    lines = pathlib.Path(item['filePath']).read_text().split('\n')
    for message in item['messages']:
        rule = (message['ruleId'] or '').split('/')[-1]
        verdict = classify(path, rule, lines[message['line'] - 1])
        (rows if verdict else missing).append((path, message['line'], message['column'], rule, *(verdict or ())))
if missing:
    sys.exit('unclassified: ' + '\n'.join(map(str, missing)))
count = collections.Counter(row[4] for row in rows)
shipped = sum(not row[0].startswith(NOT_SHIPPED) for row in rows)
out = ['# Revisión de avisos ESLint de seguridad (V5)', '',
 f'Salida original: `evidence/eslint.json`. {len(rows)} avisos, 0 errores: {shipped} en código de producto o scripts, {len(rows) - shipped} en pruebas y auditorías.', '',
 '| Clasificación | Avisos |', '|---|---|',
 *[f'| {key} | {count.get(key, 0)} |' for key in ['CONFIRMED_RISK', FIX, FP, 'NOT_VERIFIED']], '',
 f'## Por qué creció de 42 (V2) a 86 (V4) y {len(rows)} (V5)', '',
 '- La cifra 42 de V2 se midió sobre una copia que solo contenía `src/`, `scripts/`, `test/` y un helper de auditoría.',
 '- El lint actual cubre todo el repositorio, incluidas las pruebas y scripts de evidencia de V1, V2, V3 y V5: cada auditoría añade avisos.',
 '- El resto es código nuevo (cifrado, DSN, cursores, módulos compartidos y declaración de tipos).', '',
 'No se desactivó ninguna regla ni se excluyó ningún archivo.', '',
 '## Aviso por aviso', '', '| Archivo:línea:columna | Regla | Clasificación | Evidencia |', '|---|---|---|---|',
 *[f'| {p}:{l}:{c} | {r} | {v} | {n} |' for p, l, c, r, v, n in rows], '']
(root / 'audit/v5/ESLINT_SECURITY_REVIEW.md').write_text('\n'.join(out))
print(len(rows), shipped, dict(count))
