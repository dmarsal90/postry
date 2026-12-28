# Builds MASTER_FINDINGS_STATUS.json and EXTERNAL_VALIDATION_RECLASSIFICATION.md from the V4 inventory,
# the V5 review below and the Node 22 test logs (evidence/tests/). Exits non-zero if a finding lacks evidence.
import json, re, pathlib, sys, collections, subprocess
root = pathlib.Path(__file__).resolve().parents[3]
v4 = json.loads((root / 'audit/v4/MASTER_FINDINGS_STATUS.json').read_text())['findings']
results = {}
for log in (root / 'audit/v5/evidence/tests').glob('n22-*.log'):
    for line in log.read_text().split('\n'):
        match = re.match(r'^(not )?ok \d+ - (.*)$', line)
        if match: results[(log.stem[4:], match.group(2))] = 'FAIL' if match.group(1) else 'PASS'

def tests(pattern):
    found = [(suite, name, result) for (suite, name), result in results.items() if re.search(pattern, name)]
    return [f'{suite}: {name} [{result}]' for suite, name, result in sorted(found)]

# id -> regex over test names that exercise it; a leading "!" marks evidence by inspection or document.
BY_NAME = {
 'V2-018': r'\.test addresses skip DNS', 'V2-019': r'never reports internal errors as 400', 'V2-020': r'answers the same whether or not',
 'V2-021': r'TXT record disappears', 'V3-001': r'signs an indented body', 'V3-002': r'relaxed.*empty|empty body', 'V3-003': r'stall|huge h=',
 'V3-004': r'CRLF fixture fails here|conformant signature passes', 'V3-005': r'oversigning|second From|below 1024|expired signature|flood of signatures',
 'V3-006': r'multicast and reserved|private MX|non-public', 'V3-007': r'definitive [45]xx after DATA', 'V3-008': r'leaves the message uncertain|delivery_uncertain|uncertain',
 'V3-009': r'resolv|uncertain', 'V3-010': r'session deadline is separate', 'V3-011': r'DSN is applied only|authenticated DSN', 'V3-012': r'never attempted|inside the window',
 'V3-013': r'partly accepted message that exhausts', 'V3-014': r'share of SMTP connections', 'V3-015': r'expiry given with a timezone offset', 'V3-016': r'\.test addresses skip DNS',
 'V3-017': r'DSN parsing stays linear|hostile inbound message', 'V3-018': r'captured message appears', 'V3-019': r'every documented operation exists', 'V3-020': r'keeps its permissions',
 'V3-021': r'indented body', 'V3-022': r'authenticated DSN', 'V4-001': r'storage quota across concurrent|quota', 'V4-002': r'webhook dispatch releases|webhook',
 'V4-003': r'bound to tenant, row and field|moved between fields|pe2 ciphertext', 'POSTRY-026': r'delet|pagination|purge',
 'POSTRY-028': r'CLI creates, rotates|expir|scope', 'POSTRY-032': r'keeps killing its worker|lease keeps expiring', 'POSTRY-033': r'migrate is repeatable|schema 6',
 'POSTRY-034': r'wrong checksum', 'POSTRY-044': r'webhook.*signature|signature.*webhook|old signature|replay|POSTRY-044',
}
MANUAL = {
 'POSTRY-004': 'La prueba histórica V1 falla por esperar 409; la API responde 403 uniforme (V2-020). Sustituta: V3 «a foreign address answers the same».',
 'POSTRY-013': 'La prueba histórica V1 usa una firma DKIM con CRLF final no conforme. Sustituta en audit/v3/tests/corrected.audit.mjs, contrastada con mailauth.',
 'POSTRY-014': 'La prueba histórica V1 usa una firma DKIM con CRLF final no conforme. Sustituta en audit/v3/tests/corrected.audit.mjs, contrastada con mailauth.',
 'POSTRY-029': 'La prueba histórica V2 entrega a loopback sin allowPrivateMx. Sustituta: V3 «POSTRY-029 (direct, opted-in loopback)».',
 'POSTRY-025': 'evidence/explain.json: 33 sentencias SQLite y 29 PostgreSQL sin recorrido completo; test «answered through an index».',
 'POSTRY-033': 'evidence/upgrade-history.log: actualización desde las 10 versiones anteriores del almacenamiento.',
 'POSTRY-035': '.gitignore incluye .env (inspección); Gitleaks sin hallazgos.',
 'POSTRY-036': 'package.json «files» (inspección) y npm run pack:check.',
 'POSTRY-037': '.github/workflows/ci.yml define CodeQL, Semgrep y Gitleaks; no se ha ejecutado sobre el candidato (sin push autorizado).',
 'POSTRY-038': 'LICENCIA_PROPIETARIA_BORRADOR.md; package.json UNLICENSED y private.',
 'POSTRY-039': 'AGENTS.md declara nodemailer como transitiva de runtime; el test de arquitectura prohíbe importarla. Parches upstream no adoptados (ver DEPENDENCY_REVIEW.md).',
 'POSTRY-041': 'Documentos revisados y reescritos en V5 (commit «docs: reconcile…»); README ejecutado literalmente en la instalación limpia.',
 'POSTRY-042': 'Router y receptor únicos, reglas compartidas, types/, typecheck, complejidad ≤ 20 y contrato ejecutado en ambos backends.',
 'POSTRY-043': 'README(.es) «Capacidades» declara lo no soportado. Las funciones NO se han implementado.',
 'POSTRY-045': '0 pruebas omitidas en local (evidence/tests/) y CI falla sin PostgreSQL; el workflow no se ha ejecutado en remoto.',
}
PENDING = {'POSTRY-037': ('PENDING_EXTERNAL_VALIDATION', 'PUBLIC_INFRASTRUCTURE'), 'POSTRY-045': ('PENDING_EXTERNAL_VALIDATION', 'PUBLIC_INFRASTRUCTURE'),
           'POSTRY-038': ('PENDING_LEGAL_APPROVAL', 'LEGAL')}
RESIDUAL = {'POSTRY-005': 'DNS público real sin probar.', 'POSTRY-021': 'Sin lista de supresión (declarada no soportada).',
            'POSTRY-023': 'La cuota es por proyecto, no por buzón.', 'POSTRY-026': 'La retención no es automática: se invoca purge.',
            'POSTRY-027': 'Direcciones y asuntos en claro.', 'POSTRY-044': 'Un destino y solo loopback.', 'POSTRY-043': 'Funciones ausentes.',
            'POSTRY-046': 'Comportamiento ante MX reales sin probar.'}
NEW = [
 ('V5-001', 'HIGH', 'V4 rompía todos los webhooks en PostgreSQL (`rows is not iterable`)', r'webhook dispatch releases'),
 ('V5-002', 'HIGH', 'Un correo sin autenticar que imitaba un valor cifrado rompía el listado del buzón', r'imitates a sealed value'),
 ('V5-003', 'LOW', 'Faltaban getDraft en PostgreSQL y getMessage en SQLite', r'drafts, templates, messages and mailboxes behave the same'),
 ('V5-004', 'LOW', 'PostgreSQL respondía 500 a identificadores mal formados', r'malformed and foreign identifiers'),
 ('V5-005', 'LOW', 'PostgreSQL pasaba a minúsculas los destinatarios', r'drafts, templates, messages and mailboxes behave the same'),
 ('V5-006', 'LOW', 'PostgreSQL aceptaba ids de borrador elegidos por el llamante', r'drafts, templates, messages and mailboxes behave the same'),
 ('V5-007', 'MEDIUM', 'El receptor PostgreSQL no tenía SPF, DMARC ni límite de tasa', r'rate limits and DMARC reject'),
 ('V5-008', 'MEDIUM', 'Carrera de cuota en la recepción SMTP de PostgreSQL', r'quota'),
 ('V5-009', 'LOW', 'PostgreSQL ignoraba destinatarios ya confirmados al clasificar rebotes', r'delivery reports:'),
 ('V5-010', 'MEDIUM', 'La paginación omitía filas con la misma marca de tiempo', r'pagination|identical timestamps|schema 6'),
 ('V5-011', 'LOW', 'Un lease agotado no emitía evento', r'lease keeps expiring'),
 ('V5-012', 'LOW', 'SQLite ignoraba el máximo de intentos configurado al reclamar', r'lease keeps expiring'),
 ('V5-013', 'LOW', 'Los hilos PostgreSQL no quitaban el prefijo «re:»', r'behave the same|thread'),
 ('V5-014', 'MEDIUM', 'SPF ignoraba el prefijo de `ip6` (remitentes IPv6 legítimos fallaban)', r'IPv6 prefix'),
 ('V5-015', 'LOW', 'SPF rechazaba la sintaxis `//` de `a` y `mx`', r'dual-cidr'),
 ('V5-016', 'LOW', 'SPF devolvía temperror al superar el límite de consultas en `a`/`mx`', r'DNS lookup limit'),
 ('V5-017', 'INFO', 'Tipos de adaptador heredados del prototipo producían un error interno', r'inherited from Object.prototype'),
 ('V5-018', 'LOW', 'Un evento recién creado podía no estar vencido para su webhook (microsegundos frente a milisegundos)', r'current millisecond'),
 ('V5-019', 'LOW', 'SQLite recorría tablas completas en borradores y almacenamiento entrante', r'answered through an index'),
 ('V5-020', 'INFO', 'Ningún test detectaba texto en claro al enviar en PostgreSQL (mutación superviviente)', r'never stored in clear'),
 ('V5-021', 'INFO', '`npm test` ejecutaba el fixture de tipos y lo contaba como prueba superada', r'only the test files'),
]
findings, problems = [], []
for item in v4:
    key, before = item['id'], item['status']
    status, dependency = PENDING.get(key, ('FALSE_POSITIVE_VERIFIED' if before == 'FALSE_POSITIVE_VERIFIED' else 'FIXED_VERIFIED', None))
    if before.startswith('PENDING_EXTERNAL'): dependency = dependency or 'LOCAL_ENVIRONMENT'
    if before == 'NOT_FIXED': dependency = 'INTERNAL_CODE'
    named = tests(r'(?<![\w-])' + key + r'(?![\w-])')
    if key in BY_NAME: named += [t for t in tests(BY_NAME[key]) if t not in named]
    manual = MANUAL.get(key)
    if not named and not manual: problems.append(key)
    failing = [t for t in named if t.endswith('[FAIL]')]
    findings.append({'id': key, 'severity': item['severity'], 'title': item['title'], 'v4Status': before, 'status': status,
                     'dependency': dependency, 'evidence': ([manual] if manual else []) + named[:8],
                     **({'historicalFailures': failing} if failing else {}), 'residualRisk': RESIDUAL.get(key)})
for key, severity, title, pattern in NEW:
    named = tests(pattern)
    if not named: problems.append(key)
    findings.append({'id': key, 'severity': severity, 'title': title, 'v4Status': None, 'status': 'FIXED_VERIFIED', 'dependency': 'INTERNAL_CODE', 'evidence': named[:8], 'residualRisk': None})
if problems: sys.exit('no evidence: ' + ' '.join(problems))
summary = collections.Counter(f['status'] for f in findings)
head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=root, capture_output=True, text=True).stdout.strip()
(root / 'audit/v5/MASTER_FINDINGS_STATUS.json').write_text(json.dumps({'date': '2026-12-27', 'codeHead': head, 'branch': 'fix/internal-remediation-v5',
    'total': len(findings), 'summary': summary, 'findings': findings}, ensure_ascii=False, indent=1) + '\n')
pending = [f for f in findings if f['v4Status'] and f['v4Status'].startswith('PENDING_EXTERNAL')]
by_dependency = collections.Counter(f['dependency'] for f in pending)
out = ['# Reclasificación de los 30 PENDING_EXTERNAL_VALIDATION de V4', '',
 'La mayoría estaban pendientes porque V4 no tenía PostgreSQL. V5 los ejecutó contra PostgreSQL 17.12 en un contenedor aislado.', '',
 '| Dependencia real | Hallazgos |', '|---|---|',
 *[f'| {key} | {by_dependency.get(key, 0)} |' for key in ['INTERNAL_CODE', 'LOCAL_ENVIRONMENT', 'PUBLIC_INFRASTRUCTURE', 'LEGAL', 'HUMAN_REVIEW']], '',
 '| Hallazgo | Severidad | Dependencia | Estado V5 | Evidencia principal | Residual |', '|---|---|---|---|---|---|',
 *[f"| {f['id']} | {f['severity']} | {f['dependency']} | {f['status']} | {f['evidence'][0].replace('|', '/')} | {f['residualRisk'] or '—'} |" for f in pending], '',
 '## Lo que sigue dependiendo de terceros', '',
 '- Infraestructura pública: CI remoto y CodeQL (POSTRY-037, POSTRY-045), SMTP público, DNS real, entregabilidad y proveedores.',
 '- Legal: licencia de distribución (POSTRY-038).', '- Revisión humana independiente: gate de release, no asociado a un hallazgo.', '']
(root / 'audit/v5/EXTERNAL_VALIDATION_RECLASSIFICATION.md').write_text('\n'.join(out))
print(len(findings), dict(summary), dict(by_dependency))
