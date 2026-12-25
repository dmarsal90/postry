# Despliegue de SMTP de staging

Esta guía queda preparada para el primer entorno compatible. Las pruebas locales no requieren DNS público. No se ha desplegado un staging ni se ha comprobado entrega por Internet.

## Infraestructura necesaria

- Una VM o contenedor aislado con IP pública estable, firewall configurable y Node.js compatible.
- Entrada TCP 25 desde MTAs; salida TCP 25 a MX remotos. Confirmar que el proveedor de infraestructura no bloquea estos puertos.
- Un dominio de prueba propio con MX hacia la IP, SPF que autorice esa IP, selector DKIM publicado y DMARC inicialmente en `p=none`.
- Certificado TLS válido para el hostname SMTP y clave DKIM protegida como secreto del sistema.
- Almacenamiento persistente y con permisos restringidos para SQLite. Configurar backup antes de aceptar mensajes.
- Un mailbox de prueba por tenant/proyecto; RCPT a cualquier otro destinatario se rechaza para evitar relay abierto.

## Configuración del proceso

Crear un bootstrap privado fuera del repositorio. Leer certificado y clave DKIM desde rutas montadas como secretos; no pasarlos por argumentos de shell ni imprimirlos.

```js
import { readFile } from 'node:fs/promises';
import { Postry } from 'postry';
import { createDkimSigner } from 'postry/dkim';

const tlsKey = await readFile(process.env.POSTRY_TLS_KEY_FILE);
const tlsCert = await readFile(process.env.POSTRY_TLS_CERT_FILE);
const dkimPrivateKey = await readFile(process.env.POSTRY_DKIM_KEY_FILE);
const postry = await Postry.create({
  dataDir: process.env.POSTRY_DATA_DIR,
  allowPublicSmtp: true,
  smtpTransport: {
    direct: true,
    secure: 'starttls',
    helo: process.env.POSTRY_SMTP_HOSTNAME,
    dkim: createDkimSigner({
      domain: process.env.POSTRY_MAIL_DOMAIN,
      selector: process.env.POSTRY_DKIM_SELECTOR,
      privateKey: dkimPrivateKey,
    }),
  },
});

const smtp = await postry.listenSmtp({
  host: '0.0.0.0',
  port: 25,
  key: tlsKey,
  cert: tlsCert,
  domainAuth: { verifySpf: true, verifyDmarc: true },
});
postry.startWorker();
```

`allowPublicSmtp` es opt-in. El bootstrap no debe iniciar HTTP en una interfaz pública. En Linux, conceder solo la capacidad para enlazar el puerto 25 al servicio; no ejecutar el proceso como root. Mantener el firewall cerrado a puertos que Postry no necesite.

## DNS y validación

1. Publicar `A`/`AAAA` del hostname SMTP y `MX` del dominio de staging.
2. Publicar un único SPF que autorice la IP de staging; mantener `-all` solo cuando la lista esté completa.
3. Publicar `selector._domainkey` con la clave pública correspondiente a la clave DKIM cargada.
4. Publicar DMARC con `p=none` y una dirección de informes controlada. Revisar resultados antes de elevar a `quarantine` o `reject`.
5. Verificar PTR/FCrDNS y que el certificado corresponda al hostname. Estos datos dependen del operador de infraestructura.
6. Probar primero contra otro Postry local; luego, con autorización, contra MTAs externos y buzones de prueba propios. Registrar por separado códigos SMTP, rebotes y resultados DNS. Nunca inferir inbox placement a partir de una respuesta `250`.

## Operación y cierre

Supervisar espacio SQLite, backup/restore, latencia DNS, TLS, cola, códigos 4xx/5xx y entrega de webhooks. No registrar cuerpos, secretos ni credenciales. Restringir el entorno y sus destinatarios a pruebas autorizadas.

La categoría de interoperabilidad pública se cierra con evidencia fechada de DNS, conectividad, STARTTLS y aceptación/rechazo entre MTAs. La categoría de entregabilidad real necesita además resultados de rebotes y recepción en buzones de prueba. Hasta entonces, ambas permanecen pendientes.
