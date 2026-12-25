# kvoice-verify — Verificador independiente de KVoice

Comprueba que un recibo de voto es auténtico y que quedó incluido en un
lote anclado en Telos, y que un manifest electoral multi-firma es el que
se ancló antes de abrir la votación — **sin tener que fiarte de KVoice**.

Este repositorio se publica separado del sistema a propósito: un
verificador que se descarga del mismo sitio que el software verificado
pierde parte de su valor. Licencia MIT.

¿Eres custodio de una votación secreta? Tu programa está en
[`custodian/`](custodian/).

## Por qué existe

KVoice firma un recibo por cada voto, agrupa los commitments en un árbol
Merkle y ancla la raíz en la cadena. Hasta ahora, la única forma de
comprobar todo eso era **preguntarle a KVoice**: el fichero que exporta la
app dice literalmente «haz POST a `/v1/verify/receipt`».

Eso es circular. Si el operador miente, también miente el endpoint con el
que lo compruebas. Este programa rompe el círculo.

## Qué comprueba, y de quién se fía en cada paso

| Paso | Qué verifica | Fuente de verdad | ¿Puede KVoice mentir? |
|------|--------------|------------------|------------------------|
| 1. Firma | Ed25519 sobre el JSON canónico | `trusted_keys.json`, en tu disco | **No** |
| 2. Merkle | La raíz se reconstruye desde tu commitment | recalculado aquí | **No** (*) |
| 3. Cadena | La raíz está en la tabla `anchors` | nodo público de Telos | **No** |
| 4. Irreversible | El bloque ya no puede revertirse | nodo público de Telos | **No** |

(*) La prueba la sirve KVoice, pero es autoverificable: si la manipula, la
raíz que sale no coincide con la que está en la cadena.

### Manifests electorales

El mismo programa verifica el **manifest** de una votación: el documento
que fija preguntas, censo declarado, custodios, umbral k-de-n y
commitments de las shares **antes de abrirse**, firmado por servidor +
organizador + N custodios y anclado en Telos (`batch_index = 0`).

| Paso | Qué verifica | Fuente de verdad | ¿Puede KVoice mentir? |
|------|--------------|------------------|------------------------|
| 1. Hash | SHA-256 del JSON canónico del contenido | recalculado aquí | **No** |
| 2. Firma servidor | Ed25519 sobre los bytes del hash | `trusted_keys.json` | **No** |
| 3. Firmas custodios | umbral n completo, claves distintas | claves **dentro** del contenido anclado | **No** (*) |
| 4. Firma organizador | Ed25519 sobre el hash | clave **dentro** del contenido anclado | **No** (*) (**) |
| 5. Cadena | el hash está en `anchors`, batch 0 | nodo público de Telos | **No** |
| 6. Irreversible | `anchored_at` ≤ último bloque irreversible | nodo público de Telos | **No** |

(*) Las pubkeys Ed25519 de custodios y organizador forman parte del
contenido cuyo hash está en la cadena: sustituir una clave cambia el hash
y el paso 5 falla. Lo que **no** dice la cadena es quién es cada uno en el
mundo real: eso es una relación off-chain.

(**) El bloque `organizer` del payload existe desde la migración 0055 del
backend. En manifests anteriores la firma del organizador solo puede
verificarse con la clave que declara el propio documento (consistencia
interna, no identidad) y el informe lo dice tal cual.

**La pieza clave es `trusted_keys.json`.** El verificador usa la clave de
ese fichero, **nunca** la que viene dentro del recibo ni la que sirve la
API. Si no coinciden, falla y te dice por qué. Contrasta esa clave con la
que publica el operador (`docs/ACTA_PUBLIC_KEYS.md` en el repositorio de
KVoice) y, mejor, con una fuente que KVoice no controle.

## Qué NO demuestra

Conviene ser exacto, porque es fácil vender esto de más:

- **No** demuestra que el censo fuese legítimo.
- **No** demuestra que se contaran *todos* los votos. Prueba que **tu**
  recibo está incluido, no que el conjunto esté completo.
- **No** demuestra que el recuento corresponda a los votos cifrados
  **si solo verificas un recibo.** El recuento v2 (`tally-v2`) sí
  comprueba que los counts salen de las papeletas y de k descifrados
  parciales; eso es otra herramienta (`web/` o `tally_v2.py`), no
  este flujo de recibo.
- En manifests: **no** demuestra la identidad real de organizador y
  custodios, solo que las claves comprometidas en el contenido anclado
  firmaron ese contenido exacto.

Es decir: **verificabilidad individual, no universal.**

## Uso

```bash
pip install -r requirements.txt

python kvoice_verify.py recibo.json
python kvoice_verify.py manifest.json
python kvoice_verify.py documento.json --offline # sin red (firmas y hash)
python kvoice_verify.py documento.json --json    # para automatizar
python kvoice_verify.py tally-v2.json            # recuento elgamal-ristretto-v1
```

Recuento v2 en el navegador (cero instalación, el JSON no se envía):
`https://kvoice.org.es/verificar/recuento/`. SHA-256 de `verify.js`:
`488e152c8724bcd6c71845cd50578c3dba838f97baec39ee04a623f12d80dfce`.
Actas PDF: `https://kvoice.org.es/verificar` (esa página no se sustituye).

El tipo de documento se detecta solo:

- `recibo.json` es el fichero que descarga la app desde el detalle de la
  votación. También acepta un objeto `signed_receipt` suelto.
- `manifest.json` es la respuesta de `GET /v1/votings/{id}/manifest`
  (requiere sesión con acceso a la votación) o su campo `manifest_full`
  suelto. La verificación del manifest no necesita la API de KVoice para
  nada: con el fichero y un nodo de Telos basta.

Opciones útiles:

```bash
--telos-node https://otro-nodo.telos.net   # usa un nodo que no controlemos
--keys mis_claves.json                     # tu propia raíz de confianza
--api-url https://api.kvoice.org.es/v1     # otra instancia
```

Códigos de salida: `0` todo correcto, `1` alguna comprobación falla,
`2` error de uso o de red.

> **Usa un nodo Telos que no controle KVoice.** El valor por defecto
> (`mainnet.telos.net`) es un nodo público de terceros, pero si vas a
> apoyar una reclamación en esto, elige tú el nodo. Es una línea de
> comando y elimina una suposición.

## Estado actual

La API pública es **`https://api.kvoice.org.es/v1`** (publicada el
12/08/2026 vía túnel Cloudflare; si el DNS aún no resuelve para ti, la
delegación de nameservers sigue propagando). El paso 1 (la firma)
funciona siempre sin red, con `--offline`.

## Diseño

- Recibos y manifests: **un solo fichero** (`kvoice_verify.py`) y
  **PyNaCl** (Ed25519). HTTP, JSON y SHA-256 salen de la librería
  estándar. Recuento v2: `cffi` + libsodium del sistema (`ristretto.py`).
  Un verificador con veinte dependencias es un verificador que nadie
  audita.
- **Sin estado, sin configuración oculta.** Todo lo que determina el
  resultado está en el fichero de claves o en la línea de comandos.
- **Pensado para extraerse a su propio repositorio.** No importa nada de
  `kvoice_api`: reimplementa la canonicalización y el árbol Merkle a
  propósito, para que un fallo del backend no se propague al verificador.

### Detalles que hay que replicar exactamente

Si cambias el backend, esto tiene que cambiar a la vez o nada verificará:

- **JSON canónico**: `sort_keys=True`, separadores `(",", ":")`,
  `ensure_ascii=False`, UTF-8.
- **Hoja Merkle**: `SHA256(0x00 || commitment)`.
- **Nodo interno**: `SHA256(0x01 || izq || der)`. Los prefijos distintos
  evitan que un nodo interno se haga pasar por hoja.
- **Nivel impar**: se duplica el último nodo (convención Bitcoin).
- **Recibo**: la firma cubre el **JSON canónico directamente**.
- **Acta**: la firma cubre el **SHA-256** del JSON canónico. *No es lo
  mismo que el recibo*, y confundirlos es el error más fácil de cometer.
- **Manifest**: JSON canónico con `ensure_ascii=True` (¡al contrario que
  el recibo!) y las firmas cubren los **32 bytes del hash**, no el JSON.
  El hash nunca se toma del documento: se recalcula siempre del contenido.
- **Anclaje del manifest**: `batch_index = 0` reservado en el contrato
  `kvoiceanchor`, `leaf_count = 1`. La irreversibilidad se decide
  comparando el `anchored_at` on-chain de la fila (timestamp del bloque
  que la escribió) con el timestamp del último bloque irreversible.

Los tests replican el algoritmo del backend y comparan resultados, así que
una divergencia sale como fallo en vez de como misterio.

## Tests

```bash
pip install pytest
python -m pytest tests/ -q
```

Además de los casos válidos, los tests cubren el rechazo de: payload
alterado, firma con un bit cambiado, firma de otra clave, pubkey declarada
distinta de la anclada, `kid` desconocido, recibo sin firmar, `typ` de otro
dominio, campo inyectado en el payload, raíz que no cuadra, hermano Merkle
manipulado, lados L/R invertidos, prueba de otro commitment, nodo de otra
cadena, raíz distinta en la cadena, lote ausente, backend `local`,
`leaf_count` incoherente y anclaje aún reversible. Para manifests:
contenido alterado tras firmar, hash declarado falso, envoltorio
divergente, firma sobre el mensaje equivocado (JSON en vez del hash),
clave de custodio ajena al manifest, firma de custodio duplicada, umbral
incompleto, organizador ausente, firmas de custodio en votaciones sin
custodios, hash ausente del batch 0 y anclaje aún reversible. Para la
clave anclada del organizador (0055): firma de impostor, pubkey declarada
distinta de la anclada, clave sustituida en el payload (rompe el hash),
bloque `organizer` corrupto sin downgrade al régimen legacy y clave
anclada sin firma.

Un verificador solo probado con entradas válidas no sirve: lo único que
importa es que diga **no** cuando toca.
