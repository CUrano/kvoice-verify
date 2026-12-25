# Bundle `tally-v2` — especificación pública

Formato del JSON que un tercero usa para comprobar un recuento
`elgamal-ristretto-v1` **sin fiarse de KVoice**.

Esta spec es el contrato. Implementaciones en este árbol: verificador
web (`verifier/web/`, `@noble/curves`) y CLI Python CR-04
(`tally_v2.py` + `ristretto.py`, `cffi`+libsodium). Un tercero puede
escribir la suya.

Esquema: `elgamal-ristretto-v1`. Documento: `document_type = "tally-v2"`.

## Qué demuestra y qué no

Demuestra: el recuento declarado se obtiene de las papeletas del bundle
y de k descifrados parciales cuyas pruebas Chaum-Pedersen verifican
contra las verification keys ancladas en el manifest. También demuestra
que esas papeletas son exactamente las del árbol de votos anclado, que
cada emisión anclada lleva una firma Ed25519 de una clave del censo
firmado, que hay una emisión por persona y que no hay más papeletas
activas que emisiones.

No demuestra: la identidad civil de quien tiene esa clave, ni que los
custodios leyeron el censo antes de firmarlo.

## Documento raíz

```json
{
  "document_type": "tally-v2",
  "scheme": "elgamal-ristretto-v1",
  "manifest_payload": { "...": "contenido canónico del manifest" },
  "manifest_hash_hex": "64 hex opcional; SHA-256 del JSON canónico del payload",
  "transcript": { "messages": [ "..." ] },
  "ballots": [ { "payload_hex": "..." } ],
  "aggregate_hash_hex": "64 hex",
  "contributions": [ "..." ],
  "option_counts": { "<option_id>": 0 }
}
```

Detección: `document_type == "tally-v2"`, o `scheme == elgamal-ristretto-v1`
con `ballots` y `contributions`, o la terna `transcript` + `ballots` +
`contributions`.

JSON canónico del manifest (si hay `manifest_hash_hex`):
`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=True`, UTF-8.
**No** es el mismo canónico que el del recibo (`ensure_ascii=False`).

## Manifest (`manifest_payload`)

Campos que el verificador exige:

- `definition.voting_id` (string).
- `definition.questions[]` con `id`, `position`, `voting_type`
  (`single_choice` | `multi_choice`), `max_selections` opcional,
  `options[]` con `id` y `position`. Orden canónico de opciones:
  `position` ASC, `id` ASC.
- `crypto.algorithm` = `elgamal-ristretto-v1`.
- `crypto.session_pubkey_hex` (32 B, election_pk).
- `crypto.threshold_k`, `crypto.threshold_n`.
- `crypto.custodians[]`: `holder_index` 1..n sin huecos,
  `ed25519_pubkey_hex` (32 B).
- `crypto.dkg.ceremony_id`, `transcript_root_hex` (32 B),
  `verification_keys` mapa `"1"`..`"n"` → 32 B hex.

Si no hay `questions`, se admite una pregunta implícita con
`definition.options` y `definition.voting_type`.

## Transcript DKG

`transcript.messages[]`, en orden de `seq`:

| Campo | Contenido |
|-------|-----------|
| `kind` | Para recomputar pk/vk basta `round3_feldman`. Otros kinds se firman igual. |
| `sender` | índice 1..n, debe estar en el roster |
| `body_b64` | base64url (sin padding) |
| `signature_b64` | Ed25519 sobre el payload de abajo |
| `digest_hex` | opcional; SHA-256(payload ‖ LP(firma)) |

Payload firmado:

```
KVOICE_DKG_MSG_V1
‖ LP(ceremony_id UTF-8)
‖ LP(voting_id UTF-8)
‖ LP(kind UTF-8)
‖ LP(sender uint32-LE)
‖ LP(body)
```

`LP(x) = uint32-LE(len(x)) ‖ x`.

Root: `acc = 32×0x00`; para cada digest en orden,
`acc = SHA-256(acc ‖ digest)`. Debe coincidir con
`crypto.dkg.transcript_root_hex`.

Cuerpo `round3_feldman`: k puntos Ristretto de 32 B, cada uno
length-prefixed (`LP`). `pk = Σ Aᵢ₀`. `vk_m` = evaluación Feldman en
el índice m sobre todos los dealers. Deben coincidir con
`session_pubkey_hex` y `verification_keys`.

## Papeletas

`ballots[].payload_hex`. Wire (byte 0 = `0x03`), little-endian:

```
0x03 | num_questions(1B)
por pregunta, índices estrictamente crecientes, cobertura total:
  question_index(1B) | num_options(1B)
  num_options × 64 B   ciphertext (A‖B)
  num_options × 224 B  CDS 0∨1
  2 B                  longitud de SumRangeProof
  variable             SumRangeProof
```

Techos: 10 preguntas, 32 opciones, 65536 bytes. Sin bytes sobrantes.

Fiat-Shamir: challenge = `reduce(SHA-512(domain ‖ LP(parte)…)) mod l`.

- CDS bit: dominio `KVOICE_CDS_BIT_V1`.
- Suma: dominio `KVOICE_SUM_RANGE_V1`.
- Transcript base de la pregunta: voting_id, question_id, min, max,
  allow_blank, pk, G, nº de ciphertexts, cada ciphertext. El CDS de la
  opción i añade `LP(uint32-LE(i))`.

`single_choice` ⇒ min=max=1. `multi_choice` ⇒ min=1,
max=`min(max_selections, n)`. `allow_blank=false`.

## Agregados

Suma homomórfica por (pregunta, opción) en el orden canónico del
manifest. Hash de urna:

```
SHA-256(
  "kvoice-tally2-aggregate-v1"
  ‖ voting_id UTF-8          ← sin LP
  ‖ ballots uint64-LE        ← sin LP
  ‖ para cada entrada: LP(question_id) ‖ LP(option_id) ‖ LP(A‖B)
)
```

Si el bundle declara `aggregate_hash_hex`, debe coincidir.

## Contribuciones (descifrados parciales)

Cada elemento de `contributions`:

```json
{
  "holder_index": 1,
  "aggregate_hash_hex": "64 hex, liga a ESTA urna",
  "partials": [
    {
      "question_id": "...",
      "option_id": "...",
      "d_hex": "64 hex",
      "proof_hex": "192 hex"
    }
  ]
}
```

Cobertura exacta de todos los agregados, all-or-nothing. Índice sin
duplicar y con vk en el manifest. Chaum-Pedersen contra
`(G, A, vk, d)` con dominio `KVOICE_PARTIAL_DEC_V1` y contexto:

```
LP(voting_id) ‖ LP(question_id) ‖ LP(index uint32-LE) ‖ LP(A‖B)
```

Hacen falta ≥ k contribuciones válidas.

## Cierre (`closure`)

Obligatorio. Un bundle sin este bloque falla. No hay modo de
compatibilidad.

```json
{
  "census": {
    "people": [{ "user_id": "uuid", "ed25519_pubkey_hex": "64 hex" }]
  },
  "issuances": [
    {
      "user_id": "uuid",
      "ed25519_pubkey_hex": "64 hex",
      "blinded_hex": "512 hex",
      "blinded_sha256_hex": "64 hex",
      "signature_hex": "128 hex"
    }
  ],
  "anchored_vote_root_hex": "64 hex",
  "anchored_issuance_root_hex": "64 hex",
  "vote_leaf_count": 0,
  "issuance_leaf_count": 0,
  "anchor_authority": { "threshold": 2, "key_weights": [1, 1] }
}
```

Cada papeleta trae además `signature_hex` (firma Chaum, 256 bytes).
La huella se recomputa como el depósito:
`SHA-256("kvoice-commitment-v1" ‖ voting_id ‖ ciphertext ‖ jti)`,
con `jti = UUIDv5(NAMESPACE_OID, "kvoice-chaum-jti-v1:" + hex(firma ‖ ciphertext))`.
La hoja es `SHA-256(0x00 ‖ huella)` y el árbol duplica el último nodo
si el nivel es impar. Esa raíz tiene que ser `anchored_vote_root_hex`.

La firma del votante cubre
`kvoice-voter-blind-v1 ‖ voting_id ‖ mensaje_cegado`.
La clave tiene que estar en el censo. La hoja de emisión es
`SHA-256(0x00 ‖ "kvoice-issuance-leaf-v1" ‖ voting_id ‖ user_id ‖ pubkey ‖ sha256(m') ‖ firma)`.
El árbol de emisiones se ordena por `user_id`.

La raíz del censo, si el manifiesto la trae, es
`SHA-256` de las hojas ordenadas
`SHA-256("kvoice-census-leaf-v2" ‖ user_id ‖ pubkey)`.

La API no manda `anchor_authority`: lo pone el verificador con lo que
diga Telos (`get_account` del permiso `anchor`), igual que comprueba que
las dos raíces están en la tabla `anchors` del contrato. Lo hacen el CLI
en línea y la página web. En una votación normal basta el sello de
KVoice (umbral 1); una elección necesita además la firma del aprobador.
Con `--offline` el CLI usa el bloque del fichero, así que esa pasada no
prueba el anclaje.

Puede haber menos papeletas que emisiones. No puede haber más.

## Recuento

`option_counts`: mapa `option_id → entero`. El verificador combina k
parciales con Lagrange, resta `[s]G = B − Σ λᵢ dᵢ` y resuelve el
dlog con BSGS acotado por el número de papeletas del bundle. Si el
mapa no coincide byte a byte (claves y valores), falla.

## Constantes

| Nombre | Valor |
|--------|--------|
| Curva | ristretto255, RFC 9496 |
| Orden l | 2²⁵² + 27742317777372353535851937790883648493 |
| Punto | 32 B canónicos |
| Ciphertext | 64 B (A‖B) |
| CDS bit | 224 B |
| Chaum-Pedersen | 96 B |
| Escalares | 32 B little-endian, canónicos `< l` |

## Implementaciones

1. Verificador web (`web/`, `@noble/curves`, T-02a). El recuento se
   rehace en el navegador; el anclaje se pregunta a un nodo de Telos.
   Página: `https://kvoice.org.es/verificar/recuento/`.
   El SHA-256 de `dist/verify.js` cambia al recompilar este árbol.
   El hash publicado antes del cierre de la urna ya no corresponde.
2. CLI Python CR-04: `tally_v2.py` + `ristretto.py` (`cffi`+libsodium).
