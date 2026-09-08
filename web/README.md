# Verificador web del recuento v2

Página estática: arrastras el JSON del recuento y ves si cuadra.
Cero instalación. Corre en el navegador. No envía el fichero a nadie.

Código de este directorio. Destino público: este repo.
Página: `https://kvoice.org.es/verificar/recuento/`. Enlace + hash en
`kvoice.org.es/verificar` (esa página se mantiene para actas PDF;
esta no la sustituye).
SHA-256 de `verify.js`:
`baeaaa60874610ec6a62ae8e415e98527779420e1a7cd843e4b051fc2edf681a`.
Contrástalo con una copia que no sirva KVoice.

## Uso

```bash
npm install
npm test
npm run build
```

Abre `dist/index.html` (también vale servir `dist/` por HTTP).
Suelta un `tally-v2.json` que cumpla `../TALLY_V2_BUNDLE.md`.

## Qué usa

`@noble/curves` + `@noble/hashes`, las mismas librerías contrastadas
T-02a con libsodium en la app. No importa `kvoice_api` ni el JS de la
app: es una segunda implementación de la spec.

## Tests

`npm test` genera un bundle honesto 2-de-3 (DKG Feldman + 3 papeletas
CDS/suma + 2 parciales Chaum-Pedersen) y comprueba:

- recuento A=2, B=1, C=0
- recuento inflado → NO
- `d` de un parcial alterado → NO
- firma Ed25519 de otro custodio → NO
- urna vacía → NO

El happy path criptográfico **no** usa el Python de `tally_v2.py`.

## Qué no hace

No verifica recibos ni manifests (sigue siendo la CLI / `/verificar`).
No hay EXE. El Python CR-04 del recuento está en `../tally_v2.py`
(`cffi`+libsodium).
Página: `https://kvoice.org.es/verificar/recuento/`.
SHA-256 de `verify.js`:
`baeaaa60874610ec6a62ae8e415e98527779420e1a7cd843e4b051fc2edf681a`.
Contrástalo con una copia que no sirva KVoice.
