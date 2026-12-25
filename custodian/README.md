# Programa de los custodios

Es para quien ha recibido un enlace de custodio
(`https://…/custodio/XXXX`) de una **votación secreta** de KVoice.

Entre todos los custodios se crea la clave que cierra las papeletas. Cada
uno guarda una parte y ninguna persona, tampoco KVoice, puede abrir los
votos por su cuenta. Por eso esta parte no se hace en la web: se hace con
este programa, en tu ordenador, y se descarga de aquí y no del servidor
de KVoice.

## Qué necesitas

- Un ordenador con Windows, macOS o Linux. En el móvil no funciona.
- [Node.js](https://nodejs.org/) 22 o posterior.
- El fichero de clave (`.json`) que descargaste al aceptar la invitación,
  y su contraseña.
- El final de tu enlace: en `https://…/custodio/XXXX`, es `XXXX`.

## Paso 1. Descargar y comprobar

Descarga `custodian-cli.mjs` de esta carpeta y ponlo junto a tu fichero de
clave. Comprueba que no lo ha cambiado nadie:

- Windows (PowerShell): `Get-FileHash custodian-cli.mjs`
- macOS: `shasum -a 256 custodian-cli.mjs`
- Linux: `sha256sum custodian-cli.mjs`

Tiene que salir:

```
8ca5c391426b54cd6d8e0135e479626d511b8b7e80a000e7c52aa47d06e72a1d
```

## Paso 2. Antes de abrir la votación

```bash
node custodian-cli.mjs run --token XXXX --keyfile mi-clave.json
```

El programa crea tu parte de la clave, espera a los demás custodios,
comprueba la ficha de la votación (preguntas, opciones, número de votantes
y fechas), te la enseña y, si la aceptas, la firma. Déjalo abierto hasta
que termine. Si se cierra, lánzalo otra vez y sigue donde estaba.

Hay una espera obligatoria de una hora a mitad del proceso, para que
cualquier custodio pueda protestar si algo no cuadra. La ficha solo se
puede firmar cuando los votantes han registrado su clave o el organizador
ha cerrado la lista.

Tu parte de la clave se guarda cifrada en la carpeta `.kvoice-custodian`
de tu usuario. **No borres esa carpeta ni el fichero de clave hasta que se
publique el resultado**: sin ellos no puedes ayudar a abrir los votos.

## Paso 3. Cuando se cierre la votación

```bash
node custodian-cli.mjs tally --token XXXX --keyfile mi-clave.json
```

Con esto entregas tu parte para contar los votos. No hace falta que lo
hagan todos: basta con el mínimo de custodios que fijó el organizador.

## Ver el código

El código fuente está en el repositorio privado de KVoice
(`app/scripts/custodian-cli.ts`). Este fichero es el resultado de
empaquetarlo sin minimizar, así que se puede leer. Se construye con
Node 22.23.4, esbuild 0.28.1, @noble/curves y @noble/hashes 2.3.0 y
libsodium-wrappers-sumo 0.8.4.
