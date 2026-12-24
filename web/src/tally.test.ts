/**
 * Tests del verificador web: fail-closed, Lagrange/BSGS, happy path 2-de-3
 * y rechazo adversarial (recuento inflado, parcial falso, firma ajena).
 */
import { createHash } from 'node:crypto';

import { CHAIN_ID, readChain, type Post } from './chain';
import { G, canonicalizeAscii, decodeDlog, lagrangeCoefficient } from './crypto';
import { OPT_A, makeHonestBundle, publicClone } from './fixture';
import { recoverEos } from './seal';
import { isTallyV2Document, verifyTallyV2 } from './tally';

function assert(cond: unknown, msg: string): void {
  if (!cond) throw new Error(msg);
}

function assertEq<T>(got: T, want: T, msg: string): void {
  if (got !== want) throw new Error(`${msg}: got ${String(got)}, want ${String(want)}`);
}

function failed(report: { checks: Array<{ name: string; ok: boolean }> }, name?: string): boolean {
  if (report.checks.every((c) => c.ok)) return false;
  if (!name) return true;
  return report.checks.some((c) => c.name === name && !c.ok);
}

assert(!isTallyV2Document(null), 'null no es tally-v2');
assert(!isTallyV2Document({}), 'objeto vacío no es tally-v2');
assert(
  isTallyV2Document({ document_type: 'tally-v2' }),
  'document_type tally-v2 debe detectarse',
);

const empty = verifyTallyV2({ document_type: 'tally-v2' });
assert(!empty.ok, 'bundle vacío no puede ser ok');
assert(failed(empty), 'debe haber al menos un check en rojo');

const wrongScheme = verifyTallyV2({
  document_type: 'tally-v2',
  scheme: 'sealedbox-v1',
  manifest_payload: { definition: { voting_id: 'x' } },
});
assert(!wrongScheme.ok, 'scheme ajeno debe fallar');

assertEq(lagrangeCoefficient([1, 2], 1), 2n, 'λ1 en 2-de-3');
const l = 2n ** 252n + 27742317777372353535851937790883648493n;
assertEq(lagrangeCoefficient([1, 2], 2), l - 1n, 'λ2 en 2-de-3 = -1');
assertEq(decodeDlog(G, 16), 1, 'dlog([1]G)=1');
assertEq(decodeDlog(G.multiply(3n), 16), 3, 'dlog([3]G)=3');

const canon = new TextDecoder().decode(
  canonicalizeAscii({ b: 'é', a: 1, z: [true, null] }),
);
assertEq(canon, '{"a":1,"b":"\\u00e9","z":[true,null]}', 'JSON canónico ensure_ascii');

const honest = makeHonestBundle();
assert(isTallyV2Document(honest), 'el fixture es tally-v2');
const happy = verifyTallyV2(honest);
if (!happy.ok) {
  throw new Error(
    `happy path falló: ${happy.checks.filter((c) => !c.ok).map((c) => `${c.name}: ${c.detail}`).join(' | ')}`,
  );
}
assertEq((happy.facts.option_counts as Record<string, number>)[OPT_A], 2, 'A=2');

const inflated = publicClone(honest);
(inflated.option_counts as Record<string, number>)[OPT_A] = 99;
assert(!verifyTallyV2(inflated).ok, 'recuento inflado debe fallar');

const badPartial = publicClone(honest);
const contribs = badPartial.contributions as Array<{
  partials: Array<{ d_hex: string }>;
}>;
contribs[0].partials[0].d_hex = '11'.repeat(32);
assert(!verifyTallyV2(badPartial).ok, 'parcial falso debe fallar');

const badSig = publicClone(honest);
const msgs = (badSig.transcript as { messages: Array<{ signature_b64: string }> }).messages;
msgs[0].signature_b64 = msgs[1].signature_b64;
assert(!verifyTallyV2(badSig).ok, 'firma ajena debe fallar');

const emptyUrn = publicClone(honest);
emptyUrn.ballots = [];
assert(!verifyTallyV2(emptyUrn).ok, 'urna vacía debe fallar');

const singleKey = publicClone(honest);
const singleClosure = singleKey.closure as { anchor_authority: { threshold: number; key_weights: number[] } };
singleClosure.anchor_authority = { threshold: 1, key_weights: [1] };
const singleReport = verifyTallyV2(singleKey);
if (!singleReport.ok) {
  throw new Error(
    `umbral 1 debe valer en votación normal: ${singleReport.checks
      .filter((c) => !c.ok)
      .map((c) => `${c.name}: ${c.detail}`)
      .join(' | ')}`,
  );
}

const pending = publicClone(honest);
const manifest = pending.manifest_payload as { definition: Record<string, unknown> };
manifest.definition.seal = { mode: 'dual', approver_account: 'cliente12345' };
(pending.closure as { seal: Record<string, unknown> }).seal = {
  mode: 'dual',
  status: 'pending',
  approver_account: 'cliente12345',
  fingerprint_hex: 'ab',
};
const pendingReport = verifyTallyV2(pending);
assert(!pendingReport.ok, 'elección pendiente no puede salir sellada');
assert(
  pendingReport.checks.some((c) => c.name === 'sello' && !c.ok && c.detail.includes('pendiente')),
  'el sello pendiente tiene que decirlo',
);

function packedOneAction(): string {
  const u64 = (value: bigint) => {
    const out = new Uint8Array(8);
    let n = value;
    for (let i = 0; i < 8; i++) {
      out[i] = Number(n & 255n);
      n >>= 8n;
    }
    return out;
  };
  const name = (text: string) => {
    const chars = '.12345abcdefghijklmnopqrstuvwxyz';
    let value = 0n;
    for (let i = 0; i < text.length && i < 12; i++) {
      value |= BigInt(chars.indexOf(text[i])) << BigInt(64 - 5 * (i + 1));
    }
    return u64(value);
  };
  const bytes = [
    ...new Uint8Array(10),
    0, 0, 0, 0, 1,
    ...name('icaronutriti'),
    ...name('recorddual'),
    2,
    ...name('icaronutriti'),
    ...name('anchor'),
    ...name('cliente12345'),
    ...name('active'),
    76,
    ...new Uint8Array(76),
    0,
  ];
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const unaligned = publicClone(honest);
(unaligned.manifest_payload as { definition: Record<string, unknown> }).definition.seal = {
  mode: 'dual',
  approver_account: 'cliente12345',
};
const votingHex = String(
  (unaligned.manifest_payload as { definition: { voting_id: string } }).definition.voting_id,
).replace(/-/g, '');
const electionHex = createHash('sha256').update(Buffer.from(votingHex, 'hex')).digest('hex');
(unaligned.closure as { seal: Record<string, unknown> }).seal = {
  mode: 'dual',
  status: 'sealed',
  approver_account: 'cliente12345',
  election_id_hex: electionHex,
  packed_trx_hex: packedOneAction(),
  signatures: ['SIG_K1_x', 'SIG_K1_y'],
  chain_id: 'ab'.repeat(32),
  account_keys: { icaronutriti: ['EOS1'], cliente12345: ['EOS2'] },
};
const unalignedReport = verifyTallyV2(unaligned);
const unalignedDetail = unalignedReport.checks.find((c) => c.name === 'sello')?.detail ?? '';
assert(!unalignedReport.ok, 'una transacción de una acción no sella');
assert(
  unalignedDetail.includes('dos anclajes'),
  `el parser tiene que leer la transacción: ${unalignedDetail}`,
);

// Vector generado con la firma K1 del servidor (`sign_digest_k1`).
assertEq(
  recoverEos(
    'SIG_K1_KgD2EK1JzF5T2DPSrsYqwBn4d9GJc5D7LSgnjaoW9mQ39Y3mkdZZaGSk3KrCzVgdn95yN1mxdFxPT8Y7fhAkcMDAQP2Jz1',
    Uint8Array.from(Buffer.from('b76d924d65430eebcc340e01a9aef3ca07485cefda0dd60ed7230b3ee7b6c9cf', 'hex')),
  ),
  'EOS5bC74UZRXfJk9oFrmgMWJc5DQmcjJUA7VtMMWbFibbVBPQssHM',
  'la clave de una firma de Telos se recupera igual que en el servidor',
);

// ---------------------------------------------------------------- Telos
// La API no manda `anchor_authority`: sin preguntar a la cadena, la página
// decía «NO cuadra» en todas las votaciones reales.
const fromApi = (): Record<string, unknown> => {
  const doc = publicClone(honest) as unknown as Record<string, unknown>;
  const closure = doc.closure as Record<string, unknown>;
  delete closure.anchor_authority;
  closure.vote_batch_index = 40;
  closure.issuance_batch_index = 41;
  return doc;
};
const node = (doc: Record<string, unknown>, chainId = CHAIN_ID): Post => {
  const closure = { ...(doc.closure as Record<string, unknown>) };
  return async (path, body) => {
    if (path.endsWith('get_info')) return { chain_id: chainId };
    if (path.endsWith('get_account')) {
      return {
        permissions: [
          { perm_name: 'anchor', required_auth: { threshold: 1, keys: [{ key: 'EOS1', weight: 1 }] } },
        ],
      };
    }
    const batch = (body as { lower_bound: string }).lower_bound;
    return {
      rows: [
        {
          merkle_root:
            batch === '40' ? closure.anchored_vote_root_hex : closure.anchored_issuance_root_hex,
        },
      ],
    };
  };
};

const real = fromApi();
assert((await readChain(real, node(real))).every((c) => c.ok), 'las raíces están en Telos');
assert(verifyTallyV2(real).ok, 'una votación real tiene que cuadrar');

const lying = fromApi();
const lyingNode = node(lying);
(lying.closure as Record<string, unknown>).anchored_vote_root_hex = '22'.repeat(32);
assert(failed({ checks: await readChain(lying, lyingNode) }, 'anclaje'), 'raíz no anclada');

const otherChain = fromApi();
assert(
  failed({ checks: await readChain(otherChain, node(otherChain, '00')) }, 'anclaje'),
  'otra cadena no vale',
);

const offline = fromApi();
const noNetwork: Post = async () => {
  throw new Error('sin red');
};
assert(failed({ checks: await readChain(offline, noNetwork) }, 'anclaje'), 'sin red no se aprueba');

console.log('tally.test.ts: ok');
