/**
 * Tests del verificador web: fail-closed, Lagrange/BSGS, happy path 2-de-3
 * y rechazo adversarial (recuento inflado, parcial falso, firma ajena).
 */
import { G, canonicalizeAscii, decodeDlog, lagrangeCoefficient } from './crypto';
import { OPT_A, makeHonestBundle, publicClone } from './fixture';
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

console.log('tally.test.ts: ok');
