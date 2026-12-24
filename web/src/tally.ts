/**
 * Verificación independiente del recuento elgamal-ristretto-v1 (P1-01 v2).
 *
 * Recibe un bundle JSON (manifest + transcript DKG + papeletas +
 * contribuciones + recuento declarado) y comprueba, fail-closed:
 *
 *   1. Manifest declara elgamal-ristretto-v1 y ancla transcript_root + vk + pk.
 *   2. Cada mensaje del transcript lleva firma Ed25519 contra el roster anclado.
 *   3. Feldman de ronda 3 recomputan pk y vk = manifest.
 *   4. Cada papeleta verifica CDS 0∨1 + suma contra esa pk.
 *   5. Agregados homomórficos se recomputan; su hash liga a los parciales.
 *   6. Cada descifrado parcial verifica Chaum-Pedersen contra la vk Feldman.
 *   7. Lagrange + BSGS reproduce el recuento declarado, acotado por nº de papeletas.
 *
 * No demuestra: censo legítimo, identidad real de custodios, ni que no se
 * excluyeran papeletas que nunca llegaron a esta urna.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { verifyClosure } from './closure';
import { verifySeal } from './seal';

import {
  SCHEME_ID,
  CryptoError,
  type AggregateEntry,
  type Ciphertext,
  type ParsedQuestion,
  type PartialDecryption,
  type QuestionContext,
  type QuestionSpec,
  addCiphertexts,
  aggregatePublicKey,
  b64uDecode,
  bytesToHex,
  canonicalizeAscii,
  combinePartialDecryptions,
  decodeRound3Feldman,
  deserializeDlogEqualityProof,
  dkgMessageDigest,
  dkgMessagePayload,
  equalBytes,
  hashAggregates,
  hexToBytes,
  partialDecryptionContext,
  transcriptRoot,
  verificationKey,
  verifyBallot,
  verifyEd25519,
  verifyPartialDecryption,
} from './crypto';

function sha256Of(bytes: Uint8Array): Uint8Array {
  return sha256(bytes);
}

export interface Check {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
  readonly trust?: string;
}

export interface Report {
  readonly checks: Check[];
  readonly facts: Record<string, unknown>;
  get ok(): boolean;
}

class MutableReport implements Report {
  readonly checks: Check[] = [];
  readonly facts: Record<string, unknown> = {};
  get ok(): boolean {
    return this.checks.length > 0 && this.checks.every((c) => c.ok);
  }
  add(name: string, ok: boolean, detail: string, trust?: string): boolean {
    this.checks.push({ name, ok, detail, trust });
    return ok;
  }
}

export class TallyV2Error extends Error {}

function requireDict(obj: unknown, name: string): Record<string, unknown> {
  if (obj === null || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TallyV2Error(`${name} debe ser un objeto JSON`);
  }
  return obj as Record<string, unknown>;
}

function requireList(obj: unknown, name: string): unknown[] {
  if (!Array.isArray(obj)) throw new TallyV2Error(`${name} debe ser una lista`);
  return obj;
}

function hex(name: string, value: unknown, size?: number): Uint8Array {
  if (typeof value !== 'string') throw new TallyV2Error(`${name} debe ser hex`);
  try {
    return hexToBytes(value, size);
  } catch (exc) {
    throw new TallyV2Error(`${name}: ${(exc as Error).message}`);
  }
}

export function isTallyV2Document(doc: unknown): boolean {
  if (doc === null || typeof doc !== 'object' || Array.isArray(doc)) return false;
  const d = doc as Record<string, unknown>;
  if (d.document_type === 'tally-v2') return true;
  if (d.scheme === SCHEME_ID && 'contributions' in d && 'ballots' in d) return true;
  return 'transcript' in d && 'contributions' in d && 'ballots' in d;
}

function contextFrom(
  votingId: string,
  questionId: string,
  votingType: string,
  maxSelections: number | null,
  nOpts: number,
): QuestionContext {
  let lo: number;
  let hi: number;
  if (votingType === 'single_choice') {
    lo = 1;
    hi = 1;
  } else if (votingType === 'multi_choice') {
    lo = 1;
    hi = Math.min(maxSelections ?? nOpts, nOpts);
  } else {
    throw new TallyV2Error(`voting_type ${votingType} no soportado en ${SCHEME_ID}`);
  }
  return {
    votingId,
    questionId,
    minSelections: lo,
    maxSelections: hi,
    allowBlank: false,
  };
}

function sortedOpts(opts: unknown[]): Record<string, unknown>[] {
  const parsed: Record<string, unknown>[] = [];
  for (const o of opts) {
    if (o === null || typeof o !== 'object' || !('id' in o)) {
      throw new TallyV2Error('opción del manifest sin id');
    }
    parsed.push(o as Record<string, unknown>);
  }
  return parsed.sort((a, b) => {
    const pa = Number(a.position ?? 0);
    const pb = Number(b.position ?? 0);
    if (pa !== pb) return pa - pb;
    return String(a.id).localeCompare(String(b.id));
  });
}

export function specsFromManifest(payload: Record<string, unknown>): {
  votingId: string;
  specs: QuestionSpec[];
} {
  const definition = requireDict(payload.definition, 'definition');
  const votingId = definition.voting_id;
  if (typeof votingId !== 'string' || !votingId) {
    throw new TallyV2Error('definition.voting_id ausente');
  }
  const questions = definition.questions ?? [];
  if (!Array.isArray(questions)) throw new TallyV2Error('definition.questions debe ser una lista');
  const loose = definition.options ?? [];
  if (!Array.isArray(loose)) throw new TallyV2Error('definition.options debe ser una lista');

  if (questions.length === 0) {
    if (loose.length === 0) throw new TallyV2Error('el manifest no declara opciones');
    const opts = sortedOpts(loose);
    const vtype = String(definition.voting_type ?? 'single_choice');
    return {
      votingId,
      specs: [
        {
          context: contextFrom(votingId, votingId, vtype, null, opts.length),
          optionIds: opts.map((o) => String(o.id)),
        },
      ],
    };
  }

  const ordered = [...questions].sort(
    (a, b) => Number((a as Record<string, unknown>).position ?? 0) - Number((b as Record<string, unknown>).position ?? 0),
  );
  const specs: QuestionSpec[] = [];
  for (const qRaw of ordered) {
    if (qRaw === null || typeof qRaw !== 'object' || !('id' in qRaw)) {
      throw new TallyV2Error('pregunta del manifest sin id');
    }
    const q = qRaw as Record<string, unknown>;
    const qOpts = sortedOpts(Array.isArray(q.options) ? q.options : []);
    if (qOpts.length === 0) throw new TallyV2Error(`la pregunta ${q.id} no tiene opciones`);
    const vtype = String(q.voting_type ?? 'single_choice');
    const maxSel = q.max_selections;
    specs.push({
      context: contextFrom(
        votingId,
        String(q.id),
        vtype,
        maxSel === null || maxSel === undefined ? null : Number(maxSel),
        qOpts.length,
      ),
      optionIds: qOpts.map((o) => String(o.id)),
    });
  }
  return { votingId, specs };
}

function extractCrypto(payload: Record<string, unknown>): Record<string, unknown> {
  const crypto = requireDict(payload.crypto ?? payload.crypto_params, 'crypto');
  if (crypto.algorithm !== SCHEME_ID) {
    throw new TallyV2Error(
      `el verificador v2 solo aplica a ${SCHEME_ID}, el manifest declara ${JSON.stringify(crypto.algorithm)}`,
    );
  }
  const dkg = requireDict(crypto.dkg, 'crypto.dkg');
  return { ...crypto, dkg };
}

function verifyTranscript(
  bundle: Record<string, unknown>,
  crypto: Record<string, unknown>,
  votingId: string,
  report: MutableReport,
): { pk: Uint8Array; vks: Map<number, Uint8Array> } | null {
  const dkg = requireDict(crypto.dkg, 'crypto.dkg');
  const expectedRoot = hex('transcript_root_hex', dkg.transcript_root_hex, 32);
  const ceremonyId = dkg.ceremony_id;
  if (typeof ceremonyId !== 'string' || !ceremonyId) {
    report.add('transcript', false, 'crypto.dkg.ceremony_id ausente');
    return null;
  }
  const transcript = requireDict(bundle.transcript, 'transcript');
  const messages = requireList(transcript.messages, 'transcript.messages');
  const roster = requireList(crypto.custodians, 'crypto.custodians');
  const byIndex = new Map<number, Uint8Array>();
  for (const entryRaw of roster) {
    if (entryRaw === null || typeof entryRaw !== 'object') {
      report.add('transcript', false, 'custodio del manifest malformado');
      return null;
    }
    const entry = entryRaw as Record<string, unknown>;
    const idx = Number(entry.holder_index);
    const pkHex = entry.ed25519_pubkey_hex;
    if (!pkHex) {
      report.add('transcript', false, `custodio ${idx} sin ed25519_pubkey_hex anclada`);
      return null;
    }
    byIndex.set(idx, hex(`custodio[${idx}].ed25519`, pkHex, 32));
  }
  const k = Number(crypto.threshold_k);
  const n = Number(crypto.threshold_n);
  const expectedIdx = Array.from({ length: n }, (_, i) => i + 1);
  if ([...byIndex.keys()].sort((a, b) => a - b).join(',') !== expectedIdx.join(',')) {
    report.add('transcript', false, 'índices de custodios del manifest no son 1..n sin huecos');
    return null;
  }

  const digests: Uint8Array[] = [];
  const round3 = new Map<number, Uint8Array[]>();
  for (let i = 0; i < messages.length; i++) {
    const msg = requireDict(messages[i], `transcript.messages[${i}]`);
    const kind = String(msg.kind ?? '');
    const sender = Number(msg.sender);
    const body = b64uDecode(String(msg.body_b64));
    const signature = b64uDecode(String(msg.signature_b64));
    const pub = byIndex.get(sender);
    if (!pub) {
      report.add('transcript', false, `mensaje seq=${msg.seq} de emisor fuera del roster`);
      return null;
    }
    const payload = dkgMessagePayload(ceremonyId, votingId, kind, sender, body);
    if (!verifyEd25519(payload, signature, pub)) {
      report.add(
        'transcript',
        false,
        `firma Ed25519 inválida en mensaje seq=${msg.seq} (sender=${sender}, kind=${kind})`,
        'claves Ed25519 ancladas en el manifest',
      );
      return null;
    }
    const digest = dkgMessageDigest(payload, signature);
    if (msg.digest_hex) {
      const declared = hex('digest_hex', msg.digest_hex, 32);
      if (!equalBytes(digest, declared)) {
        report.add('transcript', false, `digest declarado distinto del recomputado en seq=${msg.seq}`);
        return null;
      }
    }
    digests.push(digest);
    if (kind === 'round3_feldman') {
      try {
        round3.set(sender, decodeRound3Feldman(body, k));
      } catch (exc) {
        report.add('transcript', false, `Feldman inválido de sender=${sender}: ${(exc as Error).message}`);
        return null;
      }
    }
  }

  const root = transcriptRoot(digests);
  if (!equalBytes(root, expectedRoot)) {
    report.add(
      'transcript',
      false,
      'el root encadenado del transcript NO coincide con crypto.dkg.transcript_root_hex del manifest anclado',
      'manifest anclado (Telos) + transcript aportado',
    );
    return null;
  }
  if (round3.size !== n) {
    report.add('transcript', false, `ronda 3 incompleta: ${round3.size} Feldman, se esperaban ${n}`);
    return null;
  }

  const feldmanList = expectedIdx.map((i) => round3.get(i)!);
  const pk = aggregatePublicKey(feldmanList);
  const vks = new Map<number, Uint8Array>();
  for (const m of expectedIdx) vks.set(m, verificationKey(k, n, m, feldmanList));
  const declaredPk = hex('session_pubkey_hex', crypto.session_pubkey_hex, 32);
  if (!equalBytes(pk, declaredPk)) {
    report.add('election_pk', false, 'la election_pk del manifest NO es Σ Aᵢ₀ de los Feldman del transcript');
    return null;
  }
  const declaredVks = (dkg.verification_keys ?? {}) as Record<string, unknown>;
  for (const [m, vk] of vks) {
    const expected = hex(`vk[${m}]`, declaredVks[String(m)], 32);
    if (!equalBytes(vk, expected)) {
      report.add('verification_keys', false, `vk del índice ${m} no coincide con la anclada en el manifest`);
      return null;
    }
  }
  report.add(
    'transcript',
    true,
    `${messages.length} mensajes, root coincidente, ${n} Feldman, pk y vk recomputadas = manifest`,
    'claves Ed25519 y transcript_root anclados en el manifest',
  );
  report.facts.election_pk_hex = bytesToHex(pk);
  report.facts.transcript_root_hex = bytesToHex(root);
  report.facts.threshold_k = k;
  report.facts.threshold_n = n;
  return { pk, vks };
}

function verifyBallots(
  bundle: Record<string, unknown>,
  pk: Uint8Array,
  specs: QuestionSpec[],
  report: MutableReport,
): ParsedQuestion[][] | null {
  const ballots = requireList(bundle.ballots, 'ballots');
  const parsedAll: ParsedQuestion[][] = [];
  for (let i = 0; i < ballots.length; i++) {
    const item = requireDict(ballots[i], `ballots[${i}]`);
    const payload = hex(`ballots[${i}].payload_hex`, item.payload_hex);
    try {
      parsedAll.push(verifyBallot(payload, pk, specs));
    } catch (exc) {
      report.add('papeletas', false, `papeleta ${i} rechazada: ${(exc as Error).message}`);
      return null;
    }
  }
  report.add(
    'papeletas',
    true,
    `${parsedAll.length} papeletas con CDS 0∨1 + suma válidas contra la election_pk`,
    'pruebas ZK Fiat-Shamir (KVOICE_CDS_BIT_V1 / KVOICE_SUM_RANGE_V1)',
  );
  report.facts.ballots = parsedAll.length;
  return parsedAll;
}

function recomputeAggregates(
  parsedBallots: ParsedQuestion[][],
  specs: QuestionSpec[],
): AggregateEntry[] {
  const acc: Array<Array<Ciphertext | null>> = specs.map((spec) =>
    Array.from({ length: spec.optionIds.length }, () => null),
  );
  for (const parsed of parsedBallots) {
    for (let i = 0; i < specs.length; i++) {
      const block = parsed[i];
      for (let j = 0; j < block.ciphertexts.length; j++) {
        const ct = block.ciphertexts[j];
        acc[i][j] = acc[i][j] === null ? ct : addCiphertexts(acc[i][j]!, ct);
      }
    }
  }
  const entries: AggregateEntry[] = [];
  for (let i = 0; i < specs.length; i++) {
    for (let j = 0; j < specs[i].optionIds.length; j++) {
      const ct = acc[i][j];
      if (ct === null) throw new TallyV2Error('agregado incompleto');
      entries.push({
        questionId: specs[i].context.questionId,
        optionId: specs[i].optionIds[j],
        ciphertext: ct,
      });
    }
  }
  return entries;
}

function verifyPartials(
  bundle: Record<string, unknown>,
  entries: AggregateEntry[],
  vks: Map<number, Uint8Array>,
  votingId: string,
  k: number,
  aggregateHash: Uint8Array,
  report: MutableReport,
): Array<{ index: number; partials: PartialDecryption[] }> | null {
  const contribs = requireList(bundle.contributions, 'contributions');
  const accepted: Array<{ index: number; partials: PartialDecryption[] }> = [];
  const seen = new Set<number>();
  const expectedKeys = new Set(entries.map((e) => `${e.questionId}\0${e.optionId}`));
  for (const raw of contribs) {
    const c = requireDict(raw, 'contribution');
    const idx = Number(c.holder_index);
    if (seen.has(idx)) {
      report.add('parciales', false, `contribución duplicada del índice ${idx}`);
      return null;
    }
    const vk = vks.get(idx);
    if (!vk) {
      report.add('parciales', false, `índice ${idx} sin verification key`);
      return null;
    }
    const declaredHash = hex('aggregate_hash_hex', c.aggregate_hash_hex, 32);
    if (!equalBytes(declaredHash, aggregateHash)) {
      report.add(
        'parciales',
        false,
        `contribución del índice ${idx} ligada a otra urna (aggregate_hash distinto)`,
      );
      return null;
    }
    const partials = requireList(c.partials, `contributions[${idx}].partials`);
    const byKey = new Map<string, Record<string, unknown>>();
    for (const p of partials) {
      const item = requireDict(p, 'partial');
      byKey.set(`${item.question_id}\0${item.option_id}`, item);
    }
    if (byKey.size !== expectedKeys.size || [...expectedKeys].some((key) => !byKey.has(key))) {
      report.add(
        'parciales',
        false,
        `contribución del índice ${idx} no cubre exactamente todos los agregados`,
      );
      return null;
    }
    const parsedPartials: PartialDecryption[] = [];
    for (const entry of entries) {
      const item = byKey.get(`${entry.questionId}\0${entry.optionId}`)!;
      const d = hex('d_hex', item.d_hex, 32);
      const proof = deserializeDlogEqualityProof(hex('proof_hex', item.proof_hex, 96));
      const partial: PartialDecryption = { index: idx, d, proof };
      const context = partialDecryptionContext(votingId, entry.questionId, idx, entry.ciphertext);
      if (!verifyPartialDecryption(vk, entry.ciphertext, partial, context)) {
        report.add(
          'parciales',
          false,
          `Chaum-Pedersen inválida del índice ${idx} en ${entry.questionId}/${entry.optionId}`,
        );
        return null;
      }
      parsedPartials.push(partial);
    }
    seen.add(idx);
    accepted.push({ index: idx, partials: parsedPartials });
  }
  if (accepted.length < k) {
    report.add('parciales', false, `solo ${accepted.length} contribuciones válidas, umbral k=${k}`);
    return null;
  }
  report.add(
    'parciales',
    true,
    `${accepted.length} contribuciones Chaum-Pedersen válidas (k=${k})`,
    'verification keys Feldman ancladas en el manifest',
  );
  return accepted;
}

function combineAndCheck(
  entries: AggregateEntry[],
  accepted: Array<{ index: number; partials: PartialDecryption[] }>,
  declaredCounts: Record<string, number>,
  ballots: number,
  k: number,
  report: MutableReport,
): boolean {
  const chosen = accepted.slice(0, k);
  const counts: Record<string, number> = {};
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const partials = chosen.map((row) => row.partials[i]);
    try {
      counts[entry.optionId] = combinePartialDecryptions(entry.ciphertext, partials, ballots);
    } catch (exc) {
      report.add('recuento', false, `combinación Lagrange falló en ${entry.optionId}: ${(exc as Error).message}`);
      return false;
    }
  }
  const declaredNorm: Record<string, number> = {};
  for (const [key, value] of Object.entries(declaredCounts)) declaredNorm[String(key)] = Number(value);
  const sameKeys =
    Object.keys(counts).length === Object.keys(declaredNorm).length &&
    Object.keys(counts).every((key) => counts[key] === declaredNorm[key]);
  if (!sameKeys) {
    report.add(
      'recuento',
      false,
      `el recuento declarado ${JSON.stringify(declaredNorm)} no coincide con el combinado ${JSON.stringify(counts)}`,
    );
    return false;
  }
  report.add(
    'recuento',
    true,
    `Lagrange + BSGS reproduce el recuento (${ballots} papeletas): ${JSON.stringify(counts)}`,
    'parciales verificados + cota = nº de papeletas del bundle',
  );
  report.facts.option_counts = counts;
  return true;
}

export function verifyTallyV2(bundleRaw: unknown): Report {
  const report = new MutableReport();
  try {
    const bundle = requireDict(bundleRaw, 'bundle');
    if (bundle.scheme !== undefined && bundle.scheme !== null && bundle.scheme !== SCHEME_ID && bundle.scheme !== 'tally-v2') {
      report.add('esquema', false, `scheme inesperado: ${JSON.stringify(bundle.scheme)}`);
      return report;
    }
    const manifestPayload = requireDict(
      bundle.manifest_payload ?? bundle.manifest,
      'manifest_payload',
    );
    const { votingId, specs } = specsFromManifest(manifestPayload);
    const crypto = extractCrypto(manifestPayload);
    const k = Number(crypto.threshold_k);
    if (bundle.manifest_hash_hex) {
      const recomputed = sha256Of(canonicalizeAscii(manifestPayload));
      if (!equalBytes(recomputed, hex('manifest_hash_hex', bundle.manifest_hash_hex, 32))) {
        report.add('manifest', false, 'manifest_hash_hex del bundle no coincide con el payload');
        return report;
      }
    }
    const recomputed = verifyTranscript(bundle, crypto, votingId, report);
    if (recomputed === null) return report;
    const parsed = verifyBallots(bundle, recomputed.pk, specs, report);
    if (parsed === null) return report;
    if (parsed.length === 0) {
      report.add('papeletas', false, 'urna vacía: no hay papeletas que recuentar');
      return report;
    }
    const entries = recomputeAggregates(parsed, specs);
    const aggHash = hashAggregates(votingId, entries, parsed.length);
    if (bundle.aggregate_hash_hex) {
      if (!equalBytes(aggHash, hex('aggregate_hash_hex', bundle.aggregate_hash_hex, 32))) {
        report.add(
          'agregados',
          false,
          'aggregate_hash declarado distinto del recomputado sobre las papeletas',
        );
        return report;
      }
    }
    report.add('agregados', true, `${entries.length} agregados homomórficos, hash ${bytesToHex(aggHash).slice(0, 16)}…`);
    report.facts.aggregate_hash_hex = bytesToHex(aggHash);
    const accepted = verifyPartials(
      bundle,
      entries,
      recomputed.vks,
      votingId,
      k,
      aggHash,
      report,
    );
    if (accepted === null) return report;
    const declared = bundle.option_counts;
    if (declared === null || typeof declared !== 'object' || Array.isArray(declared)) {
      report.add('recuento', false, 'falta option_counts declarado');
      return report;
    }
    const counted = combineAndCheck(
      entries,
      accepted,
      declared as Record<string, number>,
      parsed.length,
      k,
      report,
    );
    if (!counted) return report;
    const closure = verifyClosure(bundle, votingId);
    if (!report.add('conjunto', closure.ok, closure.detail)) return report;
    const seal = verifySeal(bundle);
    report.add('sello', seal.ok, seal.detail);
    return report;
  } catch (exc) {
    if (exc instanceof TallyV2Error || exc instanceof CryptoError) {
      report.add('bundle', false, exc.message);
      return report;
    }
    if (exc instanceof TypeError || exc instanceof RangeError) {
      report.add('bundle', false, `bundle malformado: ${(exc as Error).message}`);
      return report;
    }
    throw exc;
  }
}
