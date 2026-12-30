import { createHash, randomUUID } from 'node:crypto'
import { CommunicationClaim, EncounterClaim, EncounterStatusR5, type FhirResource } from 'fhir-data-utils-ts'
import { BundleTypes, type BundleEntry } from 'sos-data-utils-ts/bundle-contract'
import { GatewayRouteFormats } from 'sos-data-utils-ts/gateway-response-contract'
import type { RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { extractBundleSearchResources, summarizeBundleResponse, unwrapBundleLikeResponseBody } from 'sos-sdk-core-ts/gateway-response-reader'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { CommunicationBundleReader } from 'sos-sdk-core-ts/communication-bundle'
import {
  prepareEncounterTransferOrchestration,
  type EncounterTransferOrchestrationInput,
} from 'sos-sdk-core-ts/encounter-transfer-communication'

export type AcceptedEncounterHandoverCommit = Readonly<{
  idempotencyKey: string
  communicationThreadId: string
  projectionCommunication: Readonly<Record<string, unknown>>
  expectedProfessionalGroupReferences: readonly string[]
  retainedProfessionalGroupReferences: readonly string[]
  addedProfessionalGroupReferences: readonly string[]
  removedProfessionalGroupReferences: readonly string[]
  nextProfessionalGroupReferences: readonly string[]
  familyJourneyEvent: Readonly<Record<string, unknown>>
}>

export type AcceptedEncounterHandoverReceipt = Readonly<{
  idempotencyKey: string
  outcome: 'committed' | 'already-committed'
  revision: string
}>

export type AcceptedEncounterHandoverPersistence = Readonly<{
  /** Atomically persists every field or none; partial commits are forbidden. */
  commitAcceptedHandover(
    commit: AcceptedEncounterHandoverCommit,
  ): Promise<AcceptedEncounterHandoverReceipt>
}>

type HandoverGatewayTransport = Readonly<{
  submitAndPoll(
    submitPath: string,
    pollPath: string,
    payload: Record<string, unknown>,
  ): Promise<Readonly<{ submit?: { status: number }; poll: { status?: number; body: unknown } }>>
}>

export class EncounterHandoverGatewayError extends Error {
  constructor(message: string, readonly status: 404 | 409 | 502) { super(message) }
}

/** Retains the established handover identifiers and projection thread across retries. */
export function encounterHandoverUuid(purpose: string, coordinates: string): string {
  const bytes = createHash('sha256').update(`${purpose}\0${coordinates}`).digest().subarray(0, 16)
  bytes[6] = (bytes[6]! & 0x0f) | 0x50
  bytes[8] = (bytes[8]! & 0x3f) | 0x80
  const hex = bytes.toString('hex')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

function expectedHandoverWrites(projection: Readonly<Record<string, unknown>>, idempotencyKey: string): Set<string> {
  const invalid = () => new TypeError('encounter_handover_projection_invalid')
  const bundle = new CommunicationBundleReader(projection)
  const [entry, extra] = bundle.getEntries()
  if (extra || !idempotencyKey || entry?.resource?.meta?.claims?.[CommunicationClaim.Identifier] !== idempotencyKey) {
    throw invalid()
  }
  const message = bundle.openCommunication(0)
  const writes = message.getEntries()
  if (message.getStatus() !== 'completed' || message.getInnerBundleType() !== BundleTypes.batch || writes.length !== 4) {
    throw invalid()
  }
  const expected = new Set<string>()
  let encounters = 0
  for (const { request, resource } of writes) {
    const { id, resourceType } = resource ?? {}
    if (!id || !/^[A-Za-z0-9.-]{1,64}$/u.test(id) || id === '.' || id === '..'
      || (resourceType !== 'Encounter' && resourceType !== 'EncounterHistory')
      || request?.method !== 'POST' || request.url !== resourceType) throw invalid()
    const reference = `${resourceType}/${id}`
    if (expected.has(reference)) throw invalid()
    expected.add(reference)
    if (resourceType === 'Encounter') encounters++
  }
  if (encounters !== 2) throw invalid()
  return expected
}

/** Fixed handover operations over an already bound actor's authenticated transport. */
export function createEncounterHandoverGatewayOperations({ route, transport }: Readonly<{
  route: RouteContext
  transport: HandoverGatewayTransport
}>) {
  const organization = { ...route, version: 'v1', section: 'organization' }
  const sourcePath = buildTenantResourceActionPath({
    ...organization, format: 'org.hl7.fhir.r5', resourceType: 'Encounter', action: '_search',
  })
  const projectionPath = buildTenantResourceActionPath({
    ...organization, format: GatewayRouteFormats.FhirApi, resourceType: 'Communication', action: '_batch',
  })

  async function exchange(path: string, payload: Record<string, unknown>, failure: string) {
    const result = await transport.submitAndPoll(path, path + '-response', payload)
    const submitted = result.submit?.status
    const completed = result.poll.status
    if (submitted === undefined || submitted < 200 || submitted >= 300
      || completed === undefined || completed < 200 || completed >= 300 || completed === 202) {
      throw new EncounterHandoverGatewayError(failure, 502)
    }
    return result.poll.body
  }

  return {
    async readActiveSource(reference: string): Promise<FhirResource & Readonly<{ resourceType: 'Encounter'; id: string }>> {
      const id = /^Encounter\/([A-Za-z0-9.\-]{1,64})$/u.exec(reference.trim())?.[1]
      if (!id || id.includes('..') || id === 'encounter-') throw new TypeError('resource_reference_invalid')
      const identifier = id.startsWith('encounter-') ? id.slice('encounter-'.length) : id
      const body = await exchange(sourcePath, {
        thid: `encounter-transfer-source-${randomUUID()}`,
        body: {
          resourceType: 'Bundle',
          type: BundleTypes.batch,
          data: [{ resource: {
            resourceType: 'Encounter',
            id: 'search',
            meta: { claims: { [EncounterClaim.Identifier]: `urn:uuid:${identifier}` } },
          } }],
        },
      }, 'source_encounter_read_failed')
      const matches = extractBundleSearchResources(body)
        .filter(resource => resource.resourceType === 'Encounter' && resource.id === id)
      if (!matches.length) throw new EncounterHandoverGatewayError('source_encounter_not_found', 404)
      if (matches.length !== 1) throw new EncounterHandoverGatewayError('source_encounter_ambiguous', 502)
      const resource = matches[0] as FhirResource & Readonly<{ resourceType: 'Encounter'; id: string }>
      const claims = resource.meta?.claims
      const rawStatus = claims && typeof claims === 'object' && !Array.isArray(claims)
        ? (claims as Record<string, unknown>)[EncounterClaim.Status] : undefined
      const status = Array.isArray(rawStatus) && rawStatus.length === 1 ? rawStatus[0] : rawStatus
      if (!status) throw new EncounterHandoverGatewayError('source_encounter_status_required', 502)
      if (status !== EncounterStatusR5.InProgress && status !== EncounterStatusR5.OnHold) {
        throw new EncounterHandoverGatewayError('source_encounter_not_active', 409)
      }
      return resource
    },

    async projectAccepted(projection: Readonly<Record<string, unknown>>, idempotencyKey: string): Promise<void> {
      const expected = expectedHandoverWrites(projection, idempotencyKey)
      const count = expected.size
      const failure = 'encounter_handover_projection_failed'
      const body = await exchange(projectionPath, {
        thid: `encounter-transfer-projection-${encounterHandoverUuid('projection', idempotencyKey)}`,
        body: projection,
      }, failure)
      const response = unwrapBundleLikeResponseBody(body)
      const receipts = Array.isArray(response.data) ? response.data as BundleEntry[] : []
      if (response.resourceType !== 'Bundle' || response.type !== '_batch-response'
        || Object.hasOwn(response, 'entry') || receipts.length !== count
        || !receipts.every(receipt => {
          const { id, resource, response: writeResponse } = receipt ?? {}
          return typeof id === 'string' && resource?.id === id
            && typeof resource.resourceType === 'string'
            && (writeResponse?.status === '200' || writeResponse?.status === '201')
            && expected.delete(`${resource.resourceType}/${id}`)
        })
        || summarizeBundleResponse(response).successfulOperations !== count) {
        throw new EncounterHandoverGatewayError(failure, 502)
      }
    },
  }
}

/**
 * Prepare and atomically persist one accepted Encounter handover.
 *
 * The injected adapter owns compare-and-swap/idempotency and must commit the
 * provider projection, future professional audience and family-safe journey
 * event as one unit. This service deliberately exposes no sequence of partial
 * persistence callbacks. Authorization and service Group resolution occur in
 * the product BFF before this call; historical Communications are untouched.
 */
export async function persistAcceptedEncounterHandover(
  input: EncounterTransferOrchestrationInput,
  persistence: AcceptedEncounterHandoverPersistence,
): Promise<Readonly<{
  commit: AcceptedEncounterHandoverCommit
  receipt: AcceptedEncounterHandoverReceipt
}>> {
  const plan = prepareEncounterTransferOrchestration(input)
  const reconciliation = plan.audienceReconciliation
  const commit = Object.freeze({
    idempotencyKey: reconciliation.idempotencyKey,
    communicationThreadId: reconciliation.communicationThreadId,
    projectionCommunication: Object.freeze(plan.projectionCommunication),
    expectedProfessionalGroupReferences: Object.freeze([...input.currentProfessionalGroupReferences]),
    retainedProfessionalGroupReferences: reconciliation.retainedProfessionalGroupReferences,
    addedProfessionalGroupReferences: reconciliation.addedProfessionalGroupReferences,
    removedProfessionalGroupReferences: reconciliation.removedProfessionalGroupReferences,
    nextProfessionalGroupReferences: reconciliation.nextProfessionalGroupReferences,
    familyJourneyEvent: reconciliation.familyJourneyEvent,
  }) satisfies AcceptedEncounterHandoverCommit
  const receipt = await persistence.commitAcceptedHandover(commit)
  if (receipt.idempotencyKey !== commit.idempotencyKey) {
    throw new TypeError('encounter_handover_receipt_idempotency_mismatch')
  }
  if (receipt.outcome !== 'committed' && receipt.outcome !== 'already-committed') {
    throw new TypeError('encounter_handover_receipt_outcome_invalid')
  }
  if (!String(receipt.revision || '').trim()) throw new TypeError('encounter_handover_receipt_revision_required')
  return Object.freeze({ commit, receipt: Object.freeze({ ...receipt }) })
}
