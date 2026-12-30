import { CommunicationClaim, ResourceTypesFhirR4 } from 'fhir-data-utils-ts'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { summarizeBundleResponse, unwrapBundleLikeResponseBody } from 'sos-sdk-core-ts/gateway-response-reader'
import { BundleTypes } from 'sos-data-utils-ts/bundle-contract'
import type { RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { bindRegisteredGatewayRoute } from './registered-gateway-transport.js'
import { matchesCommunicationReceipt } from './individual-communication-client.js'

const resourceTypes = new Set<string>([
  ResourceTypesFhirR4.Encounter,
  ResourceTypesFhirR4.ServiceRequest,
  ResourceTypesFhirR4.Task,
  ResourceTypesFhirR4.Group,
  ResourceTypesFhirR4.CommunicationRequest,
  ResourceTypesFhirR4.Communication,
  ResourceTypesFhirR4.DocumentReference,
])

type CareBatchEntry = Readonly<{
  entryId: string
  reference: string
  resourceType: string
  claims: Readonly<Record<string, string | readonly string[]>>
}>
type CareBatchOptions = Readonly<{
  method?: 'POST' | 'PUT' | 'PATCH'
  ifMatchByReference?: Readonly<Record<string, string>>
}>
type BatchPayload = { thid: string; body: Record<string, unknown> }

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined
}

function normalize(entry: CareBatchEntry): CareBatchEntry {
  if (!resourceTypes.has(entry.resourceType)) throw new TypeError('organization_care_batch_resource_type_unsupported')
  if (!/^[A-Za-z0-9.-]{1,64}$/u.test(entry.entryId) || entry.reference !== `${entry.resourceType}/${entry.entryId}`) {
    throw new TypeError('organization_care_batch_reference_invalid')
  }
  if (!record(entry.claims)) throw new TypeError('organization_care_batch_claims_required')
  return entry
}

function matchesReceipt(output: unknown, expected: CareBatchEntry, thread: string): boolean {
  const receipt = record(output)
  if (expected.resourceType === ResourceTypesFhirR4.Communication) {
    const claim = expected.claims[CommunicationClaim.Identifier]
    const identifier = typeof claim === 'string' ? claim : claim?.[0]
    return matchesCommunicationReceipt(receipt, identifier ?? expected.entryId, thread)
  }
  const stored = record(receipt?.resource)
  return stored?.resourceType === expected.resourceType && stored.id === expected.entryId
}

/** Writes independent resource batches over an already opened organization's authenticated exchange. */
export function createOrganizationCareBatchWriter({ route, submitAndPoll }: Readonly<{
  route: RouteContext
  submitAndPoll(submitPath: string, pollPath: string, payload: BatchPayload): Promise<unknown>
}>) {
  const boundRoute = bindRegisteredGatewayRoute(route)
  return {
    async persist(entries: readonly CareBatchEntry[], options: CareBatchOptions = {}): Promise<void> {
      const method = options.method ?? 'POST'
      if (method !== 'POST' && method !== 'PUT' && method !== 'PATCH') throw new TypeError('organization_care_batch_method_invalid')
      const groups = new Map<string, CareBatchEntry[]>()
      for (const entry of entries.map(normalize)) {
        const group = groups.get(entry.resourceType)
        if (group) group.push(entry)
        else groups.set(entry.resourceType, [entry])
      }
      for (const [resourceType, group] of groups) {
        const context = {
          ...boundRoute, version: 'v1', section: 'organization',
          format: 'org.hl7.fhir.r5', resourceType,
        }
        const thid = `care-${resourceType.toLowerCase()}-${crypto.randomUUID()}`
        const result = await submitAndPoll(
          buildTenantResourceActionPath({ ...context, action: '_batch' }),
          buildTenantResourceActionPath({ ...context, action: '_batch-response' }),
          {
            thid,
            body: {
              resourceType: ResourceTypesFhirR4.Bundle, type: BundleTypes.batch,
              data: group.map(({ entryId, reference, claims }) => {
                const ifMatch = options.ifMatchByReference?.[reference]
                return {
                  type: `${resourceType}-v5.0.0`, id: entryId,
                  resource: { resourceType, id: entryId, meta: { claims } },
                  request: { method, url: reference, ...(ifMatch && { ifMatch }) },
                }
              }),
            },
          },
        )
        const body = unwrapBundleLikeResponseBody(record(record(result)?.poll)?.body)
        const receipts = Array.isArray(body.data) ? body.data : body.entry
        if (!Array.isArray(receipts) || receipts.length !== group.length
          || summarizeBundleResponse(body).successfulOperations !== group.length
          || !group.every((entry, index) => matchesReceipt(receipts[index], entry, thid))) {
          throw new Error('organization_care_batch_receipt_invalid')
        }
      }
    },
  }
}
