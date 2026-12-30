import { randomUUID } from 'node:crypto'
import { CommunicationCategoryCodes, CommunicationClaim, ResourceTypesFhirR4 } from 'fhir-data-utils-ts'
import { buildCommunicationParticipantSearchParameters } from 'fhir-data-utils-ts/communication-participant-search'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { decodeResearchStudyInvitationDocument } from 'sos-sdk-core-ts/research-study'
import { HttpMediaTypes, HttpRequestMethods, HttpStatusCodes } from 'sos-data-utils-ts/bff-wire-contract'
import { BundleOperations, BundleTypes } from 'sos-data-utils-ts/bundle-contract'
import { GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import type { PollOptions, RouteContext, SubmitAndPollResult } from 'sos-data-utils-ts/gateway-transport-contract'
import {
  buildIncidentWearableCommandBundle,
  type IncidentWearableObservationInput,
  type IncidentWearableStartCommand,
  type IncidentWearableStopCommand,
} from 'sos-data-utils-ts/incident-device-observation'
import { bindRegisteredGatewayRoute, RegisteredGatewayTransport, type VerifiedGatewaySecureAdapter } from './registered-gateway-transport.js'

type Profile = Readonly<{
  kind: 'registered'
  adapter: VerifiedGatewaySecureAdapter
} | { kind: 'local-plain' }>

type Options = Readonly<{
  baseUrl: string
  route: RouteContext
  actorDid: string
  providerDid?: string
  clientId?: string
  bearerToken: string
  profile: Profile
  fetchImpl?: typeof fetch
}>

const prefix = 'individual_communication'
const didWeb = /^did:web:[^\s/?#]{1,1015}$/u

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined
}

type OpenedIndividualCommunicationExchange<Result> = Readonly<{
  route: RouteContext
  submitAndPoll(
    submitPath: string,
    pollPath: string,
    payload: { thid: string; body: Readonly<Record<string, unknown>> },
    options?: PollOptions,
  ): Promise<Result>
}>
type IndividualCommunicationBatch = Readonly<{
  operationId: string
  body: Readonly<Record<string, unknown>>
}>

/** Publishes a claims-first batch using an already opened controller's existing exchange. */
export async function submitOpenedIndividualCommunicationBatch<Result>(
  opened: OpenedIndividualCommunicationExchange<Result>,
  { body, operationId }: IndividualCommunicationBatch,
  pollOptions?: PollOptions,
): Promise<Result> {
  if (body.resourceType !== ResourceTypesFhirR4.Bundle || body.type !== BundleTypes.batch
    || !Array.isArray(body.data) || !body.data.length || !/^[A-Za-z0-9:_.-]{1,200}$/u.test(operationId)) {
    throw new TypeError('individual_communication_batch_invalid')
  }
  for (const value of body.data) {
    const entry = record(value)
    const request = record(entry?.request)
    const resource = record(entry?.resource)
    if (entry?.type !== 'Communication-v5.0.0' || request?.method !== HttpRequestMethods.Post
      || request.url !== ResourceTypesFhirR4.Communication || resource?.resourceType !== ResourceTypesFhirR4.Communication
      || !record(record(resource.meta)?.claims)) throw new TypeError('individual_communication_batch_invalid')
  }
  const route = {
    ...bindRegisteredGatewayRoute(opened.route), version: 'v1', section: GatewayRouteSections.Individual,
    format: GatewayRouteFormats.FhirApi, resourceType: ResourceTypesFhirR4.Communication,
  }
  return opened.submitAndPoll(
    buildTenantResourceActionPath({ ...route, action: '_batch' }),
    buildTenantResourceActionPath({ ...route, action: '_batch-response' }),
    { thid: operationId, body },
    pollOptions,
  )
}

/** Publishes canonical research-party invitations through the opened controller wallet. */
export async function submitIndividualResearchInvitationBatch(
  opened: OpenedIndividualCommunicationExchange<SubmitAndPollResult>,
  input: IndividualCommunicationBatch,
  pollOptions?: PollOptions,
): Promise<SubmitAndPollResult> {
  if (!Array.isArray(input.body.data)) throw new TypeError('research_study_invitation_batch_invalid')
  for (const value of input.body.data) decodeResearchStudyInvitationDocument(record(value)?.resource)
  return submitOpenedIndividualCommunicationBatch(opened, input, pollOptions)
}

/** Match a completed Communication from an already verified async exchange.
 * The Gateway can allocate a separate response UUID for historical identifiers. */
export function matchesCommunicationReceipt(value: unknown, identifier: string, thread: string): boolean {
  const receipt = record(value)
  if (receipt?.id === identifier.replace(/^urn:uuid:/u, '')) return true
  const message = record(receipt?.resource)
  return typeof receipt?.id === 'string'
    && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(receipt.id)
    && message?.type === 'https://didcomm.org/v2/communication' && message.thid === thread
}

export class IndividualCommunicationExchangeError extends Error {
  constructor(readonly status: number, readonly source: 'http' | 'operation') {
    super(`${prefix}_gateway_rejected`)
  }
}

/** Individual Communication operations over the opened actor's provider and transport. */
export function createIndividualCommunicationClient(options: Options) {
  const { actorDid, clientId, bearerToken, fetchImpl, profile } = options
  const route = bindRegisteredGatewayRoute(options.route)
  const url = URL.parse(options.baseUrl)
  const loopback = url !== null && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  const adapter = profile?.kind === 'registered' ? profile.adapter : undefined
  const allowPlaintext = profile?.kind === 'local-plain' && loopback
  const providerDid = adapter?.gatewayDid ?? options.providerDid
  if (!url || url.username || url.password || url.search || url.hash
    || (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:'))
    || (!adapter && !allowPlaintext) || !didWeb.test(actorDid) || !bearerToken.trim()
    || (adapter && (typeof adapter.pack !== 'function' || typeof adapter.unpackVerified !== 'function'
      || !providerDid || !didWeb.test(providerDid) || !clientId?.trim()
      || (options.providerDid !== undefined && options.providerDid !== providerDid)))) {
    throw new TypeError(`${prefix}_profile_invalid`)
  }

  const transport = new RegisteredGatewayTransport({
    baseUrl: url.href.replace(/\/+$/u, ''), bearerToken, fetchImpl, secureTransportAdapter: adapter,
    errorPrefix: prefix, submitError: (status, _body, source) => new IndividualCommunicationExchangeError(status, source),
  })

  async function execute(action: '_batch' | '_search', body: Record<string, unknown>, parentThread?: string) {
    const path = buildTenantResourceActionPath({
      ...route, version: 'v1', section: GatewayRouteSections.Individual, format: GatewayRouteFormats.FhirApi,
      resourceType: ResourceTypesFhirR4.Communication, action,
    })
    const thid = randomUUID()
    const message = { thid, jti: thid, iss: actorDid, aud: providerDid, client_id: clientId,
      ...(parentThread && { pthid: parentThread }), body }
    const submit = await transport.post(path, message, bearerToken, HttpMediaTypes.DidcommPlainJson)
    if (submit.status !== HttpStatusCodes.Accepted) throw new IndividualCommunicationExchangeError(submit.status, 'http')
    return (await transport.poll(path, message, providerDid ?? '', { intervalMs: 250, timeoutMs: 30_000 })).body
  }

  async function executeWearableCommand(input: Parameters<typeof buildIncidentWearableCommandBundle>[0], kind: 'link' | 'sharing' | 'record'): Promise<void> {
    if (!adapter) throw new TypeError(`${prefix}_wearable_${kind}_requires_registered_transport`)
    const envelope = record(await execute('_batch', buildIncidentWearableCommandBundle(input)))
    const entries = record(envelope?.body)?.data
    const receipt = Array.isArray(entries) && entries.length === 1 ? record(entries[0]) : undefined
    if (receipt?.id !== input.operationId || record(receipt.response)?.status !== String(HttpStatusCodes.Ok)) {
      throw new Error(`${prefix}_wearable_${kind}_receipt_invalid`)
    }
  }

  return {
    async linkIncidentWearable(input: Readonly<{ operationId: string; subjectDid: string; deviceId: string; label: string }>): Promise<void> {
      const { operationId, subjectDid, deviceId, label } = input
      await executeWearableCommand({ operationId, subjectDid, command: { operation: 'link', deviceId, label } }, 'link')
    },

    async setIncidentWearableSharing(input: Readonly<{
      operationId: string
      subjectDid: string
      command: IncidentWearableStartCommand | IncidentWearableStopCommand
    }>): Promise<void> {
      await executeWearableCommand(input, 'sharing')
    },

    async recordIncidentWearableObservation(input: Readonly<{
      operationId: string
      subjectDid: string
      deviceId: string
      resource: IncidentWearableObservationInput
    }>): Promise<void> {
      const { operationId, subjectDid, deviceId, resource } = input
      await executeWearableCommand({ operationId, subjectDid, command: { operation: 'record', deviceId, resource } }, 'record')
    },

    async searchParticipants({ subjectDid, recipientActorId }: Readonly<{ subjectDid: string; recipientActorId?: string }>) {
      if (!didWeb.test(subjectDid) || (recipientActorId !== undefined && !/^Group\/[A-Za-z0-9.-]{1,128}$/u.test(recipientActorId))) {
        throw new TypeError(`${prefix}_search_invalid`)
      }
      const parameters = buildCommunicationParticipantSearchParameters({
        subject: subjectDid, count: 100, ...(recipientActorId ? { recipientActorId } : { actorId: actorDid }),
      })
      return execute('_search', {
        resourceType: ResourceTypesFhirR4.Bundle, type: BundleOperations.search,
        entry: [{ request: { method: HttpRequestMethods.Post, url: `${ResourceTypesFhirR4.Communication}/_search` }, resource: parameters }],
      })
    },

    /** Read only scheduled-care notices for the selected subject. The Gateway
     * authorizes the requester, who need not also be the named recipient. */
    async searchAppointmentNotifications({ subjectDid }: Readonly<{ subjectDid: string }>) {
      if (!didWeb.test(subjectDid)) throw new TypeError(`${prefix}_search_invalid`)
      const count = 10
      const notices = new Map<string, unknown>()
      const seenPages = new Set<string>()
      for (let page = 1; ; page++) {
        const reply = record(await execute('_search', buildCommunicationParticipantSearchParameters({
          subject: subjectDid, page, count,
          searchParams: { [CommunicationClaim.Category]: [
            CommunicationCategoryCodes.Notification.attributeValue,
            CommunicationCategoryCodes.Reminder.attributeValue,
          ] },
        })))
        const bundle = record(reply?.body) ?? reply
        const entries = bundle?.data
        if (!Array.isArray(entries)) throw new Error(`${prefix}_search_receipt_invalid`)
        const embedded = record(record(entries[0])?.resource)?.data
        const rows = Array.isArray(embedded) ? embedded : entries
        const keys = rows.map(row => {
          const entry = record(row)
          const resource = record(entry?.resource) ?? entry
          const claims = record(record(resource?.meta)?.claims)
          const id = resource?.id ?? entry?.id ?? claims?.[CommunicationClaim.Identifier]
          return typeof id === 'string' ? id.replace(/^urn:uuid:/u, '').trim() : JSON.stringify(row)
        })
        const signature = JSON.stringify([...keys].sort())
        if (seenPages.has(signature)) throw new Error(`${prefix}_search_repeated_page`)
        seenPages.add(signature)
        rows.forEach((row, index) => notices.set(keys[index], row))
        const total = bundle?.total ?? reply?.total
        if (rows.length < count || (typeof total === 'number' && Number.isSafeInteger(total) && page * count >= total)) {
          return { body: { data: [...notices.values()] } }
        }
      }
    },

    async publish(batch: Readonly<{ resourceType: string; type: string; data: readonly unknown[] }>, parentThread?: string) {
      if (batch.resourceType !== ResourceTypesFhirR4.Bundle || batch.type !== BundleTypes.batch || !Array.isArray(batch.data) || !batch.data.length
        || batch.data.some(entry => {
          const resource = record(record(entry)?.resource)
          return resource?.resourceType !== ResourceTypesFhirR4.Communication || !record(record(resource.meta)?.claims)
        })) throw new TypeError(`${prefix}_batch_invalid`)
      return execute('_batch', batch, parentThread)
    },
  }
}
