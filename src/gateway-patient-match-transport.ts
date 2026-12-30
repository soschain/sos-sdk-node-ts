import { randomUUID } from 'node:crypto'
import type { FhirParametersResource } from 'fhir-data-utils-ts/fhir-parameters'
import { buildIndividualSummaryRequestCommunication } from 'sos-sdk-core-ts/individual-summary-request'
import { unwrapBundleLikeResponseBody } from 'sos-sdk-core-ts/gateway-response-reader'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { GatewayResponseEntryTypes, GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import type { AppInfo, RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { gatewayResponseEntries, RegisteredGatewayTransport, type VerifiedGatewaySecureAdapter } from './registered-gateway-transport.js'

type Profile =
  | Readonly<{ type: 'fhir' }>
  | Readonly<{ type: 'didcomm-plain'; providerDid: string; senderDid: string }>
  | Readonly<{
    type: 'didcomm-encrypted'; providerDid: string; senderDid: string; clientId: string;
    adapter: VerifiedGatewaySecureAdapter; ehrLaunch?: Readonly<Record<string, unknown>>;
  }>

type PatientMatchRequest = Readonly<{
  path: 'Patient/$match'
  body: FhirParametersResource
}>

export type GatewayPatientMatchTransportOptions = Readonly<{
  baseUrl: string
  route: RouteContext
  bearerToken: string
  profile: Profile
  appInfo?: AppInfo
  requestTimeoutMs?: number
  fetchImpl?: typeof fetch
}>

function prepareTransport(options: GatewayPatientMatchTransportOptions, operation: 'patient_match' | 'actor_ips' | 'ehr_ips') {
  const { route, profile, bearerToken, appInfo, requestTimeoutMs, fetchImpl } = options
  const url = URL.parse(options.baseUrl)
  const loopback = url?.protocol === 'http:' && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname)
  if (!url || (url.protocol !== 'https:' && !loopback) || url.username || url.password || url.search || url.hash
    || !/^[A-Za-z0-9._~+/=-]+$/u.test(bearerToken)) {
    throw new TypeError(`${operation}_invalid_provider`)
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(route.tenantId)
    || !/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(route.jurisdiction)
    || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/u.test(route.sector)) {
    throw new TypeError(`${operation}_invalid_route`)
  }
  if (profile.type === 'didcomm-encrypted' && (profile.adapter.gatewayDid !== profile.providerDid
    || !profile.clientId || /\s/u.test(profile.clientId))) {
    throw new TypeError(`${operation}_invalid_registered_transport`)
  }
  if (profile.type !== 'fhir' && (!profile.senderDid.startsWith('did:') || !profile.providerDid.startsWith('did:'))) {
    throw new TypeError(`${operation}_invalid_didcomm_participants`)
  }
  if (profile.type !== 'didcomm-encrypted' && Object.hasOwn(profile, 'ehrLaunch')) {
    throw new TypeError(`${operation}_ehr_launch_requires_encryption`)
  }
  const ehrLaunch = profile.type === 'didcomm-encrypted' && profile.ehrLaunch
    ? structuredClone(profile.ehrLaunch) : undefined

  const statusError = (status: number) => Object.assign(new Error(`${operation}_provider_request_failed`), { status })
  const transport = new RegisteredGatewayTransport({
    baseUrl: url.href.replace(/\/+$/u, ''),
    bearerToken, appInfo, requestTimeoutMs, fetchImpl,
    errorPrefix: operation,
    submitError: statusError,
    ...(profile.type === 'didcomm-encrypted' ? { secureTransportAdapter: profile.adapter } : {}),
  })

  return { transport, ehrLaunch, statusError }
}

/** Bind the FHIR match operation to an already selected and authorized provider. */
export function createGatewayPatientMatchTransport(options: GatewayPatientMatchTransportOptions) {
  const { route, profile, bearerToken } = options
  const { transport, ehrLaunch, statusError } = prepareTransport(options, 'patient_match')
  const path = buildTenantResourceActionPath({
    ...route,
    version: 'v1',
    section: GatewayRouteSections.Individual,
    format: GatewayRouteFormats.FhirApi,
    resourceType: 'Patient',
    action: '$match',
  })

  return async ({ path: operation, body }: PatientMatchRequest): Promise<unknown> => {
    if (operation !== 'Patient/$match' || body.resourceType !== 'Parameters') {
      throw new TypeError('patient_match_invalid_request')
    }
    if (profile.type === 'fhir') {
      const response = await transport.post(path, body, bearerToken, 'application/fhir+json')
      if (response.status !== 200) throw statusError(response.status)
      return response.body
    }

    const thread = randomUUID()
    const envelope = {
      type: 'application/didcomm-plain+json',
      thid: thread,
      // Gateway response correlation uses iss/aud even for a DIDComm plaintext request.
      iss: profile.senderDid,
      aud: profile.providerDid,
      ...(profile.type === 'didcomm-plain'
        ? { id: randomUUID(), from: profile.senderDid, to: [profile.providerDid] }
        : { jti: randomUUID(), client_id: profile.clientId, ...(ehrLaunch && { ehrLaunch }) }),
      body: { resourceType: 'Bundle', type: 'batch', data: [{
        type: 'Parameters', request: { method: 'POST', url: operation }, resource: body,
      }] },
    }
    const response = await transport.post(path, envelope, bearerToken, 'application/didcomm-plain+json')
    if (response.status !== 200) throw statusError(response.status)
    const decoded = response.body as Readonly<{ iss?: unknown; aud?: unknown; thid?: unknown; body?: unknown }> | undefined
    if (decoded?.iss !== profile.providerDid || decoded.aud !== profile.senderDid || decoded.thid !== thread) {
      throw new Error('patient_match_response_binding_invalid')
    }
    // The encrypted Gateway response can wrap a scoped denial in a signed error Bundle.
    for (const entry of gatewayResponseEntries(decoded)) {
      const status = Number((entry.response as { status?: unknown } | undefined)?.status)
      if (Number.isInteger(status) && status >= 400 && status <= 599) throw statusError(status)
    }
    return decoded.body
  }
}

type RegisteredIpsOptions = Omit<GatewayPatientMatchTransportOptions, 'profile'> &
  Omit<Extract<Profile, { type: 'didcomm-encrypted' }>, 'type' | 'ehrLaunch'>

function createRegisteredIpsReader(
  options: RegisteredIpsOptions,
  operation: 'actor_ips' | 'ehr_ips',
  ehrLaunch?: Readonly<Record<string, unknown>>,
) {
  const { route, providerDid, senderDid, clientId, adapter } = options
  const { transport, ehrLaunch: launch } = prepareTransport({
    ...options, profile: { type: 'didcomm-encrypted', providerDid, senderDid, clientId, adapter, ehrLaunch },
  }, operation)
  const path = buildTenantResourceActionPath({
    ...route, version: 'v1', section: GatewayRouteSections.Individual, format: GatewayRouteFormats.FhirApi,
    resourceType: 'Communication', action: '_batch',
  })
  return async (subject: string, identifier?: Readonly<{ system: string; value: string }>) => {
    const request = buildIndividualSummaryRequestCommunication({
      subjectId: subject, requesterId: senderDid, recipient: providerDid, thid: randomUUID(),
    })
    const { poll } = await transport.exchange(path, {
      ...request, type: 'application/didcomm-plain+json', iss: senderDid, aud: providerDid,
      client_id: clientId, jti: randomUUID(), ...(launch && identifier && { ehrLaunch: { ...launch, identifier } }),
    }, providerDid, { intervalMs: operation === 'actor_ips' ? 50 : 150, timeoutMs: 8000 })
    const { data } = unwrapBundleLikeResponseBody(poll.body)
    const entry: unknown = Array.isArray(data) && data.length === 1 ? data[0] : undefined
    const result = entry as { type?: unknown; response?: { status?: unknown }; resource?: Record<string, unknown> } | undefined
    const resource = result?.resource
    if (result?.type !== GatewayResponseEntryTypes.BundleSummary
      || (result.response?.status !== '200' && result.response?.status !== 200)
      || resource?.resourceType !== 'Bundle' || resource.type !== 'document') {
      throw new Error(`${operation}_invalid_document`)
    }
    return resource
  }
}

/** Read an IPS with an already selected subject grant and verified registered custody. */
export function createRegisteredActorIpsTransport(options: RegisteredIpsOptions) {
  const read = createRegisteredIpsReader(options, 'actor_ips')
  return async ({ subject }: Readonly<{ subject: string }>) => {
    if (!/^did:web:[^\s/?#]{1,1015}$/u.test(subject)) throw new TypeError('actor_ips_invalid_request')
    return read(subject)
  }
}

/** Read an IPS bound to an external EHR chart through the same registered provider transport. */
export function createRegisteredGatewayIpsTransport(
  options: RegisteredIpsOptions & Readonly<{ ehrLaunch: Readonly<Record<string, unknown>> }>,
) {
  const { providerDid, ehrLaunch } = options
  if (!ehrLaunch || typeof ehrLaunch !== 'object' || Array.isArray(ehrLaunch)) {
    throw new TypeError('ehr_ips_invalid_launch')
  }
  const read = createRegisteredIpsReader(options, 'ehr_ips', ehrLaunch)
  const prefix = `${providerDid}:individual:multibase:`
  return async ({ subject, identifier }: Readonly<{
    subject: string
    identifier: Readonly<{ system: string; value: string }>
  }>): Promise<unknown> => {
    if (!subject.startsWith(prefix) || !/^z[1-9A-HJ-NP-Za-km-z]+$/u.test(subject.slice(prefix.length))
      || !identifier.system || !identifier.value) throw new TypeError('ehr_ips_invalid_request')
    return read(subject, identifier)
  }
}
