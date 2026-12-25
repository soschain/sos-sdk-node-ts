import { randomUUID } from 'node:crypto'
import { buildEmergencyPanelRequest, type EmergencyPanelRequestInput } from 'sos-sdk-core-ts/emergency-panel-request'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import {
  decodeEmergencyDiagnosisSelection,
  decodeEmergencySupportAnswers,
  emergencyActiveDiagnosesPanel,
  getEmergencySupportQuestionnaire,
} from 'sos-data-utils-ts/emergency-questionnaire'
import { GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import type { AppInfo, RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { gatewayResponseEntries, RegisteredGatewayTransport, type VerifiedGatewaySecureAdapter } from './registered-gateway-transport.js'

type EmergencyPanelOperation = Omit<EmergencyPanelRequestInput, 'sender'>
export type RegisteredEmergencyPanelTransportOptions = Readonly<{
  baseUrl: string
  route: RouteContext
  bearerToken: string
  providerDid: string
  senderDid: string
  clientId: string
  adapter: VerifiedGatewaySecureAdapter
  appInfo?: AppInfo
  fetchImpl?: typeof fetch
}>

export function createRegisteredGatewayEmergencyPanelTransport(options: RegisteredEmergencyPanelTransportOptions) {
  const { route, providerDid, senderDid, clientId, adapter } = options
  const url = URL.parse(options.baseUrl)
  const loopback = url?.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (!url || (url.protocol !== 'https:' && !loopback) || url.username || url.password || url.search || url.hash
    || !/^[A-Za-z0-9._~+/=-]+$/u.test(options.bearerToken)
    || !providerDid.startsWith('did:web:') || adapter.gatewayDid !== providerDid
    || !senderDid.startsWith('did:') || !clientId || /\s/u.test(clientId)) {
    throw new TypeError('emergency_panel_registered_provider_invalid')
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(route.tenantId) || !/^[A-Z]{2}(?:-[A-Z0-9]{1,3})?$/u.test(route.jurisdiction)
    || route.sector !== 'health-care') {
    throw new TypeError('emergency_panel_provider_route_invalid')
  }
  const path = buildTenantResourceActionPath({ ...route, version: 'v1', section: GatewayRouteSections.Individual,
    format: GatewayRouteFormats.FhirApi, resourceType: 'Communication', action: '_batch' })
  const statusError = (status: number) => Object.assign(new Error('emergency_panel_provider_request_failed'), { status })
  const transport = new RegisteredGatewayTransport({
    baseUrl: url.href.replace(/\/+$/u, ''), bearerToken: options.bearerToken, appInfo: options.appInfo, fetchImpl: options.fetchImpl,
    secureTransportAdapter: adapter, errorPrefix: 'emergency_panel', submitError: statusError,
  })
  return async (input: EmergencyPanelOperation) => {
    if (!input.subject.startsWith(`${providerDid}:individual:`)) throw new TypeError('emergency_panel_subject_provider_invalid')
    getEmergencySupportQuestionnaire(input.panelCode)
    const request = {
      ...buildEmergencyPanelRequest({ ...input, sender: senderDid }), type: 'application/didcomm-plain+json',
      iss: senderDid, aud: providerDid, client_id: clientId, jti: randomUUID(), thid: randomUUID(),
    }
    const submit = await transport.post(path, request)
    if (submit.status !== 202) throw statusError(submit.status)
    const poll = await transport.poll(path, request, providerDid, { intervalMs: 125, timeoutMs: 10000 })
    return parseResponse(poll.body, input)
  }
}

function parseResponse(body: unknown, { subject, panelCode, operation }: EmergencyPanelOperation) {
  const [entry, extra] = gatewayResponseEntries(body)
  const resource = entry?.resource as { resourceType?: string; id?: string; meta?: {claims?: Record<string, unknown>} } | undefined
  const response = entry?.response as { status?: unknown; etag?: string } | undefined
  const revision = Number(/^W\/"(0|[1-9][0-9]*)"$/u.exec(response?.etag ?? '')?.[1])
  const claims = resource?.meta?.claims
  if (!entry || extra || entry.type !== 'QuestionnaireResponse' || response?.status !== '200'
    || resource?.resourceType !== 'QuestionnaireResponse' || !resource.id || !/^[A-Za-z0-9.-]{1,64}$/u.test(resource.id)
    || !Number.isSafeInteger(revision) || !claims || typeof claims !== 'object' || Array.isArray(claims)) {
    throw new Error('emergency_panel_response_invalid')
  }
  const flat: Record<string, string> = Object.create(null)
  for (const [name, values] of Object.entries(claims)) {
    if (!Array.isArray(values) || values.length !== 1 || typeof values[0] !== 'string') {
      throw new Error('emergency_panel_response_claims_invalid')
    }
    flat[name] = values[0]
  }
  if (revision === 0) {
    if (operation.kind !== 'read' || Object.keys(flat).length) throw new Error('emergency_panel_empty_draft_invalid')
  } else {
    if (flat['QuestionnaireResponse.subject.reference'] !== subject) throw new Error('emergency_panel_response_subject_invalid')
    if (panelCode === emergencyActiveDiagnosesPanel.code) decodeEmergencyDiagnosisSelection(subject, flat)
    else decodeEmergencySupportAnswers(panelCode, subject, flat)
  }
  if (operation.kind === 'write') {
    const expected = operation.resource.meta.claims
    if (revision !== operation.revision + 1 || resource.id !== operation.resource.id
      || Object.keys(expected).length !== Object.keys(flat).length
      || Object.entries(expected).some(([key, values]) => values.length !== 1 || values[0] !== flat[key])) {
      throw new Error('emergency_panel_write_receipt_invalid')
    }
  }
  return { revision, resource: { resourceType: 'QuestionnaireResponse' as const, id: resource.id,
    meta: { claims: Object.fromEntries(Object.entries(flat).map(([name, value]) => [name, [value]])) } } }
}
