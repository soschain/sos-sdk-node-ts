import type { PortalEmergencyConditionCode } from './portal-clinical-document-vault.js'
import { randomUUID } from 'node:crypto'
import { ClaimConsent, CommunicationClaim, ConditionClaim, ConsentDecisions, ConsentStatuses, FhirCodeSystems } from 'fhir-data-utils-ts'
import { buildEmergencyPanelRequest, emergencyPanelDraftCategory, type EmergencyPanelRequestInput } from 'sos-sdk-core-ts/emergency-panel-request'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import {
  decodeEmergencyDiagnosisSelection,
  decodeEmergencySupportAnswers,
  emergencyActiveDiagnosesPanel,
  getEmergencySupportQuestionnaire,
} from 'sos-data-utils-ts/emergency-questionnaire'
import type { EmergencyProfessionalRoleId } from 'sos-data-utils-ts/emergency-professional-roles'
import { GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import type { AppInfo, RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { gatewayResponseEntries, RegisteredGatewayTransport, type VerifiedGatewaySecureAdapter } from './registered-gateway-transport.js'

type EmergencyPanelOperation = Omit<EmergencyPanelRequestInput, 'sender'>
type DraftRequest = Omit<EmergencyPanelOperation, 'operation'> & {
  operation: Extract<EmergencyPanelOperation['operation'], { kind: 'read' | 'write' }>
}
type ConsentRequest = Omit<EmergencyPanelOperation, 'operation'> & {
  operation: Extract<EmergencyPanelOperation['operation'], { kind: 'approve' | 'withdraw' }>
}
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

export type DemoEmergencyPanelAssignment = Readonly<{
  id: string
  audience: Readonly<{ organizationDid: string; jurisdiction: string; role: EmergencyProfessionalRoleId }>
}>

export function demoEmergencyPanelEditorDid(organizationDid: string, actorIdentifier: string) {
  const actorId = /^urn:uuid:([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/u.exec(actorIdentifier)?.[1]
  if (!actorId || !/^did:web:[^\s/?#]{1,400}$/u.test(organizationDid)) throw new TypeError('demo_emergency_panel_editor_invalid')
  return `${organizationDid}:employee:${actorId}`
}

export function createDemoGatewayEmergencyPanelTransport(options: Readonly<{
  baseUrl: string
  token: string
  sender: string
  scopeKey: string
  generationId: string
  expiresAt: number
  diagnosisEvidence?: readonly PortalEmergencyConditionCode[]
  fetchImpl?: typeof fetch
}>) {
  const url = URL.parse(options.baseUrl)
  const loopback = url?.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (!url || (url.protocol !== 'https:' && !loopback) || url.username || url.password || url.search || url.hash
    || url.pathname !== '/' || !/^[A-Za-z0-9._~+/=-]{32,}$/u.test(options.token)) {
    throw new Error('demo_emergency_panel_gateway_invalid')
  }
  const endpoint = new URL('/api/internal/demo/emergency-panels', url)
  const { sender, scopeKey, generationId, expiresAt, fetchImpl = fetch } = options
  async function exchange(input: EmergencyPanelOperation, authority?: Readonly<{
    assignment?: DemoEmergencyPanelAssignment; editorDid?: string
  }>) {
    getEmergencySupportQuestionnaire(input.panelCode)
    const diagnoses = input.panelCode === emergencyActiveDiagnosesPanel.code
    if (diagnoses && !options.diagnosisEvidence) throw new Error('demo_emergency_panel_diagnosis_evidence_required')
    const response = await fetchImpl(endpoint, {
      method: 'POST',
      headers: { authorization: `Bearer ${options.token}`, 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ scopeKey, generationId, expiresAt, ...authority,
        ...(diagnoses && { diagnosisEvidence: options.diagnosisEvidence }),
        communication: buildEmergencyPanelRequest({ ...input, sender }).body }),
      cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(10_000),
    })
    if (!response.ok) throw Object.assign(new Error('demo_emergency_panel_gateway_failed'), { status: response.status })
    return await response.json() as { revision?: unknown; resource?: DraftResponseResource; diagnoses?: DraftResponseResource[] } | null
  }
  const readOrSave = async (input: DraftRequest) => {
    const result = await exchange(input)
    return validateDraftReceipt(result?.resource, result?.revision, input)
  }
  return Object.assign(readOrSave, {
    changeConsent: async (input: ConsentRequest) => {
      const result = await exchange(input)
      if (result === null && input.operation.kind === 'withdraw') return { state: 'withdrawn' as const }
      if (typeof result?.revision !== 'number' || !Number.isSafeInteger(result.revision) || result.revision < 1) {
        throw new Error('emergency_panel_consent_receipt_invalid')
      }
      return validateConsentReceipt(result.resource, input)
    },
    setDraftEditor: async ({ subject, panelCode, editorDid, allowed }: DraftEditorGrant) => {
      const result = await exchange({ subject, panelCode, operation: { kind: 'set-draft-editor', editorDid, allowed } })
      if (typeof result?.revision !== 'number' || !Number.isSafeInteger(result.revision) || result.revision < 1) {
        throw new Error('emergency_panel_editor_receipt_invalid')
      }
      return validateDraftEditorReceipt(result.resource, { subject, panelCode, editorDid, allowed })
    },
    editDraft: async ({ editorDid, ...input }: DraftRequest & Readonly<{ editorDid: string }>) => {
      const result = await exchange({ ...input, mode: 'delegated-draft' }, { editorDid })
      return validateDraftReceipt(result?.resource, result?.revision, input)
    },
    readShared: async ({ subject, panelCode, assignment }: Readonly<{ subject: string; panelCode: string; assignment: DemoEmergencyPanelAssignment }>) => {
      const input = { subject, panelCode, operation: { kind: 'read' as const } }
      const result = await exchange(input, { assignment })
      if (result === null) return undefined
      const receipt = validateDraftReceipt(result.resource, result.revision, input)
      if (!receipt.revision) throw new Error('demo_emergency_panel_shared_revision_required')
      if (panelCode !== emergencyActiveDiagnosesPanel.code) {
        if (result.diagnoses !== undefined) throw new Error('emergency_panel_diagnosis_receipt_invalid')
        return receipt
      }
      const diagnoses = parseConditionCodeEvidence(subject, receipt.resource.meta.claims, result.diagnoses)
      const admitted = new Map(options.diagnosisEvidence?.map(evidence => [evidence.reference, evidence.code]))
      if (diagnoses.some(({ reference, code }) => admitted.get(reference) !== code)) {
        throw new Error('emergency_panel_diagnosis_receipt_invalid')
      }
      return { ...receipt, diagnoses }
    },
  })
}

export function createRegisteredGatewayEmergencyPanelTransport(options: RegisteredEmergencyPanelTransportOptions) {
  const exchange = openEmergencyPanelExchange(options, GatewayRouteSections.Individual)
  const readOrSave = async (input: DraftRequest) => parseResponse(await exchange(input), input)
  return Object.assign(readOrSave, {
    changeConsent: async (input: ConsentRequest) => parseConsentReceipt(await exchange(input), input),
    setDraftEditor: async ({ subject, panelCode, editorDid, allowed }: DraftEditorGrant) => {
      const operation = { kind: 'set-draft-editor' as const, editorDid, allowed }
      const body = await exchange({ subject, panelCode, operation })
      const [entry, extra] = gatewayResponseEntries(body)
      const receipt = entry?.response as { status?: unknown; etag?: string } | undefined
      if (!entry || extra || entry.type !== 'Consent' || receipt?.status !== '200' || !/^W\/"[1-9][0-9]*"$/u.test(receipt.etag ?? '')) {
        throw new Error('emergency_panel_editor_receipt_invalid')
      }
      return validateDraftEditorReceipt(entry.resource as DraftResponseResource | undefined, { subject, panelCode, editorDid, allowed })
    },
  })
}

export function createRegisteredGatewayEmergencyPanelEditorTransport(options: RegisteredEmergencyPanelTransportOptions) {
  if (options.route.sector !== 'health-care') throw new TypeError('emergency_panel_editor_provider_invalid')
  const exchange = openEmergencyPanelExchange(options, 'organization')
  return async (input: DraftRequest) => parseResponse(await exchange({ ...input, mode: 'delegated-draft' }), input)
}

export function createRegisteredGatewayResponderEmergencyPanelTransport(options: RegisteredEmergencyPanelTransportOptions) {
  const exchange = openEmergencyPanelExchange(options, 'organization')
  return async ({ subject, panelCode, incidentId }: Readonly<{ subject: string; panelCode: string; incidentId?: string }>) => {
    if (incidentId !== undefined && (typeof incidentId !== 'string' || !/^[A-Za-z0-9.-]{1,64}$/u.test(incidentId))) {
      throw new TypeError('emergency_panel_incident_invalid')
    }
    const input = { subject, panelCode, operation: { kind: 'read' as const } }
    const body = await exchange(input, incidentId)
    const [entry, ...related] = gatewayResponseEntries(body)
    if (!entry) {
      const data = (body as { body?: { data?: unknown } } | undefined)?.body?.data
      if (Array.isArray(data) && data.length === 0) return undefined
      throw new Error('emergency_panel_response_invalid')
    }
    const snapshot = parseResponse({ data: [entry] }, input)
    if (snapshot.revision === 0) throw new Error('emergency_panel_unapproved_response')
    const flat = Object.fromEntries(Object.entries(snapshot.resource.meta.claims).map(([name, [value]]) => [name, value]))
    if (panelCode !== emergencyActiveDiagnosesPanel.code) {
      if (related.length) throw new Error('emergency_panel_response_invalid')
      return { code: panelCode, answers: decodeEmergencySupportAnswers(panelCode, subject, flat) }
    }
    if (related.some(row => row.type !== 'Condition')) throw new Error('emergency_panel_diagnosis_receipt_invalid')
    const diagnoses = parseConditionCodeEvidence(subject, snapshot.resource.meta.claims,
      related.map(row => row.resource as DraftResponseResource))
    return { code: panelCode, diagnoses }
  }
}

function openEmergencyPanelExchange(options: RegisteredEmergencyPanelTransportOptions, section: 'individual' | 'organization') {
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
    || !/^[a-z][a-z0-9-]*$/u.test(route.sector)
    || (section === 'individual' && route.sector !== 'health-care')) {
    throw new TypeError('emergency_panel_provider_route_invalid')
  }
  const path = buildTenantResourceActionPath({ ...route, version: 'v1', section,
    format: GatewayRouteFormats.FhirApi, resourceType: 'Communication', action: '_batch' })
  const statusError = (status: number) => Object.assign(new Error('emergency_panel_provider_request_failed'), { status })
  const transport = new RegisteredGatewayTransport({
    baseUrl: url.href.replace(/\/+$/u, ''), bearerToken: options.bearerToken, appInfo: options.appInfo, fetchImpl: options.fetchImpl,
    secureTransportAdapter: adapter, errorPrefix: 'emergency_panel', submitError: statusError,
  })
  return async (input: EmergencyPanelOperation, incidentId?: string) => {
    if (section === 'individual' ? !input.subject.startsWith(`${providerDid}:individual:`)
      : !/^did:web:[^\s/?#]+:individual:multibase:[^\s/?#]+$/u.test(input.subject)) {
      throw new TypeError('emergency_panel_subject_provider_invalid')
    }
    getEmergencySupportQuestionnaire(input.panelCode)
    const request = {
      ...buildEmergencyPanelRequest({ ...input, sender: senderDid }), type: 'application/didcomm-plain+json',
      iss: senderDid, aud: providerDid, client_id: clientId, jti: randomUUID(), thid: randomUUID(),
    }
    if (incidentId) Object.assign(request.body.data[0].resource.meta.claims, { [CommunicationClaim.About]: `Task/${incidentId}` })
    const submit = await transport.post(path, request)
    if (submit.status !== 202) throw statusError(submit.status)
    return (await transport.poll(path, request, providerDid, { intervalMs: 125, timeoutMs: 10000 })).body
  }
}

function parseConsentReceipt(body: unknown, input: ConsentRequest) {
  const [entry, extra] = gatewayResponseEntries(body)
  const response = entry?.response as { status?: unknown; etag?: string } | undefined
  if (!entry || extra || entry.type !== 'Consent' || response?.status !== '200'
    || !/^W\/"[1-9][0-9]*"$/u.test(response.etag ?? '')) {
    throw new Error('emergency_panel_consent_receipt_invalid')
  }
  return validateConsentReceipt(entry.resource as DraftResponseResource | undefined, input)
}

function validateConsentReceipt(receipt: DraftResponseResource | undefined, { subject, panelCode, operation }: ConsentRequest) {
  const claims = receipt?.meta?.claims
  const { organizationDid, jurisdiction, roleClaim } = operation.audience
  const location = `urn:iso:${jurisdiction.includes('-') ? '3166-2' : '3166'}:${jurisdiction}`
  const sharing = operation.kind === 'approve'
  const expected = {
    [ClaimConsent.subject]: [subject],
    [ClaimConsent.action]: [`${FhirCodeSystems.Loinc}|${panelCode}`],
    [ClaimConsent.actorIdentifier]: [organizationDid, location],
    [ClaimConsent.actorRole]: [roleClaim],
    [ClaimConsent.decision]: [sharing ? ConsentDecisions.Permit : ConsentDecisions.Deny],
    [ClaimConsent.status]: [sharing ? ConsentStatuses.Active : ConsentStatuses.Inactive],
  }
  const invalid = () => new Error('emergency_panel_consent_receipt_invalid')
  if (receipt?.resourceType !== 'Consent'
    || !/^[A-Za-z0-9.-]{1,64}$/u.test(receipt.id ?? '') || !claims
    || Object.entries(expected).some(([name, values]) => {
      const actual = claims[name]
      return !Array.isArray(actual) || actual.length !== values.length || actual.some((value, index) => value !== values[index])
    })) throw invalid()
  if (operation.kind === 'withdraw') return { state: 'withdrawn' as const }
  const ref = claims['Consent.provision.data[0].reference.reference']
  const meaning = claims['Consent.provision.data[0].meaning']
  const matched = Array.isArray(ref) && ref.length === 1 && typeof ref[0] === 'string'
    && /^QuestionnaireResponse\/[A-Za-z0-9.-]{1,64}\/_history\/([1-9][0-9]*)$/u.exec(ref[0])
  if (!matched || Number(matched[1]) !== operation.revision || !Array.isArray(meaning)
    || meaning.length !== 1 || meaning[0] !== 'instance') throw invalid()
  return { state: 'shared' as const, panelRevision: operation.revision }
}

type DraftEditorGrant = Readonly<{ subject: string; panelCode: string; editorDid: string; allowed: boolean }>

function validateDraftEditorReceipt(resource: DraftResponseResource | undefined, { subject, panelCode, editorDid, allowed }: DraftEditorGrant) {
  const expected = {
    [ClaimConsent.subject]: subject,
    [ClaimConsent.action]: `${FhirCodeSystems.Loinc}|${panelCode}`,
    [ClaimConsent.category]: emergencyPanelDraftCategory,
    [ClaimConsent.actorIdentifier]: editorDid,
    [ClaimConsent.decision]: allowed ? ConsentDecisions.Permit : ConsentDecisions.Deny,
    [ClaimConsent.status]: allowed ? ConsentStatuses.Active : ConsentStatuses.Inactive,
  }
  if (resource?.resourceType !== 'Consent' || Object.entries(expected).some(([key, value]) => {
    const actual = resource.meta?.claims?.[key]
    return !Array.isArray(actual) || actual.length !== 1 || actual[0] !== value
  })) throw new Error('emergency_panel_editor_receipt_invalid')
  return { state: allowed ? 'editing-granted' as const : 'editing-withdrawn' as const }
}

type DraftResponseResource = { resourceType?: string; id?: string; meta?: { claims?: Record<string, unknown> } }

function parseConditionCodeEvidence(subject: string, claims: Readonly<Record<string, readonly string[]>>,
  resources: readonly DraftResponseResource[] | undefined): PortalEmergencyConditionCode[] {
  const flat = Object.fromEntries(Object.entries(claims).map(([name, [value]]) => [name, value]))
  const references = decodeEmergencyDiagnosisSelection(subject, flat)
  if (!Array.isArray(resources) || resources.length !== references.length) {
    throw new Error('emergency_panel_diagnosis_receipt_invalid')
  }
  return resources.map((resource, index) => {
    const reference = `Condition/${resource?.id}`
    const claims = resource?.meta?.claims
    const codes = claims?.[ConditionClaim.Code]
    if (resource?.resourceType !== 'Condition' || reference !== references[index]
      || !claims || Object.keys(claims).length !== 1 || !Array.isArray(codes)
      || codes.length !== 1 || typeof codes[0] !== 'string' || !codes[0]) {
      throw new Error('emergency_panel_diagnosis_receipt_invalid')
    }
    return { reference, code: codes[0] }
  })
}


function parseResponse(body: unknown, input: DraftRequest) {
  const [entry, extra] = gatewayResponseEntries(body)
  const response = entry?.response as { status?: unknown; etag?: string } | undefined
  if (!entry || extra || entry.type !== 'QuestionnaireResponse' || response?.status !== '200') {
    throw new Error('emergency_panel_response_invalid')
  }
  const revision = Number(/^W\/"(0|[1-9][0-9]*)"$/u.exec(response.etag ?? '')?.[1])
  return validateDraftReceipt(entry.resource as DraftResponseResource | undefined, revision, input)
}

function validateDraftReceipt(resource: DraftResponseResource | undefined, revision: unknown, { subject, panelCode, operation }: DraftRequest) {
  const claims = resource?.meta?.claims
  if (resource?.resourceType !== 'QuestionnaireResponse' || !resource.id || !/^[A-Za-z0-9.-]{1,64}$/u.test(resource.id)
    || typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 0 || !claims
    || typeof claims !== 'object' || Array.isArray(claims)) {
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
