import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { verifyPinnedJwt } from 'antifraud-data-utils-ts/clearing-house'
import { CryptographyService, type PublicJwk } from 'antifraud-data-utils-ts/cryptography'
import { CommunicationCategoryCodes, CommunicationClaim, FhirCodeSystems, HealthcareConsentPurposes, materializeClaimsFirstResourceToFhirR5, ResourceTypesFhirR4, type FhirResource } from 'fhir-data-utils-ts'
import { buildFhirParametersResourceFromSearchParams } from 'fhir-data-utils-ts/fhir-parameters'
import { ResearchStudyClaim } from 'fhir-data-utils-ts/research-study-r5'
import { buildProfessionalIdentityVpPayload } from 'sos-data-utils-ts/professional-smart'
import { buildScopeSmartCompositionAccess } from 'sos-data-utils-ts/consent-smart-scopes'
import { DataspaceSectors } from 'sos-data-utils-ts/dataspace-sectors'
import { buildPatientDeviceObservationScope, isPrintedPatientCardDid } from './registered-patient-device-scope.js'
import { HealthcareCoreSections } from 'sos-data-utils-ts/healthcare-sections'
import type { IncidentDeviceRead } from 'sos-data-utils-ts/incident-device-observation'
import type { AppInfo, PollOptions, RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { buildResearchStudyProfessionalSmartRequest } from 'sos-sdk-core-ts/research-study'
import { createIncidentDeviceClient } from 'sos-sdk-core-ts/incident-device-client'
import type { RegisteredSmartTokenAlgorithm } from './registered-did-keys.js'
import { buildIndividualSummaryRequestCommunication } from 'sos-sdk-core-ts/individual-summary-request'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { GatewayResponseEntryTypes, GatewayRouteFormats, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import { gatewayResponseEntries, RegisteredGatewayTransport, type VerifiedGatewaySecureAdapter } from './registered-gateway-transport.js'
import type { openServerProfileCustodyKeys } from './server-profile-custody-keys.js'

type Custody = Awaited<ReturnType<typeof openServerProfileCustodyKeys>>
type Options = Readonly<{
  baseUrl: string
  ctx: RouteContext
  actorDid: string
  providerDid: string
  clientId: string
  role: string
  bearerToken: string
  secureTransportAdapter: VerifiedGatewaySecureAdapter
  smartTokenVerification: Readonly<{
    algorithm: RegisteredSmartTokenAlgorithm
    resolveSigningJwk(providerDid: string): Promise<PublicJwk>
  }>
  appInfo?: AppInfo
  fetchImpl?: typeof fetch
  now?: () => Date
}> & Pick<Custody, 'signClientAssertion' | 'signIdentityPresentationJws'>

const invalidGrant = () => new Error('registered_research_study_grant_invalid')
const invalidIncidentGrant = () => new Error('registered_incident_device_grant_invalid')
const invalidPatientDeviceGrant = () => new Error('registered_patient_device_grant_invalid')
const employeeAssurance = 'urn:antifraud:acr:openid4vp:employee'
const deviceOperations = { list: 'r', associate: 'c', disassociate: 'u' } as const
export type PatientDeviceAccessOperation = keyof typeof deviceOperations
export type PatientDeviceEmergencyRequest = Readonly<{
  incidentId: string
  justification: string
} & (
  { subjectKind: 'human'; reasonCode: 'life-threatening' | 'serious-imminent-harm' | 'unconscious-or-incapacitated' }
  | { subjectKind: 'animal'; reasonCode: 'animal-emergency' }
)>
const object = (value: unknown): Record<string, unknown> | undefined =>
  value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
const cryptography = new CryptographyService({
  getRandomBytes: async length => randomBytes(length), randomUUID,
  digestString: async (value, algorithm) => createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex'),
})

export class RegisteredResearchStudyGatewayError extends Error {
  constructor(readonly status: number) { super(`registered_research_study_gateway_failed:${status}`) }
}

/** Performs scope-pinned exchanges through already opened registered employee custody. */
export class RegisteredResearchStudyClient {
  private readonly baseUrl: string
  private readonly tenantPath: string
  private readonly transport: RegisteredGatewayTransport

  constructor(private readonly options: Options) {
    const url = new URL(options.baseUrl)
    const loopback = url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)
    const { tenantId, jurisdiction, sector } = options.ctx
    if ((url.protocol !== 'https:' && !loopback) || url.username || url.password || url.search || url.hash || url.pathname !== '/'
      || !/^[A-Za-z0-9-]+$/u.test(tenantId) || tenantId.toLowerCase() === 'host'
      || !/^[A-Za-z]{2}(?:-[A-Za-z0-9]{1,3})?$/u.test(jurisdiction) || !/^[a-z0-9-]+$/u.test(sector)
      || !options.actorDid.startsWith('did:web:') || !options.clientId.trim() || !options.role.trim()
      || !options.providerDid.startsWith('did:web:') || options.secureTransportAdapter.gatewayDid !== options.providerDid
      || !options.bearerToken.trim()) throw new TypeError('registered_research_study_context_invalid')
    this.baseUrl = url.origin
    this.tenantPath = `/${tenantId}/cds-${jurisdiction}/v1/${sector}`
    this.transport = new RegisteredGatewayTransport({ ...options, baseUrl: this.baseUrl, errorPrefix: 'registered_research_study',
      submitError: status => new RegisteredResearchStudyGatewayError(status) })
  }

  /** Searches the governed research inbox for the bound assignment. */
  async readStudyInvitationCommunications(party: string, pollOptions?: PollOptions) {
    requirePractitionerRole(party)
    const parameters = buildFhirParametersResourceFromSearchParams({
      [CommunicationClaim.Category]: CommunicationCategoryCodes.Notification.attributeValue,
      [CommunicationClaim.Topic]: `${FhirCodeSystems.ActReason}|${HealthcareConsentPurposes.Research}`,
      recipient: party,
    })
    return this.searchInvitations('/individual/org.hl7.fhir.r4/Communication/_search', {
      resourceType: 'Bundle', type: 'search', entry: [{ request: { method: 'POST', url: 'Communication/_search' }, resource: parameters }],
    }, pollOptions)
  }

  /** Resolves assignments that still exist in the tenant ResearchStudy collection. */
  async readInvitedResearchStudies(party: string, pollOptions?: PollOptions) {
    requirePractitionerRole(party)
    return this.searchInvitations('/organization/org.hl7.fhir.r5/ResearchStudy/_search', {
      resourceType: 'Bundle', type: 'batch', data: [{ resource: { resourceType: 'Parameters', meta: { claims: { [ResearchStudyClaim.Party]: [party] } } } }],
    }, pollOptions)
  }

  private searchInvitations(path: string, body: Record<string, unknown>, pollOptions?: PollOptions) {
    const { actorDid, providerDid, clientId } = this.options
    const thid = randomUUID()
    return this.transport.exchange(`${this.tenantPath}${path}`, {
      thid, jti: thid, iss: actorDid, aud: providerDid, client_id: clientId, body,
    }, providerDid, pollOptions)
  }

  async requestStudyAccess(studyId: string, pollOptions?: PollOptions) {
    const { purpose, scopes: [scope] } = buildResearchStudyProfessionalSmartRequest(studyId)
    const reference = `ResearchStudy/${studyId.trim()}`
    const { token, claims } = await this.requestGrant({ purpose, scope, reference, invalid: invalidGrant }, pollOptions)
    if (claims.study !== reference) throw invalidGrant()
    return { status: 'fetched' as const, accessToken: token, studyReference: reference, scope }
  }

  /** Obtains one patient-scoped medical-device permission for a server-owned request. */
  async requestPatientDeviceAccess(subjectDid: string, operation: PatientDeviceAccessOperation, pollOptions?: PollOptions) {
    if (!Object.hasOwn(deviceOperations, operation)) throw invalidPatientDeviceGrant()
    const section = HealthcareCoreSections.MedicalDevices.attributeValue
    const scope = `organization/Composition.${deviceOperations[operation]}?${new URLSearchParams({ subject: subjectDid, section })}`
    return this.requestPatientDeviceGrant(subjectDid, scope, pollOptions)
  }

  /** Requests assignment authority for the employee's organization equipment. */
  async requestClinicalPatientDeviceAccess(subjectDid: string, operation: PatientDeviceAccessOperation, pollOptions?: PollOptions) {
    if (!Object.hasOwn(deviceOperations, operation)) throw invalidPatientDeviceGrant()
    const scope = `organization/${ResourceTypesFhirR4.DeviceUseStatement}.${deviceOperations[operation]}?${new URLSearchParams({ subject: subjectDid })}`
    return this.requestPatientDeviceGrant(subjectDid, scope, pollOptions, 'clinical-assignment')
  }

  async requestPatientDeviceObservationAccess(subjectDid: string, deviceReference: string, pollOptions?: PollOptions) {
    return this.requestPatientDeviceGrant(
      subjectDid, buildPatientDeviceObservationScope(subjectDid, deviceReference, invalidPatientDeviceGrant), pollOptions, 'observation-read',
    )
  }

  async requestPatientDeviceObservationWithdrawal(subjectDid: string, deviceReference: string, pollOptions?: PollOptions) {
    return this.requestPatientDeviceGrant(
      subjectDid, buildPatientDeviceObservationScope(subjectDid, deviceReference, invalidPatientDeviceGrant, 'withdraw'), pollOptions,
    )
  }

  /** Requests audited read access for one incident and patient. The bearer stays with the server caller. */
  async requestPatientDeviceEmergencyAccess(subjectDid: string, input: PatientDeviceEmergencyRequest, pollOptions?: PollOptions) {
    const { incidentId, subjectKind, reasonCode } = input
    const justification = input.justification.trim()
    const sector = subjectKind === 'animal' ? DataspaceSectors.AnimalCare : DataspaceSectors.HealthCare
    const resolvePrintedCard = isPrintedPatientCardDid(subjectDid)
    if (this.options.ctx.sector !== sector || (!resolvePrintedCard && !this.isIndexedPatient(subjectDid))
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/u.test(incidentId)
      || justification.length < 10 || justification.length > 500) throw invalidPatientDeviceGrant()
    const breakGlass = { incidentId, subjectKind, reasonCode, justification } as PatientDeviceEmergencyRequest
    const scope = buildScopeSmartCompositionAccess({ subjectDid, sections: ['*'] })
    const { token, claims, vpToken, grantReference, grantScope } = await this.requestGrant({
      purpose: HealthcareConsentPurposes.EmergencyTreatment, scope, reference: subjectDid,
      invalid: invalidPatientDeviceGrant, breakGlass, resolvePrintedCard,
    }, pollOptions)
    const { emergency_consent_id: emergencyConsentId, break_glass_authorization_id: authorizationId,
      emergency_consent_expires_at: consentExpiresAt, exp: expiresAt } = claims
    if (claims.acr !== employeeAssurance || claims.ledger_verified !== true || claims.vp_token !== vpToken
      || claims.emergency !== true || claims.break_glass_incident_id !== incidentId
      || typeof emergencyConsentId !== 'string' || !emergencyConsentId.trim()
      || typeof authorizationId !== 'string' || !authorizationId.trim()
      || typeof expiresAt !== 'number' || typeof consentExpiresAt !== 'string'
      || !(Date.parse(consentExpiresAt) >= expiresAt * 1000)) throw invalidPatientDeviceGrant()
    return { accessToken: token, subjectDid: grantReference, scope: grantScope, expiresAt, emergencyConsentId, authorizationId }
  }

  /** Read only references assigned to the devices section under the held grant. */
  async readPatientEmergencyMonitoringReferences(grant: Readonly<{
    subjectDid: string; accessToken: string; authorizationId: string
  }>, pollOptions?: PollOptions): Promise<FhirResource[]> {
    const { subjectDid, accessToken, authorizationId } = grant
    const { actorDid, clientId, providerDid, ctx } = this.options
    if (![DataspaceSectors.HealthCare, DataspaceSectors.AnimalCare].some(sector => sector === ctx.sector)
      || !this.isIndexedPatient(subjectDid) || !authorizationId) throw invalidPatientDeviceGrant()
    const { algorithm, resolveSigningJwk } = this.options.smartTokenVerification
    const key = await resolveSigningJwk(providerDid)
    if (!('alg' in key) || key.alg !== algorithm) throw invalidPatientDeviceGrant()
    const now = this.now()
    const claims = await verifyPinnedJwt(accessToken, { keys: [key] }, providerDid, now, { audience: providerDid, cryptography })
    if (claims.aud !== providerDid || claims.sub !== actorDid || claims.client_id !== clientId
      || claims.scope !== buildScopeSmartCompositionAccess({ subjectDid, sections: ['*'] })
      || claims.purpose !== HealthcareConsentPurposes.EmergencyTreatment || claims.emergency !== true
      || claims.ledger_verified !== true || claims.break_glass_authorization_id !== authorizationId
      || typeof claims.exp !== 'number' || claims.exp <= now) throw invalidPatientDeviceGrant()

    const section = HealthcareCoreSections.MedicalDevices
    const request = buildIndividualSummaryRequestCommunication({
      subjectId: subjectDid, requesterId: actorDid, recipient: providerDid, thid: randomUUID(), sections: [section.attributeValue],
    })
    const path = buildTenantResourceActionPath({
      ...ctx, version: 'v1', section: GatewayRouteSections.Individual, format: GatewayRouteFormats.FhirApi,
      resourceType: ResourceTypesFhirR4.Communication, action: '_batch',
    })
    const { poll } = await this.transport.exchange(path, {
      ...request, type: 'application/didcomm-plain+json', iss: actorDid, aud: providerDid, client_id: clientId, jti: randomUUID(),
    }, providerDid, pollOptions, accessToken)
    const [entry, extra] = gatewayResponseEntries(poll.body)
    const summary = object(entry?.resource)
    if (extra || entry?.type !== GatewayResponseEntryTypes.BundleSummary
      || summary?.resourceType !== ResourceTypesFhirR4.Bundle || summary.type !== 'document'
      || !Array.isArray(summary.entry)) throw invalidPatientDeviceGrant()
    const composition = object(object(summary.entry[0])?.resource)
    if (composition?.resourceType !== ResourceTypesFhirR4.Composition || object(composition.subject)?.reference !== subjectDid
      || !Array.isArray(composition.section)) throw invalidPatientDeviceGrant()
    const references = new Set<string>()
    for (const rawSection of composition.section) {
      const row = object(rawSection)
      const codings = object(row?.code)?.coding
      if (!Array.isArray(codings) || !Array.isArray(row?.entry)
        || !codings.some(item => object(item)?.system === section.system && object(item)?.code === section.code)) continue
      for (const item of row.entry) {
        const reference = object(item)?.reference
        if (typeof reference === 'string') references.add(reference)
      }
    }
    const result = []
    const ids = new Set<string>()
    for (const rawEntry of summary.entry.slice(1)) {
      const row = object(rawEntry)
      const resource = object(row?.resource)
      const id = resource?.id
      if (resource?.resourceType !== ResourceTypesFhirR4.DocumentReference || typeof id !== 'string'
        || !(references.has(`DocumentReference/${id}`) || typeof row?.fullUrl === 'string' && references.has(row.fullUrl))) continue
      if (ids.has(id)) throw invalidPatientDeviceGrant()
      ids.add(id)
      const document = materializeClaimsFirstResourceToFhirR5(resource)
      if (object(document.subject)?.reference !== subjectDid) throw invalidPatientDeviceGrant()
      if (document.status === 'current') result.push(document)
    }
    return result
  }

  private isIndexedPatient(subjectDid: string) {
    const prefix = `${this.options.providerDid}:individual:multibase:`
    return /^did:web:[^\s/?#]{1,1015}$/u.test(subjectDid) && subjectDid.startsWith(prefix)
      && /^[A-Za-z0-9_-]+$/u.test(subjectDid.slice(prefix.length))
  }

  private async requestPatientDeviceGrant(subjectDid: string, scope: string, pollOptions?: PollOptions, authority: 'delegated' | 'clinical-assignment' | 'observation-read' = 'delegated') {
    const resolvePrintedCard = authority !== 'delegated' && isPrintedPatientCardDid(subjectDid)
    if (![DataspaceSectors.HealthCare, DataspaceSectors.AnimalCare, DataspaceSectors.AnimalTech, 'health-index', 'animal-index'].includes(this.options.ctx.sector)
      || (!resolvePrintedCard && !this.isIndexedPatient(subjectDid))) throw invalidPatientDeviceGrant()
    const { token, claims, vpToken, grantReference, grantScope } = await this.requestGrant({
      purpose: HealthcareConsentPurposes.Treatment, scope, reference: subjectDid, invalid: invalidPatientDeviceGrant, resolvePrintedCard,
    }, pollOptions)
    if (claims.acr !== employeeAssurance || claims.ledger_verified !== true || claims.emergency === true
      || claims.break_glass_incident_id !== undefined || claims.vp_token !== vpToken) throw invalidPatientDeviceGrant()
    if (authority === 'clinical-assignment' ? claims.consent_ids !== undefined
      : !Array.isArray(claims.consent_ids) || !claims.consent_ids.length
        || claims.consent_ids.some(id => typeof id !== 'string' || !id.trim())) throw invalidPatientDeviceGrant()
    return { accessToken: token, subjectDid: grantReference, scope: grantScope }
  }

  /** The Gateway checks the incident and its current sharing revision for every reading. */
  async readIncidentHeartRate(input: IncidentDeviceRead, signal?: AbortSignal) {
    if (this.options.ctx.sector !== 'health-care' || !/^did:web:[^\s/?#]{1,1015}$/u.test(input.subjectDid)
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/u.test(input.incidentId)) throw invalidIncidentGrant()
    const { subjectDid, incidentId } = input
    const scope = buildScopeSmartCompositionAccess({
      subjectDid, sections: [HealthcareCoreSections.VitalSigns.attributeValue], accessVerb: 'r',
    })
    const { token, claims } = await this.requestGrant({
      purpose: HealthcareConsentPurposes.Treatment, scope, reference: subjectDid, invalid: invalidIncidentGrant,
    })
    if (claims.ledger_verified !== true || !Array.isArray(claims.consent_ids) || !claims.consent_ids.length
      || claims.consent_ids.some(id => typeof id !== 'string' || !id.trim())) throw invalidIncidentGrant()

    const fetchImpl = this.options.fetchImpl ?? fetch
    const client = createIncidentDeviceClient(this.options.ctx, (path, body, requestSignal) =>
      fetchImpl(`${this.baseUrl}${path}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
        body: JSON.stringify(body), redirect: 'error', cache: 'no-store', signal: requestSignal,
      }))
    return client.latest({ subjectDid, incidentId }, signal)
  }

  private async requestGrant(input: Readonly<{
    purpose: string; scope: string; reference: string; invalid(): Error; breakGlass?: PatientDeviceEmergencyRequest;
    resolvePrintedCard?: boolean;
  }>, pollOptions?: PollOptions) {
    const { purpose, scope, reference, invalid } = input
    const { actorDid, clientId, providerDid, role } = this.options
    const issuedAt = this.now()
    const thid = randomUUID()
    const path = `${this.tenantPath}/identity/openid/smart/token`
    const audience = `${this.baseUrl}${path}`
    const [assertion, vpToken] = await Promise.all([
      this.options.signClientAssertion({ clientId, audience, issuedAt, jti: randomUUID() }),
      this.options.signIdentityPresentationJws({ claims: buildProfessionalIdentityVpPayload({
        clientId, actorDid, role, additionalPayload: { iss: clientId, sub: actorDid, aud: providerDid, iat: issuedAt, exp: issuedAt + 300, jti: randomUUID() },
      }) }),
    ])
    const result = await this.transport.exchange(path, {
      thid, jti: thid, iss: actorDid, aud: audience, client_id: clientId,
      body: { client_id: clientId, sub: actorDid, id_token: this.options.bearerToken, client_assertion: assertion,
        client_assertion_type: 'private_key_jwt', vp_token: vpToken, acr_values: employeeAssurance,
        purpose, scope, expires_in: 300, token_type: 'Bearer', ...(input.breakGlass && { break_glass: input.breakGlass }) },
    }, providerDid, pollOptions)
    const envelope = object(result.poll.body)
    const body = object(envelope?.body)
    const token = body?.access_token
    const grantReference = input.resolvePrintedCard ? body?.subject : reference
    if (typeof grantReference !== 'string' || (input.resolvePrintedCard && !this.isIndexedPatient(grantReference))) throw invalid()
    let grantScope = scope
    if (input.resolvePrintedCard) {
      grantScope = scope.split(/\s+/u).map(item => {
        const [capability, query] = item.split('?')
        const parameters = new URLSearchParams(query)
        parameters.set('subject', grantReference)
        return `${capability}?${parameters}`
      }).join(' ')
    }
    if (envelope?.jti !== thid || typeof token !== 'string' || body?.token_type !== 'Bearer'
      || body.subject !== grantReference || body.scope !== grantScope) throw invalid()
    const { algorithm, resolveSigningJwk } = this.options.smartTokenVerification
    const key = await resolveSigningJwk(providerDid)
    if (!('alg' in key) || key.alg !== algorithm) throw invalid()
    const now = this.now()
    const claims = await verifyPinnedJwt(token, { keys: [key] }, providerDid, now, { audience: providerDid, cryptography })
    if (claims.aud !== providerDid || claims.sub !== actorDid || claims.client_id !== clientId
      || claims.purpose !== purpose || claims.scope !== grantScope
      || typeof claims.jti !== 'string' || !claims.jti || typeof claims.iat !== 'number' || !Number.isSafeInteger(claims.iat)
      || claims.iat < issuedAt - 60 || typeof claims.exp !== 'number' || !Number.isSafeInteger(claims.exp)
      || claims.exp > claims.iat + 300) throw invalid()
    return { token, claims, vpToken, grantReference, grantScope }
  }

  private now() {
    const seconds = Math.floor((this.options.now?.() ?? new Date()).getTime() / 1000)
    if (!Number.isSafeInteger(seconds) || seconds < 0) throw new TypeError('registered_research_study_clock_invalid')
    return seconds
  }
}

function requirePractitionerRole(value: string) {
  if (typeof value !== 'string' || !/^PractitionerRole\/[A-Za-z0-9.-]{1,64}$/u.test(value)) {
    throw new TypeError('registered_research_party_invalid')
  }
}
