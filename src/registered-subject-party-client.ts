import { randomUUID } from 'node:crypto'
import { ClaimConsent, RelatedPersonClaim, ResourceTypesFhirR4 } from 'fhir-data-utils-ts'
import { buildSubjectPermissionConsentSearchBundle } from 'sos-data-utils-ts/multichannel-permission-forms'
import { Format, HttpMediaTypes, HttpStatusCodes } from 'sos-data-utils-ts/bff-wire-contract'
import { BundleTypes, type BundleJsonApi } from 'sos-data-utils-ts/bundle-contract'
import { GatewayResponseEntryTypes, GatewayResourceLifecycleStatuses, GatewayRouteSections } from 'sos-data-utils-ts/gateway-response-contract'
import { LifecycleRequestType } from 'sos-data-utils-ts/gateway-resource-flow-examples'
import type { RouteContext } from 'sos-data-utils-ts/gateway-transport-contract'
import { extractBundleSearchResources, unwrapBundleLikeResponseBody } from 'sos-sdk-core-ts/gateway-response-reader'
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing'
import { RegisteredGatewayTransport, type VerifiedGatewaySecureAdapter } from './registered-gateway-transport.js'

type RegisteredSubjectPartyOptions = Readonly<{
  baseUrl: string
  route: RouteContext
  providerDid: string
  actorDid: string
  clientId: string
  bearerToken: string
  adapter: VerifiedGatewaySecureAdapter
  fetchImpl?: typeof fetch
}>

type RelatedPersonMutation = Readonly<{ subjectDid: string; resource: Record<string, unknown> }>

const didWeb = /^did:web:[^\s/?#]{1,1015}$/u
const segment = /^[A-Za-z0-9][A-Za-z0-9._-]*$/u
const prefix = 'registered_subject_party'

function record(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
}

function validateSubject(subjectDid: string): void {
  if (!didWeb.test(subjectDid)) throw new TypeError(`${prefix}_subject_invalid`)
}

function confirmMutation(result: unknown, expected: number): void {
  const { data } = unwrapBundleLikeResponseBody(result)
  if (!Array.isArray(data) || data.length !== expected || data.some(entry => {
    const status = record(record(entry)?.response)?.status
    return typeof status !== 'string' && typeof status !== 'number' || !/^2\d{2}$/u.test(String(status))
  })) throw new Error(`${prefix}_receipt_invalid`)
}

function relatedPersonClaim(resource: Record<string, unknown>, key: string): unknown {
  const claims = record(record(resource.meta)?.claims)
  const context = claims?.['@context']
  return claims?.[key] ?? (typeof context === 'string' ? claims?.[`${context.replace(/\.$/u, '')}.${key}`] : undefined)
}

/** Subject-scoped permissions and contact operations over the opened actor's verified Gateway transport. */
export function createRegisteredSubjectPartyClient(options: RegisteredSubjectPartyOptions) {
  const { route, actorDid, providerDid, clientId, adapter, bearerToken, fetchImpl } = options
  const url = URL.parse(options.baseUrl)
  const loopback = url && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (!url || (url.protocol !== 'https:' && !(loopback && url.protocol === 'http:'))
    || url.username || url.password || url.search || url.hash || adapter.gatewayDid !== providerDid
    || !didWeb.test(providerDid) || !didWeb.test(actorDid) || !clientId.trim() || /\s/u.test(clientId)
    || !/^[A-Za-z0-9._~+/=-]+$/u.test(bearerToken)
    || ![route.tenantId, route.jurisdiction, route.sector].every(value => segment.test(value))) {
    throw new TypeError(`${prefix}_profile_invalid`)
  }

  const deny = (status: number) => Object.assign(new Error(`${prefix}_gateway_denied`), { status })
  const transport = new RegisteredGatewayTransport({
    baseUrl: url.href.replace(/\/+$/u, ''), bearerToken, secureTransportAdapter: adapter, fetchImpl,
    errorPrefix: prefix, submitError: deny,
  })

  async function execute(
    resourceType: 'Consent' | 'RelatedPerson' | 'Communication',
    action: '_batch' | '_search' | '_purge',
    body: Record<string, unknown>,
    format = Format.FHIR_R4 as typeof Format.FHIR_R4 | typeof Format.FHIR_API,
  ): Promise<unknown> {
    const path = buildTenantResourceActionPath({
      ...route, version: 'v1', section: GatewayRouteSections.Individual, format, resourceType, action,
    })
    const thid = randomUUID()
    const message = {
      iss: actorDid, aud: providerDid, client_id: clientId, thid, jti: randomUUID(),
      type: resourceType === 'Consent' ? Format.FHIR_R4 + '.Bundle' : HttpMediaTypes.DidcommPlainJson,
      body,
    }
    const submitted = await transport.post(path, message)
    if (submitted.status !== HttpStatusCodes.Accepted) throw deny(submitted.status)
    return (await transport.poll(path, message, providerDid, { intervalMs: 50, timeoutMs: 8000 })).body
  }

  function readConsent(subjectDid: string) {
    validateSubject(subjectDid)
    return execute('Communication', '_batch', buildSubjectPermissionConsentSearchBundle(subjectDid))
  }

  function readContacts(subjectDid: string) {
    validateSubject(subjectDid)
    return execute('RelatedPerson', '_search', {
      resourceType: ResourceTypesFhirR4.Parameters,
      parameter: [{ name: 'patient', valueString: subjectDid }],
    })
  }

  async function changeContact({ subjectDid, resource }: RelatedPersonMutation, purge: boolean) {
    validateSubject(subjectDid)
    const id = resource.id
    if (typeof id !== 'string' || !segment.test(id)) throw new TypeError(`${prefix}_contact_id_invalid`)
    const identifier = relatedPersonClaim(resource, RelatedPersonClaim.Identifier)
    const claims = record(record(resource.meta)?.claims)
    if (resource.resourceType !== ResourceTypesFhirR4.RelatedPerson || !claims
      || relatedPersonClaim(resource, RelatedPersonClaim.Patient) !== subjectDid
      || typeof identifier !== 'string' || !identifier.trim()) {
      throw new TypeError(`${prefix}_contact_subject_mismatch`)
    }
    const status = purge ? GatewayResourceLifecycleStatuses.Purged : GatewayResourceLifecycleStatuses.Inactive
    const mutation = await execute('RelatedPerson', purge ? '_purge' : '_batch', {
      resourceType: ResourceTypesFhirR4.Bundle,
      type: BundleTypes.batch,
      entry: [{
        ...(purge ? { type: LifecycleRequestType.RelatedPersonPurge } : {}),
        request: { method: 'POST' },
        resource: {
          resourceType: ResourceTypesFhirR4.RelatedPerson,
          id,
          meta: { status, claims: { ...claims, [RelatedPersonClaim.Active]: 'false' } },
        },
      }],
    }, Format.FHIR_API)
    confirmMutation(mutation, 1)
    const mutationData = unwrapBundleLikeResponseBody(mutation).data as unknown[]
    const receipt = record(record(mutationData[0])?.resource)
    if (receipt?.resourceType !== ResourceTypesFhirR4.RelatedPerson || receipt.id !== id
      || relatedPersonClaim(receipt, RelatedPersonClaim.Patient) !== subjectDid) {
      throw new Error(`${prefix}_receipt_invalid`)
    }

    const readback = await readContacts(subjectDid)
    const data = unwrapBundleLikeResponseBody(readback).data
    if (!Array.isArray(data) || data.some(entry => record(entry)?.type !== GatewayResponseEntryTypes.RelatedPersonSearch)) {
      throw new Error(`${prefix}_contact_readback_invalid`)
    }
    const matching = extractBundleSearchResources({ data }).map(row => record(row.resource) ?? row)
      .filter(row => row.id === id)
    if (purge ? matching.length !== 0 : matching.length !== 1
      || record(matching[0]?.meta)?.status !== status
      || relatedPersonClaim(matching[0]!, RelatedPersonClaim.Patient) !== subjectDid) {
      throw new Error(`${prefix}_contact_readback_invalid`)
    }
    return readback
  }

  return {
    readConsent,
    readContacts,
    disableContact: (input: RelatedPersonMutation) => changeContact(input, false),
    purgeContact: (input: RelatedPersonMutation) => changeContact(input, true),

    async saveConsent({ subjectDid, bundle }: Readonly<{ subjectDid: string; bundle: BundleJsonApi }>) {
      validateSubject(subjectDid)
      if (bundle.resourceType !== ResourceTypesFhirR4.Bundle
        || (bundle.type !== BundleTypes.batch && bundle.type !== 'searchset')
        || !Array.isArray(bundle.data) || !bundle.data.length
        || bundle.data.some(entry => entry?.resource?.resourceType !== ResourceTypesFhirR4.Consent
          || entry.resource.meta?.claims?.[ClaimConsent.subject] !== subjectDid)) {
        throw new TypeError(`${prefix}_consent_subject_mismatch`)
      }
      // Editors retain untouched readback entries beside explicit mutations.
      const changes = bundle.type === 'searchset' ? bundle.data.filter(entry => entry.request) : bundle.data
      if (!changes.length) throw new TypeError(`${prefix}_consent_mutation_required`)
      confirmMutation(await execute('Consent', '_batch', { ...bundle, type: BundleTypes.batch, data: changes }), changes.length)
      return readConsent(subjectDid)
    },

    async saveContact({ subjectDid, resource }: Readonly<{ subjectDid: string; resource: Record<string, unknown> }>) {
      validateSubject(subjectDid)
      const claims = record(record(resource.meta)?.claims)
      const identifier = claims?.[RelatedPersonClaim.Identifier]
      if (resource.resourceType !== ResourceTypesFhirR4.RelatedPerson || claims?.[RelatedPersonClaim.Patient] !== subjectDid
        || typeof identifier !== 'string' || !identifier.trim()) {
        throw new TypeError(`${prefix}_contact_subject_mismatch`)
      }
      const communicationId = `urn:uuid:${randomUUID()}`
      const result = await execute('Communication', '_batch', {
        resourceType: ResourceTypesFhirR4.Bundle,
        type: BundleTypes.batch,
        entry: [{
          request: { method: 'POST', url: `individual/${Format.FHIR_R4}/Communication` },
          resource: {
            resourceType: ResourceTypesFhirR4.Communication,
            status: 'completed',
            identifier: [{ value: communicationId }],
            subject: { reference: subjectDid },
            sent: new Date().toISOString(),
            payload: [{ contentAttachment: {
              contentType: HttpMediaTypes.FhirJson,
              title: 'related-person.json',
              data: Buffer.from(JSON.stringify(resource), 'utf8').toString('base64'),
            } }],
          },
        }],
      })
      confirmMutation(result, 1)
      return readContacts(subjectDid)
    },
  }
}
