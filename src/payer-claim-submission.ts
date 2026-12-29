import {isDeepStrictEqual} from 'node:util'
import type {FhirResource} from 'fhir-data-utils-ts'
import {isFhirBearerToken, isFhirResourceId} from './fhir-http-response.js'
import {fetchPayerFhirJson, requirePayerFhirEndpoint} from './payer-fhir-http.js'

type ClaimSelection = Readonly<{
  identifier: Readonly<{system: string; value: string}>
  patient: string
  provider: string
  coverage: string
  encounter: string
}>

type ClaimSubmission = Readonly<{
  claim: FhirResource
  selection: ClaimSelection
  bearerToken: string
  /** Recheck billing authority for this exact closed encounter and approved Claim. */
  isCurrent(): Promise<boolean>
}>

type SubmissionResult = Readonly<{status: 'unavailable'}> | Readonly<{
  status: 'received'
  claimReference: string
  versionId?: string
}>

const unavailable = {status: 'unavailable'} as const
const reference = /^[^\s\p{Cc}]{1,256}$/u
const identifierSystem = /^[^\s\p{Cc}\\|$,]{1,256}$/u
const identifierValue = /^[A-Za-z0-9][A-Za-z0-9._~:-]{0,127}$/u

/** Use an enrolled billing endpoint that supports conditional Claim creation and a full response. */
export function createPayerClaimSubmissionClient(options: Readonly<{
  baseUrl: string
  insurerReference: string
  allowLoopbackHttp?: true
}>) {
  const endpoint = requirePayerFhirEndpoint(options.baseUrl, options.allowLoopbackHttp)
  endpoint.pathname = endpoint.pathname.replace(/\/+$/u, '') + '/Claim'
  const {insurerReference} = options
  if (!isReference(insurerReference)) throw new TypeError('An enrolled billing payer is required.')

  return {
    async submit({claim, selection, bearerToken, isCurrent}: ClaimSubmission): Promise<SubmissionResult> {
      const {identifier: {system, value}, patient, provider, coverage, encounter} = selection
      const body = JSON.stringify(claim)
      const approved = JSON.parse(body) as FhirResource
      if (typeof system !== 'string' || !identifierSystem.test(system) || typeof value !== 'string' || !identifierValue.test(value)
        || ![patient, provider, coverage, encounter].every(isReference)
        || !isFhirBearerToken(bearerToken) || typeof isCurrent !== 'function'
        || approved.resourceType !== 'Claim' || approved.status !== 'active' || approved.use !== 'claim'
        || referenceOf(approved.patient) !== patient || referenceOf(approved.provider) !== provider
        || referenceOf(approved.insurer) !== insurerReference) {
        throw new TypeError('An authorized billing Claim and exact selection are required.')
      }
      const identifiers = rows(approved.identifier).filter(identifier => identifier.system === system)
      const focal = rows(approved.insurance).filter(policy => policy.focal === true)
      if (identifiers.length !== 1 || identifiers[0]?.value !== value || focal.length !== 1
        || referenceOf(focal[0]?.coverage) !== coverage) {
        throw new TypeError('The billing Claim identifier and coverage must match the authorized selection.')
      }
      const items = rows(approved.item)
      if (items.length === 0 || items.some(item => {
        const encounters = rows(item.encounter)
        return encounters.length !== 1 || referenceOf(encounters[0]) !== encounter
      })) throw new TypeError('Every approved Claim item must refer to the selected encounter.')

      const condition = new URLSearchParams({identifier: system + '|' + value}).toString()
      try {
        if (await isCurrent() !== true) return unavailable
        const answer = record(await fetchPayerFhirJson(endpoint, bearerToken, body, condition))
        if (!answer || !isFhirResourceId(answer.id)) return unavailable
        const versionId = record(answer.meta)?.versionId
        if ((versionId !== undefined && !isFhirResourceId(versionId))
          || !isDeepStrictEqual(billingContent(answer), billingContent(approved))
          || await isCurrent() !== true) return unavailable
        return {status: 'received', claimReference: 'Claim/' + answer.id, ...(versionId ? {versionId} : {})}
      } catch {
        return unavailable
      }
    },
  }
}

function billingContent({id, meta, ...content}: Record<string, unknown>) {
  const {versionId, lastUpdated, ...clinicalMetadata} = record(meta) ?? {}
  return Object.keys(clinicalMetadata).length === 0 ? content : {...content, meta: clinicalMetadata}
}

function isReference(value: unknown): value is string {
  return typeof value === 'string' && reference.test(value)
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
}

function rows(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value)) return []
  const result = value.map(record)
  return result.every(row => row !== undefined) ? result : []
}

function referenceOf(value: unknown) {
  return record(value)?.reference
}
