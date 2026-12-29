import type {FhirBundle} from 'fhir-data-utils-ts'
import {isFhirBearerToken, isFhirResourceId} from './fhir-http-response.js'
import {fetchPayerFhirJson, requirePayerFhirEndpoint} from './payer-fhir-http.js'

type PriorAuthorizationSelection = Readonly<{
  patient: string
  provider: string
  coverage: string
  claim: string
  itemSequence: number
}>
type PriorAuthorizationInquiry = Readonly<{
  bundle: FhirBundle
  selection: PriorAuthorizationSelection
  bearerToken: string
  /** Recheck the exact inquiry Bundle and selected authorization against current server-side authority. */
  isCurrent(): Promise<boolean>
}>
type InquiryResult = Readonly<{status: 'unavailable'}> | Readonly<{
  status: 'matched'
  responseId: string
  itemSequence: number
  reviewActionCode: string
  authorizationReference?: string
}>

const reviewAction = 'http://hl7.org/fhir/us/davinci-pas/StructureDefinition/extension-reviewAction'
const reviewActionCode = reviewAction + 'Code'
const reviewCodeSystem = 'https://codesystem.x12.org/005010/306'
const unavailable = {status: 'unavailable'} as const

/** Send a manual PAS 2.2 inquiry for an authorization already selected by the EHR or billing authority. */
export function createPayerPriorAuthorizationInquiryClient(options: Readonly<{
  baseUrl: string
  insurerReference: string
  allowLoopbackHttp?: true
}>) {
  const endpoint = requirePayerFhirEndpoint(options.baseUrl, options.allowLoopbackHttp)
  endpoint.pathname = endpoint.pathname.replace(/\/+$/u, '') + '/Claim/$inquire'
  const {insurerReference} = options
  if (!isReference(insurerReference)) throw new TypeError('An enrolled PAS payer is required.')

  return {
    async inquire({bundle, selection: suppliedSelection, bearerToken, isCurrent}: PriorAuthorizationInquiry): Promise<InquiryResult> {
      const selection = Object.freeze({...suppliedSelection})
      const body = JSON.stringify(bundle)
      const [claim, ...supportingResources] = collectionEntries(JSON.parse(body))
      if (claim?.resourceType !== 'Claim' || supportingResources.some(resource => resource.resourceType === 'Claim')
        || ![selection.patient, selection.provider, selection.coverage, selection.claim].every(isReference)
        || !Number.isSafeInteger(selection.itemSequence) || selection.itemSequence < 1
        || !isFhirBearerToken(bearerToken) || typeof isCurrent !== 'function'
        || claim.status !== 'active' || claim.use !== 'preauthorization'
        || record(claim.patient)?.reference !== selection.patient || record(claim.insurer)?.reference !== insurerReference
        || record(claim.provider)?.reference !== selection.provider || !hasFocalCoverage(claim, selection.coverage)) {
        throw new TypeError('An authorized PAS inquiry Bundle and exact service selection are required.')
      }
      try {
        if (await isCurrent() !== true) return unavailable
        const answer = record(await fetchPayerFhirJson(endpoint, bearerToken, body))
        if (answer?.resourceType !== 'Parameters') return unavailable
        const matches = rows(answer.parameter).filter(parameter => parameter.name === 'return')
          .flatMap(parameter => {
            const [first, ...others] = collectionEntries(parameter.resource)
            return first?.resourceType === 'ClaimResponse' && others.every(resource => resource.resourceType !== 'ClaimResponse')
              ? [first] : []
          }).filter(response => response.use === 'preauthorization'
            && record(response.request)?.reference === selection.claim && record(response.patient)?.reference === selection.patient
            && record(response.insurer)?.reference === insurerReference && hasFocalCoverage(response, selection.coverage))
        const [response] = matches
        if (matches.length !== 1 || !response || response.status !== 'active' || response.outcome !== 'complete'
          || !isFhirResourceId(response.id)
          || (response.error !== undefined && (!Array.isArray(response.error) || response.error.length > 0))) return unavailable
        const item = only(rows(response.item).filter(row => row.itemSequence === selection.itemSequence))
        const review = only(rows(item?.adjudication).flatMap(row => rows(row.extension)).filter(ext => ext.url === reviewAction))
        const codeElement = only(rows(review?.extension).filter(ext => ext.url === reviewActionCode))
        const code = only(rows(record(codeElement?.valueCodeableConcept)?.coding).filter(coding => coding.system === reviewCodeSystem))?.code
        const number = only(rows(review?.extension).filter(ext => ext.url === 'number'))?.valueString
        if (typeof code !== 'string' || !/^[A-Z0-9]{1,3}$/u.test(code) || await isCurrent() !== true) return unavailable
        return {status: 'matched', responseId: response.id, itemSequence: selection.itemSequence, reviewActionCode: code,
          ...(isReference(number) ? {authorizationReference: number} : {})}
      } catch {
        return unavailable
      }
    },
  }
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
}

function rows(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value.flatMap(entry => {
    const row = record(entry)
    return row ? [row] : []
  }) : []
}

function collectionEntries(value: unknown) {
  const bundle = record(value)
  if (bundle?.resourceType !== 'Bundle' || bundle.type !== 'collection' || !Array.isArray(bundle.entry)) return []
  const resources = bundle.entry.map(entry => record(record(entry)?.resource))
  return resources.every(resource => resource !== undefined) ? resources : []
}

function only<T>(values: readonly T[]) {
  return values.length === 1 ? values[0] : undefined
}

function hasFocalCoverage(resource: Record<string, unknown>, expected: string) {
  const focal = only(rows(resource.insurance).filter(row => row.focal === true))
  return record(focal?.coverage)?.reference === expected
}

function isReference(value: unknown): value is string {
  return typeof value === 'string' && /^[^\s\p{Cc}]{1,256}$/u.test(value)
}
