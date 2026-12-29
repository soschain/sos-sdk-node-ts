import type {FhirResource} from 'fhir-data-utils-ts'
import {isFhirBearerToken, isFhirResourceId} from './fhir-http-response.js'
import {fetchPayerFhirJson, requirePayerFhirEndpoint} from './payer-fhir-http.js'

type ClaimCorrelation = Readonly<{claim: string; patient: string; insurer: string}>
type AdjudicationRead = Readonly<{
  responseId: string
  versionId?: string
  expected: ClaimCorrelation
  bearerToken: string
  isCurrent(): Promise<boolean>
}>
type AdjudicationResult<Projection> =
  | Readonly<{status: 'adjudicated'; responseId: string; versionId?: string; adjudication: Projection}>
  | Readonly<{status: 'unavailable'}>

const referenceShape = /^[^\s\p{Cc}]{1,256}$/u

/**
 * Reads an already issued payer ClaimResponse using the enrolled FHIR base.
 * The caller resolves the claim, response identifier and current billing authority on the server.
 */
export function createPayerClaimAdjudicationClient<Projection extends object>(options: Readonly<{
  baseUrl: string
  insurerReference: string
  allowLoopbackHttp?: true
  projectAdjudication(expected: ClaimCorrelation, response: FhirResource): Projection
}>) {
  const base = requirePayerFhirEndpoint(options.baseUrl, options.allowLoopbackHttp)
  const {insurerReference, projectAdjudication} = options
  if (!isPayerReference(insurerReference)) throw new TypeError('An enrolled payer reference is required.')

  return {
    async read({responseId, versionId, expected, bearerToken, isCurrent}: AdjudicationRead): Promise<AdjudicationResult<Projection>> {
      const correlation = Object.freeze({...expected})
      if (correlation.insurer !== insurerReference) throw new TypeError('The claim does not match the enrolled payer.')
      if (!isFhirResourceId(responseId) || (versionId !== undefined && !isFhirResourceId(versionId))
        || !isPayerReference(correlation.claim) || !isPayerReference(correlation.patient)
        || !isFhirBearerToken(bearerToken) || typeof isCurrent !== 'function') {
        throw new TypeError('A bound payer claim response and current billing authorization are required.')
      }
      const endpoint = new URL(base)
      endpoint.pathname = endpoint.pathname.replace(/\/+$/u, '') + '/ClaimResponse/' + responseId
        + (versionId === undefined ? '' : '/_history/' + versionId)

      try {
        if (await isCurrent() !== true) return {status: 'unavailable'}
        const answer = await fetchPayerFhirJson(endpoint, bearerToken)
        if (!answer || typeof answer !== 'object' || Array.isArray(answer)) return {status: 'unavailable'}
        const response = answer as FhirResource
        const observedVersion = response.meta?.versionId
        if (response.resourceType !== 'ClaimResponse' || response.id !== responseId
          || response.status !== 'active' || response.use !== 'claim' || response.outcome !== 'complete'
          || (versionId !== undefined && observedVersion !== versionId)
          || (observedVersion !== undefined && !isFhirResourceId(observedVersion))
          || !matchesReference(response.request, correlation.claim) || !matchesReference(response.patient, correlation.patient)
          || !matchesReference(response.insurer, correlation.insurer) || await isCurrent() !== true) {
          return {status: 'unavailable'}
        }
        const adjudication = projectAdjudication(correlation, response)
        if (!adjudication || await isCurrent() !== true) return {status: 'unavailable'}
        return {status: 'adjudicated', responseId, ...(observedVersion ? {versionId: observedVersion} : {}), adjudication}
      } catch {
        return {status: 'unavailable'}
      }
    },
  }
}

function isPayerReference(value: unknown): value is string {
  return typeof value === 'string' && referenceShape.test(value)
}

function matchesReference(value: unknown, expected: string): boolean {
  return !!value && typeof value === 'object' && 'reference' in value && value.reference === expected
}
