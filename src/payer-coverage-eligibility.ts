import {
  correlateCoverageEligibilityResponse,
  coverageEligibilityRequestFlatToFhir,
  CoverageEligibilityRequestClaim,
  type FhirResource,
} from 'fhir-data-utils-ts'
import {isFhirBearerToken, isFhirResourceId} from './fhir-http-response.js'
import {fetchPayerFhirJson, requirePayerFhirEndpoint} from './payer-fhir-http.js'

type EligibilityClaims = Parameters<typeof coverageEligibilityRequestFlatToFhir>[0]
type EligibilityQuery = Readonly<{requestId: string; claims: Readonly<EligibilityClaims>; bearerToken: string}>
type BenefitProjection<T> = Readonly<{status: 'available'; value: T}> | Readonly<{status: 'unavailable'}>
type EligibilityResult<T> =
  | Readonly<{status: 'answered'; claims: Readonly<EligibilityClaims>; benefits?: BenefitProjection<T>}>
  | Readonly<{status: 'unavailable'}>

/** The hosting service resolves the enrolled payer endpoint and authorizes each query before calling. */
export function createPayerCoverageEligibilityClient<Benefits extends object>(options: Readonly<{
  endpoint: string
  insurerReference: string
  allowLoopbackHttp?: true
  projectBenefits?(request: Readonly<EligibilityClaims>, requestReference: string, response: FhirResource): Benefits
}>) {
  const endpoint = requirePayerFhirEndpoint(options.endpoint, options.allowLoopbackHttp)
  const {insurerReference, projectBenefits} = options
  if (!insurerReference.trim()) throw new TypeError('An enrolled payer reference is required.')

  return {
    async query({requestId, claims: submittedClaims, bearerToken}: EligibilityQuery): Promise<EligibilityResult<Benefits>> {
      const claims = {...submittedClaims}
      if (claims[CoverageEligibilityRequestClaim.Insurer] !== insurerReference) {
        throw new TypeError('The eligibility request does not match the enrolled payer.')
      }
      if (!isFhirResourceId(requestId) || !isFhirBearerToken(bearerToken)
        || claims[CoverageEligibilityRequestClaim.Status] !== 'active') {
        throw new TypeError('An active eligibility request and an authorized payer credential are required.')
      }
      const body = JSON.stringify({...coverageEligibilityRequestFlatToFhir(claims), id: requestId})
      try {
        const answer = await fetchPayerFhirJson(endpoint, bearerToken, body)
        if (!answer) return {status: 'unavailable'}
        const requestReference = 'CoverageEligibilityRequest/' + requestId
        const resource = answer as FhirResource
        const correlated = correlateCoverageEligibilityResponse(claims, requestReference, resource)
        if (!projectBenefits) return {status: 'answered', claims: correlated}
        try {
          const value = projectBenefits(claims, requestReference, resource)
          return {status: 'answered', claims: correlated, benefits: {status: 'available', value}}
        } catch {
          return {status: 'answered', claims: correlated, benefits: {status: 'unavailable'}}
        }
      } catch {
        return {status: 'unavailable'}
      }
    },
  }
}
