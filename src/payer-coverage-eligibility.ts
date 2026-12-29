import {
  correlateCoverageEligibilityResponse,
  coverageEligibilityRequestFlatToFhir,
  CoverageEligibilityRequestClaim,
  type FhirResource,
} from 'fhir-data-utils-ts'
import {isFhirBearerToken, isFhirResourceId, readFhirJson} from './fhir-http-response.js'

type EligibilityClaims = Parameters<typeof coverageEligibilityRequestFlatToFhir>[0]
type EligibilityQuery = Readonly<{requestId: string; claims: Readonly<EligibilityClaims>; bearerToken: string}>
type EligibilityResult =
  | Readonly<{status: 'answered'; claims: Readonly<EligibilityClaims>}>
  | Readonly<{status: 'unavailable'}>

/** The hosting service resolves the enrolled payer endpoint and authorizes each query before calling. */
export function createPayerCoverageEligibilityClient(options: Readonly<{
  endpoint: string
  insurerReference: string
  allowLoopbackHttp?: true
}>) {
  const endpoint = URL.parse(options.endpoint)
  const loopback = endpoint?.protocol === 'http:'
    && ['127.0.0.1', '[::1]', 'localhost'].includes(endpoint.hostname)
    && options.allowLoopbackHttp === true
  if (!endpoint || (endpoint.protocol !== 'https:' && !loopback) || endpoint.username || endpoint.password
    || endpoint.search || endpoint.hash) throw new TypeError('A configured HTTPS payer endpoint is required.')
  const {insurerReference} = options
  if (!insurerReference.trim()) throw new TypeError('An enrolled payer reference is required.')

  return {
    async query({requestId, claims: submittedClaims, bearerToken}: EligibilityQuery): Promise<EligibilityResult> {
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
        const response = await fetch(endpoint, {
          method: 'POST',
          body,
          headers: {
            accept: 'application/fhir+json',
            'content-type': 'application/fhir+json',
            authorization: `Bearer ${bearerToken}`,
          },
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'error',
          signal: AbortSignal.timeout(5_000),
        })
        const mediaType = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase()
        if (response.status !== 200 || (mediaType !== 'application/fhir+json' && mediaType !== 'application/json')) {
          await response.body?.cancel()
          return {status: 'unavailable'}
        }
        const answer = await readFhirJson(response, 'Invalid payer eligibility response.')
        return {status: 'answered',
          claims: correlateCoverageEligibilityResponse(claims, 'CoverageEligibilityRequest/' + requestId, answer as FhirResource)}
      } catch {
        return {status: 'unavailable'}
      }
    },
  }
}
