import {readFhirJson} from './fhir-http-response.js'

export function requirePayerFhirEndpoint(value: string, allowLoopbackHttp?: true): URL {
  const endpoint = URL.parse(value)
  const loopback = endpoint?.protocol === 'http:'
    && ['127.0.0.1', '[::1]', 'localhost'].includes(endpoint.hostname)
    && allowLoopbackHttp === true
  if (!endpoint || (endpoint.protocol !== 'https:' && !loopback) || endpoint.username || endpoint.password
    || endpoint.search || endpoint.hash) throw new TypeError('A configured HTTPS payer endpoint is required.')
  return endpoint
}

export async function fetchPayerFhirJson(endpoint: URL, bearerToken: string, body?: string, ifNoneExist?: string): Promise<unknown> {
  const response = await fetch(endpoint, {
    method: body === undefined ? 'GET' : 'POST',
    ...(body === undefined ? {} : {body}),
    headers: {
      accept: 'application/fhir+json',
      ...(body === undefined ? {} : {'content-type': 'application/fhir+json'}),
      ...(ifNoneExist === undefined ? {} : {'if-none-exist': ifNoneExist, prefer: 'return=representation'}),
      authorization: `Bearer ${bearerToken}`,
    },
    credentials: 'omit',
    cache: 'no-store',
    redirect: 'error',
    signal: AbortSignal.timeout(5_000),
  })
  const mediaType = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase()
  const expectedStatus = response.status === 200 || (ifNoneExist !== undefined && response.status === 201)
  if (!expectedStatus || (mediaType !== 'application/fhir+json' && mediaType !== 'application/json')) {
    await response.body?.cancel()
    return undefined
  }
  return readFhirJson(response, 'Invalid payer FHIR response.')
}
