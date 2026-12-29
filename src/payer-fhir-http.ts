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

export function fetchPayerFhirJson(endpoint: URL, bearerToken: string, body?: string, ifNoneExist?: string): Promise<unknown> {
  return fetchPayerJson(endpoint, bearerToken, {body, ifNoneExist, mediaType: 'application/fhir+json'})
}

export function postPayerCdsHooksJson(endpoint: URL, bearerToken: string, body: string): Promise<unknown> {
  return fetchPayerJson(endpoint, bearerToken, {body, mediaType: 'application/json'})
}

async function fetchPayerJson(endpoint: URL, bearerToken: string, options: {
  body?: string
  ifNoneExist?: string
  mediaType: 'application/fhir+json' | 'application/json'
}): Promise<unknown> {
  const {body, ifNoneExist, mediaType: expectedMediaType} = options
  const response = await fetch(endpoint, {
    method: body === undefined ? 'GET' : 'POST',
    ...(body === undefined ? {} : {body}),
    headers: {
      accept: expectedMediaType,
      ...(body === undefined ? {} : {'content-type': expectedMediaType}),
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
  if (!expectedStatus || (mediaType !== expectedMediaType && mediaType !== 'application/json')) {
    await response.body?.cancel()
    return undefined
  }
  return readFhirJson(response, 'Invalid payer FHIR response.')
}
