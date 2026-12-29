import {isFhirBearerToken, isFhirResourceId, readFhirJson} from './fhir-http-response.js'

type EncounterRead = Readonly<{
  encounterId: string
  bearerToken: string
  isCurrent(): Promise<boolean>
}>

/** Read the latest version from the enrolled EHR so billing can detect subsequent clinical changes. */
export function createClinicalBillingEncounterClient(options: Readonly<{baseUrl: string; allowLoopbackHttp?: true}>) {
  const base = URL.parse(options.baseUrl)
  const loopback = options.allowLoopbackHttp === true && base?.protocol === 'http:'
    && ['127.0.0.1', '[::1]', 'localhost'].includes(base.hostname)
  if (!base || (base.protocol !== 'https:' && !loopback) || base.username || base.password || base.search || base.hash) {
    throw new TypeError('A configured HTTPS clinical EHR endpoint is required.')
  }

  return {
    async read({encounterId, bearerToken, isCurrent}: EncounterRead) {
      if (!isFhirResourceId(encounterId) || !isFhirBearerToken(bearerToken) || typeof isCurrent !== 'function') {
        throw new TypeError('An authorized Encounter read is required.')
      }

      try {
        if (await isCurrent() !== true) return undefined
        const endpoint = new URL(base)
        endpoint.pathname = base.pathname.replace(/\/+$/u, '') + '/Encounter/' + encounterId
        const response = await fetch(endpoint, {
          headers: {accept: 'application/fhir+json', authorization: `Bearer ${bearerToken}`},
          credentials: 'omit', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(5_000),
        })
        const mediaType = response.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase()
        if (response.status !== 200 || (mediaType !== 'application/fhir+json' && mediaType !== 'application/json')) {
          await response.body?.cancel()
          return undefined
        }
        const encounter = await readFhirJson(response, 'Invalid clinical Encounter response.')
        if (!encounter || typeof encounter !== 'object' || !('resourceType' in encounter) || encounter.resourceType !== 'Encounter'
          || !('id' in encounter) || encounter.id !== encounterId || await isCurrent() !== true) return undefined
        return encounter
      } catch {
        return undefined
      }
    },
  }
}
