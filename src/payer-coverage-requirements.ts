import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {FhirResource} from 'fhir-data-utils-ts'
import {isFhirBearerToken, isFhirResourceId} from './fhir-http-response.js'
import {postPayerCdsHooksJson, requirePayerFhirEndpoint} from './payer-fhir-http.js'

type Selection = Readonly<{
  patientId: string
  encounterId: string
  orderId: string
  coverageId: string
  userId: string
}>
type Discovery = Readonly<{
  /** Version-native R4 resources selected by the current EHR authorization. */
  order: FhirResource
  coverage: FhirResource
  selection: Selection
  bearerToken: string
  isCurrent(): Promise<boolean>
}>
const coverageInfo = 'http://hl7.org/fhir/us/davinci-crd/StructureDefinition/ext-coverage-information'
const coverageCodes = ['covered', 'not-covered', 'conditional', 'indeterminate'] as const
const priorAuthorizationCodes = ['no-auth', 'auth-needed', 'satisfied', 'performpa', 'conditional', 'indeterminate'] as const
const documentationCodes = ['clinical', 'admin', 'patient', 'conditional', 'indeterminate'] as const
const unavailable = {status: 'unavailable'} as const
type CoverageRequirements = Readonly<{
  status: 'matched'
  coverage: typeof coverageCodes[number]
  priorAuthorization?: typeof priorAuthorizationCodes[number]
  documentation?: typeof documentationCodes[number]
  assertionId: string
  assertedOn: string
}>

/** Read the CRD 2.2.1 coverage-information action for one order-sign ServiceRequest. */
export function createPayerCoverageRequirementsClient(options: Readonly<{
  endpoint: string
  fhirBase: string
  insurerReference: string
  /** The enrolled service's prefetch key for its primary Coverage resource. */
  coveragePrefetchKey: string
  allowLoopbackHttp?: true
}>) {
  const endpoint = requirePayerFhirEndpoint(options.endpoint, options.allowLoopbackHttp)
  const base = requirePayerFhirEndpoint(options.fhirBase)
  const fhirBase = base.href.replace(/\/+$/u, '')
  const {insurerReference, coveragePrefetchKey} = options
  if (!/\/cds-services\/[A-Za-z0-9._-]+$/u.test(endpoint.pathname) ||
      !typedReference(insurerReference, 'Organization') || !/^[A-Za-z][A-Za-z0-9_-]*$/u.test(coveragePrefetchKey)) {
    throw new TypeError('An enrolled order-sign CDS service and Coverage prefetch are required.')
  }

  return {
    async discover({order: inputOrder, coverage: inputCoverage, selection, bearerToken, isCurrent}: Discovery):
      Promise<CoverageRequirements | typeof unavailable> {
      const {patientId, encounterId, orderId, coverageId, userId} = selection
      // Bind the check to the same JSON representation stored in the request.
      const order = record(JSON.parse(JSON.stringify(inputOrder)))
      const coverage = record(JSON.parse(JSON.stringify(inputCoverage)))
      if (![patientId, encounterId, orderId, coverageId].every(isFhirResourceId) ||
          (!typedReference(userId, 'PractitionerRole') && !typedReference(userId, 'Practitioner')) ||
          !isFhirBearerToken(bearerToken) || typeof isCurrent !== 'function' ||
          order?.resourceType !== 'ServiceRequest' || order.id !== orderId || order.status !== 'draft' ||
          reference(order.subject) !== 'Patient/' + patientId || reference(order.encounter) !== 'Encounter/' + encounterId ||
          coverage?.resourceType !== 'Coverage' || coverage.id !== coverageId || coverage.status !== 'active' ||
          reference(coverage.beneficiary) !== 'Patient/' + patientId ||
          !Array.isArray(coverage.payor) || coverage.payor.length !== 1 || reference(coverage.payor[0]) !== insurerReference) {
        throw new TypeError('An authorized CRD R4 draft order and primary coverage are required.')
      }
      const relativeCoverage = 'Coverage/' + coverageId
      const body = JSON.stringify({
        hook: 'order-sign', hookInstance: randomUUID(), fhirServer: fhirBase,
        context: {patientId, encounterId, userId, draftOrders: {
          resourceType: 'Bundle', type: 'collection',
          entry: [{fullUrl: fhirBase + '/ServiceRequest/' + orderId, resource: order}],
        }},
        prefetch: {[coveragePrefetchKey]: coverage},
      })
      try {
        if (await isCurrent() !== true) return unavailable
        const payload = record(await postPayerCdsHooksJson(endpoint, bearerToken, body))
        const matches = records(payload?.systemActions)
          .filter(action => action.type === 'update')
          .map(action => record(action.resource))
          .filter(resource => resource?.resourceType === 'ServiceRequest' && resource.id === orderId)
        const [matched] = matches
        if (matches.length !== 1 || !matched ||
            !isDeepStrictEqual(withoutCoverageInfo(order), withoutCoverageInfo(matched))) return unavailable
        const result = readCoverageRequirements(matched, [relativeCoverage, fhirBase + '/' + relativeCoverage])
        return result && await isCurrent() === true ? result : unavailable
      } catch {
        return unavailable
      }
    },
  }
}

function readCoverageRequirements(order: Record<string, unknown>, validReferences: readonly string[]): CoverageRequirements | undefined {
  const candidates = records(order.extension).filter(extension => extension.url === coverageInfo)
    .map(extension => records(extension.extension))
    .filter(parts => parts.some(part => part.url === 'coverage' && validReferences.includes(reference(part.valueReference) ?? '')))
  if (candidates.length !== 1) return
  const fields = new Map<string, Record<string, unknown>>()
  for (const field of candidates[0]) {
    if (typeof field.url !== 'string') return
    if (!['coverage', 'covered', 'pa-needed', 'doc-needed', 'coverage-assertion-id', 'satisfied-pa-id', 'date'].includes(field.url)) continue
    if (fields.has(field.url)) return
    fields.set(field.url, field)
  }
  const coverage = coverageCodes.find(code => code === fields.get('covered')?.valueCode)
  const priorAuthorization = priorAuthorizationCodes.find(code => code === fields.get('pa-needed')?.valueCode)
  const documentation = documentationCodes.find(code => code === fields.get('doc-needed')?.valueCode)
  const assertionId = fields.get('coverage-assertion-id')?.valueString
  const satisfiedId = fields.get('satisfied-pa-id')?.valueString
  const assertedOn = fields.get('date')?.valueDate
  if (!coverage || !isAssertionDate(assertedOn) || typeof assertionId !== 'string' || !/^[^\p{Cc}]{1,256}$/u.test(assertionId) || !assertionId.trim() ||
      (fields.has('pa-needed') && (!priorAuthorization || coverage === 'not-covered')) ||
      (fields.has('doc-needed') && !documentation) ||
      (priorAuthorization === 'satisfied' ? typeof satisfiedId !== 'string' || !satisfiedId.trim() : fields.has('satisfied-pa-id'))) return
  return {status: 'matched', coverage, assertionId, assertedOn,
    ...(priorAuthorization ? {priorAuthorization} : {}), ...(documentation ? {documentation} : {})}
}

function isAssertionDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}(?:-\d{2}(?:-\d{2})?)?$/u.test(value)) return false
  const date = new Date(value)
  return Number.isFinite(date.getTime()) && date.toISOString().startsWith(value)
}

function withoutCoverageInfo(value: Record<string, unknown>) {
  const {extension, ...resource} = value
  if (extension !== undefined && !Array.isArray(extension)) return value
  const rest = (extension ?? []).filter(item => record(item)?.url !== coverageInfo)
  return rest.length ? {...resource, extension: rest} : resource
}

function typedReference(value: string, type: string) {
  return typeof value === 'string' && value.startsWith(type + '/') && isFhirResourceId(value.slice(type.length + 1))
}

function reference(value: unknown) {
  const ref = record(value)?.reference
  return typeof ref === 'string' ? ref : undefined
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : undefined
}

function records(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value.flatMap(item => {
    const row = record(item)
    return row ? [row] : []
  }) : []
}
