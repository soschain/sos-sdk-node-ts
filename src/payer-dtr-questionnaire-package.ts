import type {FhirResource} from 'fhir-data-utils-ts'
import {isFhirBearerToken, isFhirResourceId} from './fhir-http-response.js'
import {fetchPayerFhirJson, requirePayerFhirEndpoint} from './payer-fhir-http.js'

type JsonObject = Record<string, unknown>
type Selection = Readonly<{
  patientId: string
  encounterId: string
  orderId: string
  coverageId: string
  /** Opaque context from the authorized CRD response for this order and coverage. */
  assertionId: string
}>
type PackageRequest = Readonly<{
  order: FhirResource
  coverage: FhirResource
  selection: Selection
  bearerToken: string
  isCurrent(): Promise<boolean>
}>
type QuestionnairePackage = JsonObject & {resourceType: 'Bundle'; type: 'collection'}
type PackageResult = Readonly<{status: 'matched'; packages: readonly QuestionnairePackage[]}>
const unavailable = {status: 'unavailable'} as const
const dtrProfile = 'http://hl7.org/fhir/us/davinci-dtr/StructureDefinition/'

/** Retrieve a Da Vinci DTR 2.2.0 initial package. Results can contain clinical data and stay server-side. */
export function createPayerDtrQuestionnairePackageClient(options: Readonly<{
  baseUrl: string
  fhirBase: string
  insurerReference: string
  allowLoopbackHttp?: true
}>) {
  const endpoint = requirePayerFhirEndpoint(options.baseUrl, options.allowLoopbackHttp)
  endpoint.pathname = endpoint.pathname.replace(/\/+$/u, '') + '/Questionnaire/$questionnaire-package'
  const fhirBase = requirePayerFhirEndpoint(options.fhirBase).href.replace(/\/+$/u, '')
  const {insurerReference} = options
  if (!insurerReference.startsWith('Organization/') || !isFhirResourceId(insurerReference.slice('Organization/'.length))) {
    throw new TypeError('An enrolled DTR payer organization is required.')
  }

  return {
    async retrieve(input: PackageRequest): Promise<PackageResult | typeof unavailable> {
      const {patientId, encounterId, orderId, coverageId, assertionId} = input.selection
      const {bearerToken, isCurrent} = input
      const order = record(JSON.parse(JSON.stringify(input.order)))
      const coverage = record(JSON.parse(JSON.stringify(input.coverage)))
      const matches = (value: unknown, relative: string) =>
        reference(value) === relative || reference(value) === fhirBase + '/' + relative
      if (![patientId, encounterId, orderId, coverageId].every(isFhirResourceId) ||
          typeof assertionId !== 'string' || !/^[^\p{Cc}]{1,256}$/u.test(assertionId) || !assertionId.trim() ||
          !isFhirBearerToken(bearerToken) || typeof isCurrent !== 'function' ||
          order?.resourceType !== 'ServiceRequest' || order.id !== orderId ||
          (order.status !== 'draft' && order.status !== 'active') ||
          !matches(order.subject, 'Patient/' + patientId) || !matches(order.encounter, 'Encounter/' + encounterId) ||
          coverage?.resourceType !== 'Coverage' || coverage.id !== coverageId || coverage.status !== 'active' ||
          !matches(coverage.beneficiary, 'Patient/' + patientId) ||
          !Array.isArray(coverage.payor) || coverage.payor.length !== 1 ||
          !matches(coverage.payor[0], insurerReference)) {
        throw new TypeError('An authorized DTR R4 order, active primary coverage and CRD context are required.')
      }
      const body = JSON.stringify({resourceType: 'Parameters', parameter: [
        {name: 'coverage', resource: coverage}, {name: 'order', resource: order},
        {name: 'context', valueString: assertionId},
      ]})
      try {
        if (await isCurrent() !== true) return unavailable
        const payload = await fetchPayerFhirJson(endpoint, bearerToken, body)
        const packages = readPackages(payload, response =>
          matches(response.subject, 'Patient/' + patientId) &&
          matchesExtension(response, 'qr-coverage', 'Coverage/' + coverageId, matches) &&
          matchesExtension(response, 'qr-context', 'ServiceRequest/' + orderId, matches))
        return packages && await isCurrent() === true ? {status: 'matched', packages} : unavailable
      } catch {
        return unavailable
      }
    },
  }
}

function readPackages(payload: unknown, matchesResponse: (response: JsonObject) => boolean) {
  const data = record(payload)
  if (data?.resourceType !== 'Parameters' || !Array.isArray(data.parameter)) return
  const packages: QuestionnairePackage[] = []
  const questionnaires = new Set<string>()
  let outcomeSeen = false
  for (const item of data.parameter) {
    const param = record(item)
    const resource = record(param?.resource)
    if (!resource) return
    if (param?.name === 'outcome') {
      if (outcomeSeen || resource.resourceType !== 'OperationOutcome' ||
          !Array.isArray(resource.issue) || !resource.issue.length ||
          !resource.issue.every(issue => ['information', 'warning'].includes(String(record(issue)?.severity)))) return
      outcomeSeen = true
      continue
    }
    if (param?.name !== 'packagebundle' || !isQuestionnairePackage(resource)) return
    const canonical = readCanonical(resource, matchesResponse)
    if (!canonical || questionnaires.has(canonical)) return
    questionnaires.add(canonical)
    packages.push(resource)
  }
  return packages.length ? packages : undefined
}

function isQuestionnairePackage(resource: JsonObject): resource is QuestionnairePackage {
  return resource.resourceType === 'Bundle' && resource.type === 'collection'
}

function readCanonical(bundle: QuestionnairePackage, matchesResponse: (response: JsonObject) => boolean) {
  if (!Array.isArray(bundle.entry)) return
  const resources: JsonObject[] = []
  for (const value of bundle.entry) {
    const entry = record(value)
    const resource = record(entry?.resource)
    if (!resource || entry?.request !== undefined || entry?.response !== undefined) return
    resources.push(resource)
  }
  const [form, ...rest] = resources
  if (form?.resourceType !== 'Questionnaire' || typeof form.url !== 'string' ||
      !/^https?:\/\/[^\s|#]+$/u.test(form.url) || typeof form.version !== 'string' ||
      !/^[^\s|#]+$/u.test(form.version)) return
  const responses = rest.filter(resource => resource.resourceType === 'QuestionnaireResponse')
  if (responses.length !== 1 ||
      rest.some(resource => !['QuestionnaireResponse', 'Library', 'ValueSet'].includes(String(resource.resourceType)))) return
  const [response] = responses
  const canonical = form.url + '|' + form.version
  if (response.status !== 'in-progress' || response.questionnaire !== canonical || !matchesResponse(response)) return
  return canonical
}

function matchesExtension(response: JsonObject, name: string, expected: string,
  matches: (value: unknown, relative: string) => boolean) {
  if (!Array.isArray(response.extension)) return false
  const extensions = response.extension.map(record).filter(extension => extension?.url === dtrProfile + name)
  return extensions.length === 1 && matches(extensions[0]?.valueReference, expected)
}

function reference(value: unknown) {
  return record(value)?.reference
}

function record(value: unknown): JsonObject | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as JsonObject : undefined
}
