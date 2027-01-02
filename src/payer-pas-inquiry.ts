import {createHash} from 'node:crypto'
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
type PriorAuthorizationReview = Readonly<{status: 'unavailable'}> | Readonly<{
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
    async inquire({bundle, selection: suppliedSelection, bearerToken, isCurrent}: PriorAuthorizationInquiry): Promise<PriorAuthorizationReview> {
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
        const review = readReview(only(matches), selection.itemSequence)
        return review && await isCurrent() === true ? review : unavailable
      } catch {
        return unavailable
      }
    },
  }
}

type PasTransaction = Readonly<{system: string; value: string}>
type PasTransmission = Readonly<{transaction: PasTransaction; bundleSha256: string}>
type PasSubmissionSelection = PriorAuthorizationSelection & Readonly<{
  transaction: PasTransaction
  encounter: string
  order: string
  questionnaire: string
  questionnaireResponse: string
  questionnaireResponseVersion: string
}>
type PriorAuthorizationSubmission = Readonly<{
  bundle: FhirBundle
  selection: PasSubmissionSelection
  bearerToken: string
  /** Recheck the authoritative EHR revision, approved bytes and current payer disclosure. */
  isCurrent(transmission: PasTransmission): Promise<boolean>
  /** Atomically reserve this approved transaction once in durable, scope-bound storage. */
  reserveSubmission(transmission: PasTransmission): Promise<boolean>
}>

const dtrProfile = 'http://hl7.org/fhir/us/davinci-dtr/StructureDefinition/'
const documentationReasonSystem = 'http://hl7.org/fhir/us/davinci-crd/CodeSystem/coverage-information-codes'
const maxPasRequestBytes = 1024 * 1024

/** Submit a reviewed single-service PAS 2.2 request. Reconcile a lost outcome with the payer before any resubmission. */
export function createPayerPriorAuthorizationSubmissionClient(options: Readonly<{
  baseUrl: string
  insurerReference: string
  allowLoopbackHttp?: true
}>) {
  const endpoint = requirePayerFhirEndpoint(options.baseUrl, options.allowLoopbackHttp)
  endpoint.pathname = endpoint.pathname.replace(/\/+$/u, '') + '/Claim/$submit'
  const {insurerReference} = options
  if (!isReference(insurerReference)) throw new TypeError('An enrolled PAS payer is required.')

  return {
    async submit({bundle, selection: supplied, bearerToken, isCurrent, reserveSubmission}: PriorAuthorizationSubmission): Promise<PriorAuthorizationReview> {
      const transaction = Object.freeze({system: supplied.transaction.system, value: supplied.transaction.value})
      const selection = Object.freeze({...supplied, transaction})
      const body = JSON.stringify(bundle)
      if (!body || Buffer.byteLength(body, 'utf8') > maxPasRequestBytes || !isFhirBearerToken(bearerToken)
        || typeof isCurrent !== 'function' || typeof reserveSubmission !== 'function') {
        throw new TypeError('A bounded PAS submission with an enrolled payer and durable reservation is required.')
      }
      const claimUrl = readSubmission(JSON.parse(body), selection, insurerReference)
      const transmission = Object.freeze({transaction, bundleSha256: createHash('sha256').update(body).digest('hex')})
      try {
        if (await isCurrent(transmission) !== true || await reserveSubmission(transmission) !== true
          || await isCurrent(transmission) !== true) return unavailable
        const [response, ...others] = collectionEntries(await fetchPayerFhirJson(endpoint, bearerToken, body))
        const claimResponseReference = record(response?.request)?.reference
        if (response?.resourceType !== 'ClaimResponse' || others.some(resource => resource.resourceType === 'ClaimResponse')
          || response.use !== 'preauthorization' || record(response.patient)?.reference !== selection.patient
          || record(response.insurer)?.reference !== insurerReference || !hasFocalCoverage(response, selection.coverage)
          || (claimResponseReference !== selection.claim && claimResponseReference !== claimUrl)) return unavailable
        const review = readReview(response, selection.itemSequence)
        return review && await isCurrent(transmission) === true ? review : unavailable
      } catch {
        return unavailable
      }
    },
  }
}

function readSubmission(value: unknown, selection: PasSubmissionSelection, insurer: string): string {
  const invalid = () => new TypeError('The PAS submission must match the reviewed clinical order and completed DTR documentation.')
  const bundle = record(value)
  const {transaction, claim: claimReference, coverage, patient, provider, encounter, order,
    questionnaireResponse, questionnaireResponseVersion, questionnaire, itemSequence} = selection
  const identifier = record(bundle?.identifier)
  if (!isReference(transaction.system) || !isReference(transaction.value) || typeof bundle?.timestamp !== 'string'
    || !Number.isFinite(Date.parse(bundle.timestamp)) || identifier?.system !== transaction.system
    || identifier.value !== transaction.value || !isReference(questionnaire) || !isFhirResourceId(questionnaireResponseVersion)
    || ![claimReference, coverage, patient, provider, encounter, order, questionnaireResponse].every(isReference)
    || !Number.isSafeInteger(itemSequence) || itemSequence < 1) throw invalid()
  const resources = collectionEntries(bundle)
  const [claim, ...others] = resources
  const entries = rows(bundle.entry)
  const urls = entries.map(entry => entry.fullUrl)
  if (!claim || entries.some(entry => entry.request !== undefined || entry.response !== undefined || entry.search !== undefined)
    || urls.some(url => !isReference(url) || !/^(https:\/\/|urn:(uuid|oid):)/u.test(url))
    || new Set(urls).size !== urls.length
    || claim.resourceType !== 'Claim' || others.some(resource => resource.resourceType === 'Claim')
    || claim.status !== 'active' || claim.use !== 'preauthorization'
    || !isFhirResourceId(claim.id) || claimReference !== 'Claim/' + claim.id
    || record(claim.patient)?.reference !== patient || record(claim.insurer)?.reference !== insurer
    || record(claim.provider)?.reference !== provider || !hasFocalCoverage(claim, coverage)) throw invalid()

  const resolve = (reference: string, resourceType: string) => only(resources.map((resource, index) => ({resource, url: urls[index]}))
    .filter(({resource, url}) => resource.resourceType === resourceType && isFhirResourceId(resource.id)
      && (reference === resourceType + '/' + resource.id || reference === url)))
  const submittedOrder = resolve(order, 'ServiceRequest')?.resource
  const submittedEncounter = resolve(encounter, 'Encounter')?.resource
  const submittedCoverage = resolve(coverage, 'Coverage')?.resource
  const submittedDocumentation = resolve(questionnaireResponse, 'QuestionnaireResponse')
  const response = submittedDocumentation?.resource
  if (!resolve(patient, 'Patient') || !resolve(insurer, 'Organization') || !resolve(provider, 'Organization')
    || record(submittedEncounter?.subject)?.reference !== patient || record(submittedOrder?.subject)?.reference !== patient
    || record(submittedOrder?.encounter)?.reference !== encounter || submittedCoverage?.status !== 'active'
    || record(submittedCoverage.beneficiary)?.reference !== patient
    || record(only(rows(submittedCoverage.payor)))?.reference !== insurer
    || others.filter(resource => resource.resourceType === 'QuestionnaireResponse').length !== 1
    || response?.status !== 'completed' || response.questionnaire !== questionnaire || record(response.subject)?.reference !== patient
    || record(response.meta)?.versionId !== questionnaireResponseVersion
    || (response.encounter !== undefined && record(response.encounter)?.reference !== encounter)
    || !matchesDtrReference(response, 'qr-coverage', coverage) || !matchesDtrReference(response, 'qr-context', order)
    || !rows(response.extension).filter(extension => extension.url === dtrProfile + 'intendedUse')
      .some(extension => rows(record(extension.valueCodeableConcept)?.coding)
        .some(coding => coding.system === documentationReasonSystem && coding.code === 'withpa'))) throw invalid()

  const item = only(rows(claim.item))
  const supporting = rows(claim.supportingInfo)
  const included = only(supporting.filter(info => {
    const reference = record(info.valueReference)?.reference
    return reference === questionnaireResponse || reference === submittedDocumentation?.url
  }))
  if (item?.sequence !== itemSequence || record(only(rows(item.encounter)))?.reference !== encounter
    || !included || typeof included.sequence !== 'number' || !Number.isSafeInteger(included.sequence) || included.sequence < 1
    || new Set(supporting.map(info => info.sequence)).size !== supporting.length
    || !Array.isArray(item.informationSequence) || !item.informationSequence.includes(included.sequence)) throw invalid()
  return urls[0] as string
}

function matchesDtrReference(response: Record<string, unknown>, extension: string, expected: string) {
  return record(only(rows(response.extension).filter(row => row.url === dtrProfile + extension))?.valueReference)?.reference === expected
}

function readReview(response: Record<string, unknown> | undefined, itemSequence: number): PriorAuthorizationReview | undefined {
  if (!response || response.status !== 'active' || response.outcome !== 'complete' || !isFhirResourceId(response.id)
    || (response.error !== undefined && (!Array.isArray(response.error) || response.error.length > 0))) return
  const item = only(rows(response.item).filter(row => row.itemSequence === itemSequence))
  const review = only(rows(item?.adjudication).flatMap(row => rows(row.extension)).filter(ext => ext.url === reviewAction))
  const codeElement = only(rows(review?.extension).filter(ext => ext.url === reviewActionCode))
  const code = only(rows(record(codeElement?.valueCodeableConcept)?.coding).filter(coding => coding.system === reviewCodeSystem))?.code
  const number = only(rows(review?.extension).filter(ext => ext.url === 'number'))?.valueString
  if (typeof code !== 'string' || !/^[A-Z0-9]{1,3}$/u.test(code)) return
  return {status: 'matched', responseId: response.id, itemSequence, reviewActionCode: code,
    ...(isReference(number) ? {authorizationReference: number} : {})}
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
