import type {FhirResource} from 'fhir-data-utils-ts'
import {assertSha3_384EvidenceContentId} from 'antifraud-data-utils-ts/identity-assurance'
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

type InvoiceSettlementOriginal = Readonly<{
  owner: Readonly<{tenantId: string; organizationReference: string}>
  invoiceReference: string
  invoiceVersion: string
  pdfArtifactId: string
  clinicReference: string
  insurerReference: string
  currency: string
  invoiceTotalMinor: number
  mode: 'direct-payment' | 'owner-reimbursement'
}>
type PayerResponsibilities = Readonly<{
  currency: string
  patientResponsibilityMinor: number
  insurerResponsibilityMinor: number
}>
type InvoiceDecision = AdjudicationRead & Readonly<{
  adjudicationReference: string
  versionId: string
  invoiceBinding: Pick<InvoiceSettlementOriginal, 'owner' | 'invoiceReference' | 'invoiceVersion' | 'pdfArtifactId' | 'clinicReference'>
}>

const referenceShape = /^[^\s\p{Cc}]{1,256}$/u

/**
 * Reads an already issued payer ClaimResponse using the enrolled FHIR base.
 * The caller resolves the claim, response identifier and current billing authority on the server.
 */
export function createPayerClaimAdjudicationClient<Projection extends object>(options: Readonly<{
  baseUrl: string
  insurerReference: string
  payerOrganizationReference?: string
  allowLoopbackHttp?: true
  projectAdjudication(expected: ClaimCorrelation, response: FhirResource): Projection
}>) {
  const base = requirePayerFhirEndpoint(options.baseUrl, options.allowLoopbackHttp)
  const {insurerReference, payerOrganizationReference, projectAdjudication} = options
  if (!isPayerReference(insurerReference)
    || (payerOrganizationReference !== undefined && !isPayerReference(payerOrganizationReference))) {
    throw new TypeError('An enrolled payer reference is required.')
  }

  return {
    payerOrganizationReference,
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

/**
 * Resolve the allocation for a signed invoice already selected by the billing authority.
 * The authority maps the FHIR claim and insurer to the invoice and supplies an opaque
 * adjudication reference for that exact payer decision version.
 */
export async function readPayerInvoiceSettlement(
  payer: ReturnType<typeof createPayerClaimAdjudicationClient<PayerResponsibilities>>,
  invoice: InvoiceSettlementOriginal,
  decision: InvoiceDecision,
) {
  const {owner, invoiceReference, invoiceVersion, pdfArtifactId, clinicReference, insurerReference,
    currency, invoiceTotalMinor, mode} = invoice
  const {tenantId, organizationReference} = owner
  const {adjudicationReference, responseId, versionId, expected, bearerToken, isCurrent, invoiceBinding} = decision
  assertSha3_384EvidenceContentId(invoiceVersion)
  assertSha3_384EvidenceContentId(pdfArtifactId)
  if (!isFhirResourceId(versionId)) throw new TypeError('An exact payer decision version is required.')
  if (![tenantId, organizationReference, invoiceReference, clinicReference, insurerReference,
    adjudicationReference].every(isPayerReference)
    || new Set([organizationReference, clinicReference, insurerReference]).size !== 3
    || !/^[A-Z]{3}$/u.test(currency) || !Number.isSafeInteger(invoiceTotalMinor) || invoiceTotalMinor < 0
    || (mode !== 'direct-payment' && mode !== 'owner-reimbursement')) {
    throw new TypeError('An authorized invoice settlement source is required.')
  }

  if (payer.payerOrganizationReference !== insurerReference || invoiceBinding?.invoiceReference !== invoiceReference
    || invoiceBinding.invoiceVersion !== invoiceVersion || invoiceBinding.pdfArtifactId !== pdfArtifactId
    || invoiceBinding.clinicReference !== clinicReference || invoiceBinding.owner?.tenantId !== tenantId
    || invoiceBinding.owner?.organizationReference !== organizationReference) return undefined

  const answer = await payer.read({responseId, versionId, expected, bearerToken, isCurrent})
  if (answer.status !== 'adjudicated' || answer.responseId !== responseId || answer.versionId !== versionId) return undefined
  const {currency: payerCurrency, patientResponsibilityMinor: ownerResponsibilityMinor,
    insurerResponsibilityMinor} = answer.adjudication
  if (payerCurrency !== currency
    || ![ownerResponsibilityMinor, insurerResponsibilityMinor].every(amount => Number.isSafeInteger(amount) && amount >= 0)
    || ownerResponsibilityMinor + insurerResponsibilityMinor !== invoiceTotalMinor) return undefined

  return {
    owner: {tenantId, organizationReference},
    invoiceReference, invoiceVersion, pdfArtifactId, clinicReference, insurerReference,
    currency, invoiceTotalMinor, mode, adjudicationReference, ownerResponsibilityMinor, insurerResponsibilityMinor,
  }
}

function isPayerReference(value: unknown): value is string {
  return typeof value === 'string' && referenceShape.test(value)
}

function matchesReference(value: unknown, expected: string): boolean {
  return !!value && typeof value === 'object' && 'reference' in value && value.reference === expected
}
