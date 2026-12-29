import {createHash} from 'node:crypto'
import {assertSha3_384EvidenceContentId, buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import type {FhirBundle} from 'fhir-data-utils-ts'

type InvoiceScope = Readonly<{
  invoiceIdentifier: string
  issuerReference: string
  recipientReference: string
  subjectReference: string
  recipientIndexReference: string
}>
type InvoiceSelection = InvoiceScope & Readonly<{pdfIdentifier: string; ublIdentifier: string}>
type Originals = Readonly<{pdf: Uint8Array; ubl: Uint8Array}>
type DeliverySource = Readonly<{
  binding: Readonly<{invoiceReference: string; pdfContentId: string; ublContentId: string}>
  readOriginals(): Promise<Originals>
}>
type RegisteredDelivery = Readonly<{proof: Readonly<{status: string; manifestVersion?: string}>}>
type Dependencies<Result extends RegisteredDelivery> = Readonly<{
  readIssuedInvoiceCollection(selection: Omit<InvoiceSelection, 'recipientIndexReference'>, collection: FhirBundle): Originals
  resolveDelivery(scope: InvoiceScope): Promise<(InvoiceScope & {
    send(source: DeliverySource): Promise<Result>
  }) | undefined>
}>

const reference = /^[^\s\p{Cc}]{1,256}$/u
const contentId = (bytes: Uint8Array) => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

/** Deliver the clinic's originals from the authorized EHR and current recipient index selection. */
export async function dispatchIssuedClinicInvoice<Result extends RegisteredDelivery>(
  selection: InvoiceSelection, collection: FhirBundle, dependencies: Dependencies<Result>,
) {
  const {invoiceIdentifier, issuerReference, recipientReference, subjectReference, recipientIndexReference,
    pdfIdentifier, ublIdentifier} = selection
  const invoiceBinding = {invoiceIdentifier, issuerReference, recipientReference, subjectReference, pdfIdentifier, ublIdentifier}
  if (![...Object.values(invoiceBinding), recipientIndexReference].every(value => typeof value === 'string' && reference.test(value))
    || pdfIdentifier === ublIdentifier) throw new TypeError('An exact clinic invoice binding is required.')

  const {pdf, ubl} = dependencies.readIssuedInvoiceCollection(invoiceBinding, collection)
  if (!(pdf instanceof Uint8Array) || !pdf.byteLength || !(ubl instanceof Uint8Array) || !ubl.byteLength) {
    throw new TypeError('The clinic invoice originals are unavailable.')
  }
  const originals = {pdf: Buffer.from(pdf), ubl: Buffer.from(ubl)}
  const scope = Object.freeze({invoiceIdentifier, issuerReference, recipientReference, subjectReference, recipientIndexReference})
  const approved = await dependencies.resolveDelivery(scope)
  if (approved?.invoiceIdentifier !== invoiceIdentifier || approved.issuerReference !== issuerReference
    || approved.recipientReference !== recipientReference || approved.subjectReference !== subjectReference
    || approved.recipientIndexReference !== recipientIndexReference) {
    throw new Error('Clinic invoice delivery is unauthorized for this recipient.')
  }

  const delivery = await approved.send({
    binding: Object.freeze({
      invoiceReference: invoiceIdentifier, pdfContentId: contentId(originals.pdf), ublContentId: contentId(originals.ubl),
    }),
    async readOriginals() {
      return {pdf: Buffer.from(originals.pdf), ubl: Buffer.from(originals.ubl)}
    },
  })
  if (delivery?.proof?.status !== 'registered' || !delivery.proof.manifestVersion) {
    throw new Error('The clinic invoice proof is not registered.')
  }
  assertSha3_384EvidenceContentId(delivery.proof.manifestVersion)
  return delivery
}
