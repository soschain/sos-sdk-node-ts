import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import type {FhirBundle} from 'fhir-data-utils-ts'
import type {WorkforceClient} from './workforce-client.js'

type ConfirmPurchase = WorkforceClient['confirmSandboxLicenseOrder']
type InvoiceIdentity = Pick<Awaited<ReturnType<ConfirmPurchase>>['issuedInvoice'],
 'invoiceIdentifier' | 'issuerReference' | 'recipientReference'>
type CollectionBinding = InvoiceIdentity & Readonly<{
 pdfIdentifier:string
 ublIdentifier:string
 appendedDocument:Readonly<{identifier:string;mediaType:'application/json'}>
}>
type Originals = Readonly<{pdf:Uint8Array;ubl:Uint8Array;checkoutReceipt:Uint8Array}>
type DeliveryInput = Readonly<{
 binding:Readonly<{invoiceReference:string;pdfContentId:string;ublContentId:string;checkoutReceiptContentId:string}>
 readOriginals():Promise<Originals>
}>
type RegisteredDelivery = Readonly<{proof:Readonly<{status:'registered'}>}>
type Dependencies<Result extends RegisteredDelivery> = Readonly<{
 client:Pick<WorkforceClient,'confirmSandboxLicenseOrder'>
 readIssuedInvoiceCollection(binding:CollectionBinding,collection:FhirBundle):
  Readonly<{pdf:Uint8Array;ubl:Uint8Array;appendedDocument?:Uint8Array}>
 resolveDelivery(invoice:InvoiceIdentity):Promise<(Pick<InvoiceIdentity,'issuerReference'|'recipientReference'> & {
  send(input:DeliveryInput):Promise<Result>
 })|undefined>
}>

const contentId=(bytes:Uint8Array)=>buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const hasBytes=(value:unknown):value is Uint8Array=>value instanceof Uint8Array&&value.byteLength>0

/** Deliver exact originals from an authenticated checkout to the currently enrolled buyer. */
export async function dispatchSandboxLicenseInvoice<Result extends RegisteredDelivery>(
 input:Parameters<ConfirmPurchase>[0],
 {client,readIssuedInvoiceCollection,resolveDelivery}:Dependencies<Result>,
 pollOptions?:Parameters<ConfirmPurchase>[1],
){
 const {offerId,receipt,issuedInvoice}=await client.confirmSandboxLicenseOrder(input,pollOptions)
 const {invoiceIdentifier,issuerReference,recipientReference,collection}=issuedInvoice
 const identity=Object.freeze({invoiceIdentifier,issuerReference,recipientReference})
 const {pdf,ubl,appendedDocument}=readIssuedInvoiceCollection({
  ...identity,pdfIdentifier:invoiceIdentifier+'-pdf',ublIdentifier:invoiceIdentifier+'-json',
  appendedDocument:{identifier:invoiceIdentifier+'-payment-receipt',mediaType:'application/json'},
 },collection as FhirBundle)
 if(!hasBytes(pdf)||!hasBytes(ubl)||!hasBytes(appendedDocument)){
  throw new Error('sandbox_license_invoice_originals_unavailable')
 }
 const originals={pdf:Buffer.from(pdf),ubl:Buffer.from(ubl),checkoutReceipt:Buffer.from(appendedDocument)}
 const binding=Object.freeze({
  invoiceReference:invoiceIdentifier,pdfContentId:contentId(originals.pdf),ublContentId:contentId(originals.ubl),
  checkoutReceiptContentId:contentId(originals.checkoutReceipt),
 })
 const approved=await resolveDelivery(identity)
 if(approved?.issuerReference!==issuerReference||approved.recipientReference!==recipientReference){
  throw new Error('sandbox_license_invoice_delivery_unauthorized')
 }
 const delivery=await approved.send({
  binding,async readOriginals(){
   return {pdf:Buffer.from(originals.pdf),ubl:Buffer.from(originals.ubl),checkoutReceipt:Buffer.from(originals.checkoutReceipt)}
  },
 })
 if(delivery?.proof?.status!=='registered')throw new Error('sandbox_license_invoice_proof_unavailable')
 return {offerId,receipt,delivery}
}
