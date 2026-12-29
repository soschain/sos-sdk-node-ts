import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import {findBundleResources, type FhirBundle} from 'fhir-data-utils-ts'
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
const receiptInvalid=()=>new Error('sandbox_license_invoice_receipt_invalid')
const record=(value:unknown):Record<string,unknown>|undefined=>
 value!==null&&typeof value==='object'&&!Array.isArray(value)?value as Record<string,unknown>:undefined

function assertSandboxReceipt(bytes:Uint8Array,collection:FhirBundle,identity:InvoiceIdentity){
 if(bytes.byteLength>4096)throw receiptInvalid()
 let receipt:Record<string,unknown>|undefined
 try{
  receipt=record(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)))
 }catch{
  throw receiptInvalid()
 }
 const [invoice,...others]=findBundleResources(collection,'Invoice')
 const money=record(invoice?.totalGross)
 const amount=typeof money?.value==='number'?/^(\d+)(?:\.(\d{1,2}))?$/u.exec(String(money.value)):null
 const minor=amount?BigInt(amount[1]!+(amount[2]??'').padEnd(2,'0')):undefined
 if(!invoice||others.length||invoice.status!=='issued'||typeof invoice.date!=='string'
  ||!Number.isFinite(Date.parse(invoice.date))
  ||record(invoice.issuer)?.reference!==identity.issuerReference
  ||record(invoice.recipient)?.reference!==identity.recipientReference
  ||record(invoice.subject)?.reference!==identity.recipientReference
  ||!Array.isArray(invoice.identifier)||!invoice.identifier.some(identifier=>record(identifier)?.value===identity.invoiceIdentifier)
  ||!receipt||Object.keys(receipt).length!==7||receipt.invoiceReference!==identity.invoiceIdentifier
  ||receipt.receiptReference!==identity.invoiceIdentifier+'-payment-receipt'||receipt.verifiedAt!==invoice.date
  ||receipt.environment!=='sandbox'||typeof receipt.amountTotalMinor!=='number'
  ||!Number.isSafeInteger(receipt.amountTotalMinor)||receipt.amountTotalMinor<0||BigInt(receipt.amountTotalMinor)!==minor
  ||typeof receipt.currency!=='string'||!/^[A-Z]{3}$/u.test(receipt.currency)||receipt.currency!==money?.currency
  ||(minor===0n&&receipt.currency!=='EUR')
  ||receipt.paymentStatus!==(minor===0n?'no-payment-required':'paid')){
  throw receiptInvalid()
 }
}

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
 assertSandboxReceipt(originals.checkoutReceipt,collection as FhirBundle,identity)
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
