// Flow contract: the registered checkout supplies one exact signed-transport invoice collection. Read its PDF, UBL and separately appended checkout receipt, then send the exact bytes only to the enrolled buyer. Retries use the same offer, buyer and content identifiers. Missing evidence or a different destination prevents delivery.
// An appended receipt must attest to the exact issued invoice total, currency and time. An invalid or unrelated receipt never reaches the organization's signing and delivery service.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts/identity-assurance'
import * as sdk from '../dist/index.js'

const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const request = {offerId:'offer-fixture',checkoutSessionId:'cs_test_fixture'}
const invoiceIdentifier = 'licensed-invoice'
const issuerReference = 'did:web:seller.example'
const recipientReference = 'urn:tenant:buyer'
const issuedAt = '2026-12-29T11:00:00.000Z'
const receiptRecord = {receiptReference:invoiceIdentifier+'-payment-receipt',invoiceReference:invoiceIdentifier,
 verifiedAt:issuedAt,environment:'sandbox',paymentStatus:'paid',amountTotalMinor:387,currency:'CAD'}
const receiptBytes = record => Buffer.from(JSON.stringify(record)+'\n')
const invoice = {resourceType:'Invoice',status:'issued',date:issuedAt,issuer:{reference:issuerReference},
 recipient:{reference:recipientReference},subject:{reference:recipientReference},
 identifier:[{value:invoiceIdentifier}],totalGross:{value:3.87,currency:'CAD'}}
const collection = {resourceType:'Bundle',type:'collection',entry:[{resource:invoice}]}
const originals = {pdf:Buffer.from('%PDF-1.4\nfixture'),ubl:Buffer.from('<Invoice/>'),appendedDocument:receiptBytes(receiptRecord)}
const expectedBinding = {invoiceReference:invoiceIdentifier,pdfContentId:hash(originals.pdf),ublContentId:hash(originals.ubl),
 checkoutReceiptContentId:hash(originals.appendedDocument)}

function fixture({record=receiptRecord,issuedCollection=collection,receipt=receiptBytes(record)}={}) {
 const observed=[]
 let state='available'
 const options={
  client:{async confirmSandboxLicenseOrder(input){
   assert.deepEqual(input,request)
   observed.push('checkout')
   return {offerId:request.offerId,receipt:{claims:{}},issuedInvoice:{
    invoiceIdentifier,issuerReference,recipientReference,collection:issuedCollection}}
  }},
  readIssuedInvoiceCollection(binding,value){
   assert.deepEqual(value,issuedCollection)
   assert.deepEqual(binding,{invoiceIdentifier,issuerReference,recipientReference,pdfIdentifier:invoiceIdentifier+'-pdf',
    ublIdentifier:invoiceIdentifier+'-json',appendedDocument:{identifier:invoiceIdentifier+'-payment-receipt',mediaType:'application/json'}})
   observed.push('read')
   if(state==='missing-receipt')return {pdf:originals.pdf,ubl:originals.ubl}
   return {...originals,appendedDocument:receipt}
  },
  async resolveDelivery(selection){
   observed.push('resolve')
   assert.deepEqual(selection,{issuerReference,recipientReference,invoiceIdentifier})
   if(state==='unavailable')return
   return {issuerReference,recipientReference:state==='foreign'?'urn:tenant:foreign':recipientReference,async send(input){
    observed.push('send')
    assert.deepEqual(input.binding,{...expectedBinding,checkoutReceiptContentId:hash(receipt)})
    const files=await input.readOriginals()
    assert.deepEqual(Buffer.from(files.pdf),originals.pdf)
    assert.deepEqual(Buffer.from(files.ubl),originals.ubl)
    assert.deepEqual(Buffer.from(files.checkoutReceipt),receipt)
    if(state==='transport-failed')throw new Error('fixture transport failed')
    if(state==='awaiting-proof')return {proof:{status:'pending'}}
    return {proof:{status:'registered'}}
   }}
  },
 }
 return {options,observed,setState:value=>{state=value}}
}

test('retries an interrupted delivery from the same confirmed checkout and hashes all three originals',async()=>{
 const f=fixture()
 f.setState('transport-failed')
 await assert.rejects(sdk.dispatchSandboxLicenseInvoice(request,f.options),/fixture transport failed/)
 f.setState('available')
 const delivered=await sdk.dispatchSandboxLicenseInvoice(request,f.options)
 assert.deepEqual(delivered,{offerId:request.offerId,receipt:{claims:{}},delivery:{proof:{status:'registered'}}})
 assert.deepEqual(f.observed,['checkout','read','resolve','send','checkout','read','resolve','send'])
})

test('requires the exact checkout receipt and enrolment for the named buyer before delivery',async()=>{
 for(const state of ['missing-receipt','foreign','unavailable']){
  const f=fixture()
  f.setState(state)
  await assert.rejects(sdk.dispatchSandboxLicenseInvoice(request,f.options),/sandbox_license_invoice_/)
  assert.ok(!f.observed.includes('send'))
 }
})

test('does not acknowledge delivery while the organization proof is pending',async()=>{
 const f=fixture()
 f.setState('awaiting-proof')
 await assert.rejects(sdk.dispatchSandboxLicenseInvoice(request,f.options),/sandbox_license_invoice_proof_unavailable/)
 assert.equal(f.observed.at(-1),'send')
})

test('validates the exact checkout receipt against the authenticated issued invoice before signing or sending',async()=>{
 const invalidRecords = [
  {...receiptRecord,invoiceReference:'another-invoice'},
  {...receiptRecord,receiptReference:'foreign-payment-receipt'},
  {...receiptRecord,amountTotalMinor:386},
  {...receiptRecord,currency:'USD'},
  {...receiptRecord,paymentStatus:'pending'},
  {...receiptRecord,environment:'live'},
  {...receiptRecord,verifiedAt:'2026-12-29T11:01:00.000Z'},
  {...receiptRecord,checkoutSessionId:'cs_test_private'},
 ]
 const invalidInvoices = [
  {...invoice,totalGross:{value:3.871,currency:'CAD'}},
  {...invoice,totalGross:{value:'3.87',currency:'CAD'}},
  {...invoice,issuer:{reference:'did:web:other-seller.example'}},
  {...invoice,recipient:{reference:'urn:tenant:other'}},
 ]
 const scenarios = [
  ...invalidRecords.map(record=>({record})),
  ...invalidInvoices.map(resource=>({issuedCollection:{...collection,entry:[{resource}]}})),
  {receipt:Buffer.from([0xFF])},
  {receipt:Buffer.alloc(4097,0x20)},
 ]
 for(const scenario of scenarios){
  const f=fixture(scenario)
  await assert.rejects(sdk.dispatchSandboxLicenseInvoice(request,f.options),/sandbox_license_invoice_receipt_invalid/u)
  assert.deepEqual(f.observed,['checkout','read'])
 }
})

test('preserves a no-payment-required receipt for the exact zero-EUR invoice',async()=>{
 const f=fixture({
  record:{...receiptRecord,amountTotalMinor:0,currency:'EUR',paymentStatus:'no-payment-required'},
  issuedCollection:{...collection,entry:[{resource:{...invoice,totalGross:{value:0,currency:'EUR'}}}]},
 })
 assert.equal((await sdk.dispatchSandboxLicenseInvoice(request,f.options)).delivery.proof.status,'registered')
})

test('dispatches the authoritative order already confirmed by the portal without resubmitting checkout',async()=>{
 const claims={
  'org.schema.Order.acceptedOffer.identifier':request.offerId,
  'org.schema.Order.partOfInvoice':invoiceIdentifier,
  'org.schema.Order.paymentMethod':'Stripe',
  'org.schema.Organization.alternateName':'buyer',
 }
 const confirmed={offerId:request.offerId,receipt:{claims},result:{poll:{body:{data:[{
  type:'Organization-order-response-v1.0',response:{status:'201'},resource:{...collection,meta:{claims}},
 }]}}}}
 const f=fixture()
 const binding={offerId:request.offerId,issuerReference,tenantId:'buyer'}
 const result=await sdk.dispatchConfirmedSandboxLicenseInvoice(confirmed,binding,f.options)
 assert.equal(result.delivery.proof.status,'registered')
 assert.deepEqual(f.observed,['read','resolve','send'])
 for(const wrong of [{...binding,tenantId:'other'},{...binding,offerId:'foreign'}]){
  await assert.rejects(sdk.dispatchConfirmedSandboxLicenseInvoice(confirmed,wrong,f.options),/workforce_sandbox_license_invoice_invalid/u)
 }
 assert.deepEqual(f.observed,['read','resolve','send'])
})
